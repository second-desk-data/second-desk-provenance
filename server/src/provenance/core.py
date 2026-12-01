"""Provenance core: capsules, the daily chain, and verification.

One core, two doors: the MCP server and the REST service both
call the functions in this module, so a verdict means the same
thing on either side.

The sealing mechanics follow the pattern my CapsuleKit already
proved: a canonical serialization (keys sorted, compact
separators, UTF-8), a SHA-256 digest over the body with the
digest field itself left out, per item hashes recomputed at
verification time, and a verdict of VERIFIED, FAILED, or
INVALID with the reasons named. What is new here is the
provenance layer on top of that sealing: the source reference,
the hash of the source extract, the retrieval timestamp, the
chain link, and an Ed25519 signer whose public key anyone can
hold.

The honest limit, stated in the product and not just the docs:
a capsule proves the record matches the source extract captured
at the time stamped on it. It does not prove the source itself
was right.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from . import (CAPSULE_FORMAT, CHAIN_FORMAT, HONEST_LIMIT,
               ROOT_FORMAT, __version__)
from . import ed25519
from .errors import ProvenanceError

SIGNING_KEY_ENV = "PROVENANCE_SIGNING_KEY"
CHAIN_ENV = "PROVENANCE_CHAIN"
ROOTS_ENV = "PROVENANCE_ROOTS"

GENESIS_HASH = "0" * 64


# ---------------------------------------------------------------------------
# small helpers, in the CapsuleKit shape
# ---------------------------------------------------------------------------

def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(obj) -> bytes:
    """The canonical serialization every digest in this product
    is computed over: keys sorted, compact separators, UTF-8."""
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)
    return text.encode("utf-8")


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def extract_bytes(extract) -> bytes:
    """An extract travels as text. The hash is always over its
    UTF-8 bytes, exactly as captured."""
    if isinstance(extract, bytes):
        return extract
    return str(extract).encode("utf-8")


def _date_of(timestamp: str) -> str:
    return str(timestamp)[:10]


# ---------------------------------------------------------------------------
# keys
# ---------------------------------------------------------------------------

def generate_keypair() -> tuple[bytes, bytes]:
    """A fresh Ed25519 key pair: (seed, public key)."""
    seed = secrets.token_bytes(32)
    return seed, ed25519.public_key_from_seed(seed)


def write_key_files(directory, seed: bytes) -> dict:
    """Write the private seed and the public key as separate
    files. The directory is made owner only (mode 700) and the
    seed file owner only (mode 600). The public key file is
    plain data and safe to publish."""
    folder = Path(os.path.expanduser(str(directory)))
    folder.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    public = ed25519.public_key_from_seed(seed)
    seed_file = folder / "signing-key.json"
    seed_file.write_text(json.dumps({
        "format": "second-desk-provenance-signing-key",
        "algorithm": "ed25519",
        "seed_hex": seed.hex(),
        "public_key": public.hex(),
        "key_id": ed25519.key_id(public),
        "created_at": utc_now(),
        "note": "Private. Never commit this file, never copy it "
                "into a capsule, a chain file, or a repo.",
    }, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(seed_file, 0o600)
    except OSError:
        pass
    public_file = folder / "signing-key.pub.json"
    public_file.write_text(json.dumps(public_key_document(public),
                                      indent=2) + "\n",
                           encoding="utf-8")
    return {"seed_file": str(seed_file),
            "public_file": str(public_file),
            "public_key": public.hex(),
            "key_id": ed25519.key_id(public)}


def public_key_document(public: bytes) -> dict:
    return {
        "format": "second-desk-provenance-public-key",
        "algorithm": "ed25519",
        "public_key": public.hex(),
        "key_id": ed25519.key_id(public),
        "fingerprint_sha256": ed25519.key_fingerprint(public),
        "note": "Public. Publish this key anywhere a verifier "
                "might look for it. Verification needs this key "
                "and nothing secret.",
    }


def load_seed(source=None) -> bytes:
    """Load the 32 byte signing seed from, in order: the value
    passed in (a path, a JSON document, or 64 hex characters),
    or the PROVENANCE_SIGNING_KEY environment variable, read the
    same three ways."""
    value = source if source is not None else \
        os.environ.get(SIGNING_KEY_ENV)
    if value is None or (isinstance(value, str)
                         and not value.strip()):
        raise ProvenanceError(
            "No signing key. Set %s to a key file path, a key "
            "JSON document, or a 64 character hex seed."
            % SIGNING_KEY_ENV)
    if isinstance(value, bytes):
        if len(value) != 32:
            raise ProvenanceError("Signing seed must be 32 bytes.")
        return value
    text = str(value).strip()
    candidate = Path(os.path.expanduser(text))
    if candidate.is_file():
        text = candidate.read_text(encoding="utf-8").strip()
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ProvenanceError(
                "The signing key document is not valid JSON: %s"
                % exc)
        seed_hex = doc.get("seed_hex")
        if not seed_hex:
            raise ProvenanceError(
                "The signing key document has no seed_hex field.")
        text = str(seed_hex).strip()
    try:
        seed = bytes.fromhex(text)
    except ValueError:
        raise ProvenanceError(
            "The signing key is not a file, a JSON document, or "
            "hex. Nothing was signed.")
    if len(seed) != 32:
        raise ProvenanceError("Signing seed must be 32 bytes.")
    return seed


def signer_block(public: bytes) -> dict:
    return {"algorithm": "ed25519",
            "public_key": public.hex(),
            "key_id": ed25519.key_id(public)}


# ---------------------------------------------------------------------------
# capsules
# ---------------------------------------------------------------------------

def capsule_id_of(body: dict) -> str:
    """The capsule id: SHA-256 over the canonical body, the body
    being the capsule without its capsule_id and signature
    fields. The CapsuleKit digest rule, applied to one record."""
    trimmed = {k: v for k, v in body.items()
               if k not in ("capsule_id", "signature")}
    return sha256_bytes(canonical_bytes(trimmed))


def build_capsule(record, source: dict, extract,
                  retrieved_at: str, seed: bytes,
                  chain_link: dict | None = None,
                  attested_at: str | None = None) -> dict:
    """Seal one record into a signed capsule. The extract is
    hashed, never stored: a capsule carries the receipt, not a
    second copy of the source."""
    if not isinstance(record, dict):
        raise ProvenanceError("record must be a JSON object")
    if not isinstance(source, dict) or not source.get("name") \
            or not source.get("locator"):
        raise ProvenanceError(
            "source must be an object with at least a name and "
            "a locator")
    public = ed25519.public_key_from_seed(seed)
    capsule = {
        "format": CAPSULE_FORMAT,
        "version": 1,
        "record": record,
        "record_hash": sha256_bytes(canonical_bytes(record)),
        "source": {
            "name": source["name"],
            "locator": source["locator"],
            "record_id": source.get("record_id"),
        },
        "extract_hash": sha256_bytes(extract_bytes(extract)),
        "retrieved_at": retrieved_at,
        "attested_at": attested_at or utc_now(),
        "signer": signer_block(public),
    }
    if chain_link is not None:
        capsule["chain"] = chain_link
    capsule["capsule_id"] = capsule_id_of(capsule)
    capsule["signature"] = ed25519.sign(
        seed, capsule["capsule_id"].encode("utf-8")).hex()
    return capsule


def inspect_capsule(capsule) -> dict:
    """One pass read of a capsule: what it claims, in plain
    fields. Executes nothing and verifies nothing beyond the
    structure it can see; verification is verify_capsule."""
    if not isinstance(capsule, dict):
        return {"readable": False,
                "detail": "The capsule is not a JSON object."}
    source = capsule.get("source") or {}
    signer = capsule.get("signer") or {}
    chain = capsule.get("chain") or {}
    record = capsule.get("record")
    return {
        "readable": True,
        "format": capsule.get("format"),
        "version": capsule.get("version"),
        "capsule_id": capsule.get("capsule_id"),
        "record_fields": sorted(record.keys())
        if isinstance(record, dict) else None,
        "record_hash": capsule.get("record_hash"),
        "source": {"name": source.get("name"),
                   "locator": source.get("locator"),
                   "record_id": source.get("record_id")},
        "extract_hash": capsule.get("extract_hash"),
        "retrieved_at": capsule.get("retrieved_at"),
        "attested_at": capsule.get("attested_at"),
        "signer": {"algorithm": signer.get("algorithm"),
                   "public_key": signer.get("public_key"),
                   "key_id": signer.get("key_id")},
        "chain": {"sequence": chain.get("sequence"),
                  "previous": chain.get("previous"),
                  "date": chain.get("date")} if chain else None,
        "has_signature": bool(capsule.get("signature")),
        "note": "Inspection reads the claims. Run verify_capsule "
                "for the checked verdict. " + HONEST_LIMIT,
    }


def _structure_errors(capsule) -> list:
    errors = []
    if not isinstance(capsule, dict):
        return ["capsule is not a JSON object"]
    if capsule.get("format") != CAPSULE_FORMAT:
        errors.append("format is not %s" % CAPSULE_FORMAT)
    if capsule.get("version") != 1:
        errors.append("version is not 1")
    if not isinstance(capsule.get("record"), dict):
        errors.append("record is missing or is not an object")
    for field in ("record_hash", "extract_hash", "retrieved_at",
                  "attested_at", "capsule_id", "signature"):
        if not capsule.get(field):
            errors.append("%s is missing" % field)
    source = capsule.get("source")
    if not isinstance(source, dict) or not source.get("name") \
            or not source.get("locator"):
        errors.append("source needs a name and a locator")
    signer = capsule.get("signer")
    if not isinstance(signer, dict) \
            or signer.get("algorithm") != "ed25519" \
            or not signer.get("public_key"):
        errors.append("signer needs algorithm ed25519 and a "
                      "public_key")
    return errors


def verify_capsule(capsule, extract=None,
                   trusted_public_key=None,
                   chain_entries=None) -> dict:
    """Verify one capsule and return the verdict object: the
    verdict, every check that ran with its result, and the
    evidence trail in one response. This is the response a
    public verify page renders, so nothing a page needs lives
    anywhere else.

    Checks: structure, record hash, extract hash (when an
    extract is supplied), capsule id, signature, signer trust
    (when a trusted public key is supplied), and the chain link
    (when chain entries are supplied and the capsule carries a
    chain block).
    """
    verdict = {
        "provenance": __version__,
        "format": capsule.get("format")
        if isinstance(capsule, dict) else None,
        "capsule_id": capsule.get("capsule_id")
        if isinstance(capsule, dict) else None,
        "verdict": "INVALID",
        "checks": [],
        "errors": [],
        "notes": [HONEST_LIMIT],
    }

    def check(name, ok, detail):
        verdict["checks"].append(
            {"check": name, "ok": ok, "detail": detail})
        if not ok:
            verdict["errors"].append("%s: %s" % (name, detail))
        return ok

    errors = _structure_errors(capsule)
    if errors:
        verdict["checks"].append(
            {"check": "structure", "ok": False,
             "detail": "; ".join(errors)})
        verdict["errors"] = errors
        return verdict
    verdict["checks"].append(
        {"check": "structure", "ok": True,
         "detail": "Format, version, and required fields are "
                   "present."})

    record_matches = sha256_bytes(
        canonical_bytes(capsule["record"])) \
        == capsule["record_hash"]
    check(
        "record_hash", record_matches,
        "The record as presented hashes to the recorded "
        "record_hash." if record_matches else
        "The record as presented does not hash to the recorded "
        "record_hash. The record was altered after attestation, "
        "or the wrong record was supplied.")

    if extract is not None:
        extract_ok = sha256_bytes(extract_bytes(extract)) \
            == capsule["extract_hash"]
        check("extract_hash", extract_ok,
              "The supplied source extract hashes to the "
              "recorded extract_hash." if extract_ok else
              "The supplied source extract does not hash to the "
              "recorded extract_hash. This record did not come "
              "from that extract, or the extract was altered.")
    else:
        verdict["checks"].append(
            {"check": "extract_hash", "ok": None,
             "detail": "Not checked: no source extract was "
                       "supplied with this verification."})

    id_matches = capsule_id_of(capsule) == capsule["capsule_id"]
    check(
        "capsule_id", id_matches,
        "The capsule body hashes to its capsule id."
        if id_matches else
        "The capsule body does not hash to its capsule id. A "
        "field in the capsule was altered after signing.")

    try:
        public = bytes.fromhex(capsule["signer"]["public_key"])
        signature = bytes.fromhex(capsule["signature"])
        sig_ok = ed25519.verify(
            public, capsule["capsule_id"].encode("utf-8"),
            signature)
    except (ValueError, KeyError):
        sig_ok = False
    check("signature", sig_ok,
          "The Ed25519 signature over the capsule id verifies "
          "against the signer public key in the capsule."
          if sig_ok else
          "The signature does not verify. The capsule was not "
          "signed by the holder of the key it names, or the "
          "signature was altered.")

    if trusted_public_key is not None:
        trusted_hex = trusted_public_key.hex() \
            if isinstance(trusted_public_key, bytes) \
            else str(trusted_public_key).strip().lower()
        signer_hex = str(
            capsule["signer"]["public_key"]).strip().lower()
        check("signer_trust", signer_hex == trusted_hex,
              "The signer is the trusted key %s."
              % ed25519.key_id(bytes.fromhex(trusted_hex))
              if signer_hex == trusted_hex else
              "The signer is NOT the trusted key. This capsule "
              "was signed by a different key than the one you "
              "asked to trust.")
    else:
        verdict["checks"].append(
            {"check": "signer_trust", "ok": None,
             "detail": "Not checked: no trusted public key was "
                       "supplied. The signature proves the "
                       "capsule matches the key inside it; only "
                       "a trusted key proves whose capsule it "
                       "is."})

    chain_block = capsule.get("chain")
    if chain_entries is not None and chain_block:
        entry = None
        for candidate in chain_entries:
            if candidate.get("capsule_id") == \
                    capsule["capsule_id"]:
                entry = candidate
                break
        if entry is None:
            check("chain_link", False,
                  "The capsule claims sequence %s but no entry "
                  "with its capsule id exists in the chain."
                  % chain_block.get("sequence"))
        else:
            link_ok = (
                entry.get("sequence")
                == chain_block.get("sequence")
                and entry.get("previous_capsule_id")
                == chain_block.get("previous")
                and entry.get("date") == chain_block.get("date"))
            check("chain_link", link_ok,
                  "The capsule sits in the chain at the "
                  "sequence it claims, linked to the capsule "
                  "before it." if link_ok else
                  "The chain entry for this capsule does not "
                  "match the link the capsule claims.")
    elif chain_block:
        verdict["checks"].append(
            {"check": "chain_link", "ok": None,
             "detail": "Not checked: the capsule carries a "
                       "chain link but no chain was supplied."})

    failed = [c for c in verdict["checks"] if c["ok"] is False]
    verdict["verdict"] = "FAILED" if failed else "VERIFIED"
    return verdict


def verify_feed_sample(items, trusted_public_key=None,
                       chain_entries=None) -> dict:
    """Verify a batch: one feed sample, many records. Each item
    is an object with record, extract, and capsule. Returns a
    per record verdict list and a summary count, so a buyer can
    check a sample of a feed mechanically before trusting the
    whole feed."""
    if not isinstance(items, list):
        raise ProvenanceError("items must be a list")
    results = []
    counts = {"VERIFIED": 0, "FAILED": 0, "INVALID": 0}
    for index, item in enumerate(items):
        if not isinstance(item, dict) or "capsule" not in item:
            results.append(
                {"index": index, "capsule_id": None,
                 "verdict": "INVALID",
                 "errors": ["item has no capsule"]})
            counts["INVALID"] += 1
            continue
        capsule = item["capsule"]
        # The record inside the capsule is what was attested.
        # When the item also carries a record of its own, it
        # must be the same record, or the sample does not match
        # its receipts.
        if "record" in item and item["record"] != \
                capsule.get("record"):
            results.append(
                {"index": index,
                 "capsule_id": capsule.get("capsule_id"),
                 "verdict": "FAILED",
                 "errors": ["the record supplied with this item "
                            "is not the record inside its "
                            "capsule"]})
            counts["FAILED"] += 1
            continue
        verdict = verify_capsule(
            capsule, extract=item.get("extract"),
            trusted_public_key=trusted_public_key,
            chain_entries=chain_entries)
        results.append(
            {"index": index,
             "capsule_id": verdict["capsule_id"],
             "verdict": verdict["verdict"],
             "errors": verdict["errors"]})
        counts[verdict["verdict"]] += 1
    return {
        "total": len(items),
        "summary": counts,
        "all_verified": counts["FAILED"] == 0
        and counts["INVALID"] == 0,
        "results": results,
        "notes": [HONEST_LIMIT],
    }


# ---------------------------------------------------------------------------
# the chain
# ---------------------------------------------------------------------------

def _entry_hash(previous_entry_hash: str, capsule_id: str) -> str:
    return sha256_bytes(
        (previous_entry_hash + capsule_id).encode("utf-8"))


def read_chain(chain_path) -> list:
    """Read a chain file (JSON lines) into a list of entries.
    A missing file is an empty chain, not an error: the first
    attestation starts it."""
    path = Path(os.path.expanduser(str(chain_path)))
    if not path.is_file():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ProvenanceError(
                "The chain file at %s has a line that is not "
                "JSON: %s" % (path, exc))
    return entries


def attest_record(record, source: dict, extract, seed: bytes,
                  retrieved_at: str | None = None,
                  chain_path=None) -> dict:
    """Attest one record: build its capsule and, when a chain
    path is given, append it to that chain. Returns the capsule
    and, for a chained attestation, the chain entry."""
    if retrieved_at is None:
        retrieved_at = utc_now()
    attested_at = utc_now()
    link = None
    previous_entry_hash = None
    sequence = None
    path = None
    if chain_path is not None:
        # The link depends on the chain head, and the capsule id
        # covers the link, so the head is read before sealing.
        entries = read_chain(chain_path)
        previous_entry_hash = entries[-1]["entry_hash"] \
            if entries else GENESIS_HASH
        previous_capsule_id = entries[-1]["capsule_id"] \
            if entries else None
        sequence = len(entries) + 1
        link = {"sequence": sequence,
                "previous": previous_capsule_id,
                "date": _date_of(attested_at)}
        path = Path(os.path.expanduser(str(chain_path)))
    capsule = build_capsule(record, source, extract,
                            retrieved_at, seed, chain_link=link,
                            attested_at=attested_at)
    if chain_path is None:
        return {"capsule": capsule, "chain_entry": None}
    entry = {
        "format": CHAIN_FORMAT,
        "sequence": sequence,
        "date": capsule["chain"]["date"],
        "capsule_id": capsule["capsule_id"],
        "previous_capsule_id": capsule["chain"]["previous"],
        "previous_entry_hash": previous_entry_hash,
        "entry_hash": _entry_hash(previous_entry_hash,
                                  capsule["capsule_id"]),
        "capsule": capsule,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(canonical_json(entry) + "\n")
    return {"capsule": capsule, "chain_entry": entry}


def chain_status(chain_path, roots_dir=None) -> dict:
    entries = read_chain(chain_path)
    dates = {}
    for entry in entries:
        dates[entry.get("date")] = dates.get(
            entry.get("date"), 0) + 1
    roots = []
    if roots_dir is not None:
        folder = Path(os.path.expanduser(str(roots_dir)))
        if folder.is_dir():
            for candidate in sorted(folder.glob("*.json")):
                try:
                    doc = json.loads(candidate.read_text(
                        encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if doc.get("format") == ROOT_FORMAT:
                    roots.append(
                        {"date": doc.get("date"),
                         "root_hash": doc.get("root_hash"),
                         "entry_count": doc.get("entry_count"),
                         "file": str(candidate)})
    return {
        "chain": str(chain_path),
        "entries": len(entries),
        "dates": dates,
        "head_capsule_id": entries[-1]["capsule_id"]
        if entries else None,
        "head_entry_hash": entries[-1]["entry_hash"]
        if entries else None,
        "roots": roots,
        "notes": [HONEST_LIMIT],
    }


def _fold_root(entry_hashes: list) -> str:
    """Fold one day of entry hashes into the daily root: a
    Merkle style fold. Adjacent hashes are paired and hashed;
    an odd last hash is paired with itself. An empty day folds
    the date itself, so an empty day still has a root."""
    level = list(entry_hashes)
    if not level:
        return sha256_bytes(b"second-desk-provenance-empty-day")
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(sha256_bytes(
                (left + right).encode("utf-8")))
        level = nxt
    return level[0]


def seal_day(chain_path, date: str, seed: bytes,
             roots_dir) -> dict:
    """Fold one day of the chain into its daily root artifact
    and sign it. The artifact is self contained: date, root
    hash, entry count, sequence range, the previous day root,
    the chain head at sealing time, the signer block with the
    full public key, and the signature. A static page can carry
    it and a mirror can copy it, byte for byte, with no other
    context."""
    entries = read_chain(chain_path)
    day = [e for e in entries if e.get("date") == date]
    previous_root = None
    folder = Path(os.path.expanduser(str(roots_dir)))
    if folder.is_dir():
        earlier = []
        for candidate in sorted(folder.glob("*.json")):
            try:
                doc = json.loads(candidate.read_text(
                    encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if doc.get("format") == ROOT_FORMAT \
                    and doc.get("date", "") < date:
                earlier.append(doc)
        if earlier:
            earlier.sort(key=lambda d: d["date"])
            previous_root = earlier[-1].get("root_hash")
    public = ed25519.public_key_from_seed(seed)
    root = {
        "format": ROOT_FORMAT,
        "version": 1,
        "date": date,
        "root_hash": _fold_root(
            [e["entry_hash"] for e in day]),
        "entry_count": len(day),
        "first_sequence": day[0]["sequence"] if day else None,
        "last_sequence": day[-1]["sequence"] if day else None,
        "previous_root_hash": previous_root,
        "chain_head_hash": entries[-1]["entry_hash"]
        if entries else GENESIS_HASH,
        "signer": signer_block(public),
        "public_key_fingerprint": ed25519.key_fingerprint(public),
        "generated_at": utc_now(),
    }
    body = {k: v for k, v in root.items() if k != "signature"}
    root["signature"] = ed25519.sign(
        seed, sha256_bytes(canonical_bytes(body)).encode(
            "utf-8")).hex()
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / ("%s.json" % date)
    target.write_text(json.dumps(root, indent=2) + "\n",
                      encoding="utf-8")
    return {"root": root, "file": str(target)}


def load_root(root_path) -> dict:
    path = Path(os.path.expanduser(str(root_path)))
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProvenanceError(
            "The root artifact at %s could not be read: %s"
            % (path, exc))
    if not isinstance(doc, dict) or \
            doc.get("format") != ROOT_FORMAT:
        raise ProvenanceError(
            "The file at %s is not a Provenance root artifact."
            % path)
    return doc


def verify_root_signature(root: dict) -> bool:
    try:
        public = bytes.fromhex(root["signer"]["public_key"])
        signature = bytes.fromhex(root["signature"])
        body = {k: v for k, v in root.items() if k != "signature"}
        message = sha256_bytes(
            canonical_bytes(body)).encode("utf-8")
        return ed25519.verify(public, message, signature)
    except (ValueError, KeyError):
        return False


def verify_chain(chain_path, roots=None,
                 trusted_public_key=None) -> dict:
    """Verify the whole chain: every entry hash link, every
    capsule in it, and every daily root artifact supplied.
    A root fails when its date does not match the entries it
    claims (the backdating case), when its fold does not match
    the entries, when its count or sequence range is off, or
    when its signature does not verify."""
    entries = read_chain(chain_path)
    verdict = {
        "provenance": __version__,
        "chain": str(chain_path),
        "verdict": "VERIFIED",
        "entries_checked": len(entries),
        "capsules": {"VERIFIED": 0, "FAILED": 0, "INVALID": 0},
        "checks": [],
        "errors": [],
        "notes": [HONEST_LIMIT],
    }

    def check(name, ok, detail):
        verdict["checks"].append(
            {"check": name, "ok": ok, "detail": detail})
        if not ok:
            verdict["errors"].append("%s: %s" % (name, detail))
        return ok

    previous_hash = GENESIS_HASH
    previous_capsule_id = None
    links_ok = True
    link_detail = "Every entry links to the entry before it."
    for position, entry in enumerate(entries, start=1):
        if entry.get("sequence") != position:
            links_ok = False
            link_detail = ("Entry at position %d claims "
                           "sequence %s. An entry was removed "
                           "or the chain was reordered."
                           % (position, entry.get("sequence")))
            break
        if entry.get("previous_entry_hash") != previous_hash \
                or entry.get("previous_capsule_id") \
                != previous_capsule_id:
            links_ok = False
            link_detail = ("Entry %d does not link to the "
                           "entry before it." % position)
            break
        if entry.get("entry_hash") != _entry_hash(
                previous_hash, entry.get("capsule_id", "")):
            links_ok = False
            link_detail = ("Entry %d has an entry hash that "
                           "does not recompute. The entry was "
                           "altered." % position)
            break
        capsule = entry.get("capsule") or {}
        if capsule.get("capsule_id") != entry.get("capsule_id"):
            links_ok = False
            link_detail = ("Entry %d holds a capsule whose id "
                           "is not the id the entry claims."
                           % position)
            break
        chain_block = capsule.get("chain") or {}
        if chain_block.get("sequence") != position \
                or chain_block.get("previous") \
                != previous_capsule_id \
                or entry.get("date") != chain_block.get("date"):
            links_ok = False
            link_detail = ("Entry %d and its capsule disagree "
                           "about the link." % position)
            break
        previous_hash = entry["entry_hash"]
        previous_capsule_id = entry["capsule_id"]
    check("entry_links", links_ok, link_detail)

    for entry in entries:
        result = verify_capsule(
            entry.get("capsule") or {},
            trusted_public_key=trusted_public_key,
            chain_entries=entries)
        verdict["capsules"][result["verdict"]] += 1
        if result["verdict"] != "VERIFIED":
            verdict["errors"].append(
                "capsule at sequence %s: %s"
                % (entry.get("sequence"),
                   "; ".join(result["errors"])))
    check("capsules", verdict["capsules"]["FAILED"] == 0
          and verdict["capsules"]["INVALID"] == 0,
          "Every capsule in the chain verifies."
          if verdict["capsules"]["FAILED"] == 0
          and verdict["capsules"]["INVALID"] == 0 else
          "At least one capsule in the chain does not verify.")

    for root in roots or []:
        label = "root %s" % root.get("date")
        if not verify_root_signature(root):
            check(label, False,
                  "The root signature does not verify against "
                  "the signer key inside the artifact.")
            continue
        if trusted_public_key is not None:
            trusted_hex = trusted_public_key.hex() \
                if isinstance(trusted_public_key, bytes) \
                else str(trusted_public_key).strip().lower()
            if str(root.get("signer", {}).get(
                    "public_key", "")).lower() != trusted_hex:
                check(label, False,
                      "The root was signed by a key that is "
                      "not the trusted key.")
                continue
        date = root.get("date")
        day = [e for e in entries if e.get("date") == date]
        day_dates = {e["capsule"].get("attested_at", "")[:10]
                     for e in day}
        if day_dates and day_dates != {date}:
            check(label, False,
                  "The root claims date %s but its entries "
                  "were attested on %s. A root cannot speak "
                  "for a day its entries do not belong to."
                  % (date, ", ".join(sorted(day_dates))))
            continue
        fold = _fold_root([e["entry_hash"] for e in day])
        ok = fold == root.get("root_hash") \
            and len(day) == root.get("entry_count") \
            and (not day or (
                day[0]["sequence"] == root.get("first_sequence")
                and day[-1]["sequence"]
                == root.get("last_sequence")))
        check(label, ok,
              "The root folds exactly the entries attested "
              "on %s." % date if ok else
              "The root does not match the entries attested "
              "on %s: the fold, the count, or the sequence "
              "range is off. The root was made from different "
              "entries than the chain holds." % date)

    if verdict["errors"]:
        verdict["verdict"] = "FAILED"
    return verdict


# ---------------------------------------------------------------------------
# tool facing wrappers (shared by the MCP server and the REST
# service, so argument handling lives in exactly one place)
# ---------------------------------------------------------------------------

def default_chain_path(chain_path=None):
    if chain_path:
        return chain_path
    return os.environ.get(CHAIN_ENV)


def default_roots_dir(roots_dir=None):
    if roots_dir:
        return roots_dir
    return os.environ.get(ROOTS_ENV)


def tool_attest_record(arguments: dict, seed: bytes) -> dict:
    chain_path = default_chain_path(arguments.get("chain_path"))
    result = attest_record(
        arguments.get("record"),
        arguments.get("source") or {},
        arguments.get("extract", ""),
        seed,
        retrieved_at=arguments.get("retrieved_at"),
        chain_path=chain_path)
    out = {"capsule": result["capsule"]}
    if result["chain_entry"] is not None:
        entry = result["chain_entry"]
        out["chain"] = {
            "file": str(chain_path),
            "sequence": entry["sequence"],
            "entry_hash": entry["entry_hash"],
            "date": entry["date"],
        }
    out["notes"] = [HONEST_LIMIT]
    return out


def tool_verify_capsule(arguments: dict) -> dict:
    capsule = arguments.get("capsule")
    if isinstance(capsule, str):
        try:
            capsule = json.loads(capsule)
        except json.JSONDecodeError:
            raise ProvenanceError(
                "capsule was given as text but is not JSON")
    chain_entries = None
    chain_path = default_chain_path(arguments.get("chain_path"))
    if chain_path:
        chain_entries = read_chain(chain_path)
    return verify_capsule(
        capsule,
        extract=arguments.get("extract"),
        trusted_public_key=arguments.get("trusted_public_key"),
        chain_entries=chain_entries)


def tool_verify_feed_sample(arguments: dict) -> dict:
    chain_entries = None
    chain_path = default_chain_path(arguments.get("chain_path"))
    if chain_path:
        chain_entries = read_chain(chain_path)
    return verify_feed_sample(
        arguments.get("items"),
        trusted_public_key=arguments.get("trusted_public_key"),
        chain_entries=chain_entries)


def tool_capsule_inspect(arguments: dict) -> dict:
    capsule = arguments.get("capsule")
    if isinstance(capsule, str):
        try:
            capsule = json.loads(capsule)
        except json.JSONDecodeError:
            raise ProvenanceError(
                "capsule was given as text but is not JSON")
    return inspect_capsule(capsule)


def tool_chain_status(arguments: dict) -> dict:
    chain_path = default_chain_path(arguments.get("chain_path"))
    if not chain_path:
        raise ProvenanceError(
            "No chain file. Pass chain_path or set %s."
            % CHAIN_ENV)
    return chain_status(
        chain_path,
        roots_dir=default_roots_dir(arguments.get("roots_dir")))


def tool_chain_verify(arguments: dict) -> dict:
    chain_path = default_chain_path(arguments.get("chain_path"))
    if not chain_path:
        raise ProvenanceError(
            "No chain file. Pass chain_path or set %s."
            % CHAIN_ENV)
    roots = []
    roots_dir = default_roots_dir(arguments.get("roots_dir"))
    if roots_dir:
        folder = Path(os.path.expanduser(str(roots_dir)))
        if folder.is_dir():
            for candidate in sorted(folder.glob("*.json")):
                try:
                    doc = json.loads(candidate.read_text(
                        encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(doc, dict) and \
                        doc.get("format") == ROOT_FORMAT:
                    roots.append(doc)
    for extra in arguments.get("roots") or []:
        if isinstance(extra, dict):
            roots.append(extra)
    return verify_chain(
        chain_path, roots=roots,
        trusted_public_key=arguments.get("trusted_public_key"))


def tool_chain_seal_day(arguments: dict, seed: bytes) -> dict:
    chain_path = default_chain_path(arguments.get("chain_path"))
    roots_dir = default_roots_dir(arguments.get("roots_dir"))
    if not chain_path or not roots_dir:
        raise ProvenanceError(
            "chain_seal_day needs a chain file and a roots "
            "folder. Pass chain_path and roots_dir, or set %s "
            "and %s." % (CHAIN_ENV, ROOTS_ENV))
    date = arguments.get("date") or _date_of(utc_now())
    result = seal_day(chain_path, date, seed, roots_dir)
    return {"root": result["root"], "file": result["file"],
            "notes": [HONEST_LIMIT]}
