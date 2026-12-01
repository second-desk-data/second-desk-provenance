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

from . import (CAPSULE_FORMAT, CHAIN_FORMAT, EXPORT_FORMAT,
               HONEST_LIMIT, HONEST_LIMIT_V2, RECORD_TYPES,
               ROOT_FORMAT, __version__)
from . import ed25519
from .errors import ProvenanceError

SIGNING_KEY_ENV = "PROVENANCE_SIGNING_KEY"
CHAIN_ENV = "PROVENANCE_CHAIN"
ROOTS_ENV = "PROVENANCE_ROOTS"

GENESIS_HASH = "0" * 64

# The payload keys each version 2 record type must carry.
# FACT is the version 1 shape under its envelope name: any
# JSON object. The other three are the shapes the lanes that
# write them agreed to fill in full.
PAYLOAD_REQUIRED = {
    "FACT": (),
    "OBLIGATION": ("entity", "obligation", "due_date",
                   "source", "stakes"),
    "SOURCE": ("register_id", "name", "holder", "level",
               "url", "contents", "access_method", "cadence",
               "scale", "scale_basis",
               "has_dated_obligations", "adapter_status",
               "legal_note"),
    "EXPERIENCE": ("title", "what_happened", "outcome"),
}

# Closed vocabularies inside the SOURCE payload, defined by
# the source register the entries come from. scale_basis says
# what the scale number rests on: the holder own claim, a
# count of what we actually hold, or honestly unknown. A
# single scale field cannot carry that distinction, and a
# scale quoted without its basis reads as more certain than
# it is.
SOURCE_LEVELS = ("federal", "state", "local", "web_layer",
                 "international")
SOURCE_SCALE_BASES = ("holder_stated", "held_count",
                      "unknown")


def normalize_record_type(value) -> str:
    """Record types are written in the envelope in capital
    letters. A caller may hand one in any case; what gets
    sealed is the canonical capital form."""
    text = str(value or "FACT").strip().upper()
    if text not in RECORD_TYPES:
        raise ProvenanceError(
            "record_type must be one of %s"
            % ", ".join(RECORD_TYPES))
    return text


def payload_shape_errors(record_type: str, payload) -> list:
    """The per type payload shape check, shared by attestation
    (which refuses to sign a malformed payload) and by
    verification (which reports the same gaps as structure
    errors)."""
    if not isinstance(payload, dict):
        return ["payload is missing or is not an object"]
    errors = []
    for key in PAYLOAD_REQUIRED.get(record_type, ()):
        if key not in payload:
            errors.append(
                "payload for record type %s is missing %s"
                % (record_type, key))
    if record_type == "SOURCE":
        if "level" in payload \
                and payload["level"] not in SOURCE_LEVELS:
            errors.append(
                "payload for record type SOURCE has a level "
                "outside %s" % ", ".join(SOURCE_LEVELS))
        if "scale_basis" in payload \
                and payload["scale_basis"] \
                not in SOURCE_SCALE_BASES:
            errors.append(
                "payload for record type SOURCE has a "
                "scale_basis outside %s"
                % ", ".join(SOURCE_SCALE_BASES))
    return errors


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


def build_capsule_v2(payload, source: dict, extracts,
                     retrieved_at: str, seed: bytes,
                     record_type: str = "FACT",
                     author_previous=None,
                     chain_link: dict | None = None,
                     attested_at: str | None = None) -> dict:
    """Seal one payload into a signed version 2 capsule: the
    unified envelope. One envelope carries every record type:
    the payload, the hashes of the source extracts it rests
    on, the source reference, the retrieval timestamp, the
    author previous capsule link, and the signature of the
    author key. The extracts are hashed, never stored, exactly
    as in version 1.

    author_previous is the capsule id of the same author
    capsule before this one, or None for an author first
    capsule. It sits inside the sealed body, so a swapped or
    removed link breaks the capsule id the signature covers.
    """
    record_type = normalize_record_type(record_type)
    shape_errors = payload_shape_errors(record_type, payload)
    if shape_errors:
        raise ProvenanceError("; ".join(shape_errors))
    if not isinstance(source, dict) or not source.get("name") \
            or not source.get("locator"):
        raise ProvenanceError(
            "source must be an object with at least a name and "
            "a locator")
    if isinstance(extracts, (str, bytes)):
        extracts = [extracts]
    extracts = list(extracts or [])
    if not extracts:
        raise ProvenanceError(
            "a capsule rests on at least one source extract; "
            "pass the extract it was captured from")
    if author_previous is not None and (
            not isinstance(author_previous, str)
            or len(author_previous) != 64):
        raise ProvenanceError(
            "author_previous must be a capsule id (64 hex "
            "characters) or None")
    public = ed25519.public_key_from_seed(seed)
    capsule = {
        "format": CAPSULE_FORMAT,
        "version": 2,
        "record_type": record_type,
        "payload": payload,
        "payload_hash": sha256_bytes(canonical_bytes(payload)),
        "source": {
            "name": source["name"],
            "locator": source["locator"],
            "record_id": source.get("record_id"),
        },
        "extract_hashes": [
            sha256_bytes(extract_bytes(e)) for e in extracts],
        "retrieved_at": retrieved_at,
        "attested_at": attested_at or utc_now(),
        "author_previous": author_previous,
        "signer": signer_block(public),
    }
    if chain_link is not None:
        capsule["chain"] = chain_link
    capsule["capsule_id"] = capsule_id_of(capsule)
    capsule["signature"] = ed25519.sign(
        seed, capsule["capsule_id"].encode("utf-8")).hex()
    return capsule


def capsule_record_type(capsule) -> str:
    """The record type of a capsule of either version. A
    version 1 capsule predates the type field and is a FACT
    capsule by definition."""
    if isinstance(capsule, dict) \
            and capsule.get("version") == 2:
        return str(capsule.get("record_type") or "FACT")
    return "FACT"


def capsule_payload(capsule):
    """The payload of a capsule of either version: the record
    field in version 1, the payload field in version 2."""
    if not isinstance(capsule, dict):
        return None
    if capsule.get("version") == 2:
        return capsule.get("payload")
    return capsule.get("record")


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
    payload = capsule_payload(capsule)
    version = capsule.get("version")
    view = {
        "readable": True,
        "format": capsule.get("format"),
        "version": version,
        "record_type": capsule_record_type(capsule),
        "capsule_id": capsule.get("capsule_id"),
        "record_fields": sorted(payload.keys())
        if isinstance(payload, dict) else None,
        "source": {"name": source.get("name"),
                   "locator": source.get("locator"),
                   "record_id": source.get("record_id")},
        "retrieved_at": capsule.get("retrieved_at"),
        "attested_at": capsule.get("attested_at"),
        "signer": {"algorithm": signer.get("algorithm"),
                   "public_key": signer.get("public_key"),
                   "key_id": signer.get("key_id")},
        "chain": {"sequence": chain.get("sequence"),
                  "previous": chain.get("previous"),
                  "date": chain.get("date")} if chain else None,
        "has_signature": bool(capsule.get("signature")),
    }
    if version == 2:
        view["payload_fields"] = view["record_fields"]
        view["payload_hash"] = capsule.get("payload_hash")
        view["extract_hashes"] = capsule.get("extract_hashes")
        view["author_previous"] = capsule.get("author_previous")
        limit = HONEST_LIMIT_V2
    else:
        view["record_hash"] = capsule.get("record_hash")
        view["extract_hash"] = capsule.get("extract_hash")
        limit = HONEST_LIMIT
    view["note"] = "Inspection reads the claims. Run " \
                   "verify_capsule for the checked verdict. " \
                   + limit
    return view


def _structure_errors(capsule) -> list:
    errors = []
    if not isinstance(capsule, dict):
        return ["capsule is not a JSON object"]
    if capsule.get("format") != CAPSULE_FORMAT:
        errors.append("format is not %s" % CAPSULE_FORMAT)
    version = capsule.get("version")
    if version not in (1, 2):
        errors.append("version is not 1 or 2")
        return errors
    if version == 1:
        if not isinstance(capsule.get("record"), dict):
            errors.append("record is missing or is not an "
                          "object")
        for field in ("record_hash", "extract_hash",
                      "retrieved_at", "attested_at",
                      "capsule_id", "signature"):
            if not capsule.get(field):
                errors.append("%s is missing" % field)
    else:
        record_type = capsule.get("record_type")
        if record_type not in RECORD_TYPES:
            errors.append(
                "record_type is not one of %s"
                % ", ".join(RECORD_TYPES))
        else:
            errors.extend(payload_shape_errors(
                record_type, capsule.get("payload")))
        hashes = capsule.get("extract_hashes")
        if not isinstance(hashes, list) or not hashes \
                or not all(isinstance(h, str)
                           and len(h) == 64 for h in hashes):
            errors.append(
                "extract_hashes must be a non empty list of "
                "SHA-256 hashes")
        if "author_previous" not in capsule:
            errors.append("author_previous is missing")
        elif capsule["author_previous"] is not None and (
                not isinstance(capsule["author_previous"], str)
                or len(capsule["author_previous"]) != 64):
            errors.append(
                "author_previous must be a capsule id or null")
        for field in ("payload_hash", "retrieved_at",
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


def verify_capsule(capsule, extract=None, extracts=None,
                   trusted_public_key=None,
                   chain_entries=None) -> dict:
    """Verify one capsule and return the verdict object: the
    verdict, every check that ran with its result, and the
    evidence trail in one response. This is the response a
    public verify page renders, so nothing a page needs lives
    anywhere else.

    Version 1 capsules verify under the version 1 rules.
    Version 2 capsules verify under the envelope rules: the
    payload hash, every supplied extract against the sealed
    extract hashes, and the author link against the author
    chain when a chain is supplied.

    Checks: structure, record or payload hash, extract hash
    or hashes (when extracts are supplied), capsule id,
    signature, signer trust (when a trusted public key is
    supplied), author link (version 2, when a chain is
    supplied), and the chain link (when chain entries are
    supplied and the capsule carries a chain block).
    """
    version = capsule.get("version") \
        if isinstance(capsule, dict) else None
    verdict = {
        "provenance": __version__,
        "format": capsule.get("format")
        if isinstance(capsule, dict) else None,
        "version": version,
        "record_type": capsule_record_type(capsule)
        if isinstance(capsule, dict) else None,
        "capsule_id": capsule.get("capsule_id")
        if isinstance(capsule, dict) else None,
        "verdict": "INVALID",
        "checks": [],
        "errors": [],
        "notes": [HONEST_LIMIT_V2 if version == 2
                  else HONEST_LIMIT],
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

    if version == 2:
        payload_matches = sha256_bytes(
            canonical_bytes(capsule["payload"])) \
            == capsule["payload_hash"]
        check(
            "payload_hash", payload_matches,
            "The payload as presented hashes to the recorded "
            "payload_hash." if payload_matches else
            "The payload as presented does not hash to the "
            "recorded payload_hash. The payload was altered "
            "after attestation, or the wrong payload was "
            "supplied.")

        supplied = extracts
        if supplied is None and extract is not None:
            supplied = [extract]
        if supplied is not None:
            if isinstance(supplied, (str, bytes)):
                supplied = [supplied]
            sealed_hashes = capsule["extract_hashes"]
            supplied_hashes = [
                sha256_bytes(extract_bytes(item))
                for item in supplied]
            matched = [h for h in supplied_hashes
                       if h in sealed_hashes]
            extracts_ok = len(matched) == len(supplied_hashes)
            check(
                "extract_hashes", extracts_ok,
                "Every supplied source extract hashes to one "
                "of the sealed extract hashes (%d of %d sealed "
                "extracts covered)."
                % (len(set(matched)), len(sealed_hashes))
                if extracts_ok else
                "A supplied source extract does not hash to "
                "any of the sealed extract hashes. This record "
                "did not rest on that extract, or the extract "
                "was altered.")
        else:
            verdict["checks"].append(
                {"check": "extract_hashes", "ok": None,
                 "detail": "Not checked: no source extracts "
                           "were supplied with this "
                           "verification."})
    else:
        record_matches = sha256_bytes(
            canonical_bytes(capsule["record"])) \
            == capsule["record_hash"]
        check(
            "record_hash", record_matches,
            "The record as presented hashes to the recorded "
            "record_hash." if record_matches else
            "The record as presented does not hash to the "
            "recorded record_hash. The record was altered "
            "after attestation, or the wrong record was "
            "supplied.")

        if extract is not None:
            extract_ok = sha256_bytes(extract_bytes(extract)) \
                == capsule["extract_hash"]
            check("extract_hash", extract_ok,
                  "The supplied source extract hashes to the "
                  "recorded extract_hash." if extract_ok else
                  "The supplied source extract does not hash "
                  "to the recorded extract_hash. This record "
                  "did not come from that extract, or the "
                  "extract was altered.")
        else:
            verdict["checks"].append(
                {"check": "extract_hash", "ok": None,
                 "detail": "Not checked: no source extract "
                           "was supplied with this "
                           "verification."})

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

    if version == 2:
        if chain_entries is not None:
            own_entry = None
            for candidate in chain_entries:
                if candidate.get("capsule_id") == \
                        capsule["capsule_id"]:
                    own_entry = candidate
                    break
            if own_entry is None:
                verdict["checks"].append(
                    {"check": "author_link", "ok": None,
                     "detail": "Not checked: this capsule is "
                               "not an entry in the chain "
                               "supplied, so its author link "
                               "has nothing to be checked "
                               "against."})
            else:
                author = capsule["signer"].get("key_id")
                expected = None
                for candidate in sorted(
                        chain_entries,
                        key=lambda e: e.get("sequence") or 0):
                    if (candidate.get("sequence") or 0) >= \
                            (own_entry.get("sequence") or 0):
                        break
                    other = candidate.get("capsule") or {}
                    other_signer = other.get("signer") or {}
                    if other_signer.get("key_id") == author:
                        expected = candidate.get("capsule_id")
                claimed = capsule.get("author_previous")
                check(
                    "author_link", claimed == expected,
                    "The capsule links back to its author "
                    "previous capsule in the chain."
                    if claimed == expected else
                    "The capsule claims author_previous %s "
                    "but the chain holds %s as this author "
                    "previous capsule. The link was swapped, "
                    "removed, or forged."
                    % (claimed, expected))
        else:
            verdict["checks"].append(
                {"check": "author_link", "ok": None,
                 "detail": "Not checked: no chain was "
                           "supplied, so the author link has "
                           "nothing to be checked against. "
                           "The link itself is sealed in the "
                           "capsule body and covered by the "
                           "capsule id check."})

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
        # A feed sample is a sample of facts. A version 2
        # capsule of any other type does not belong in one.
        if isinstance(capsule, dict) \
                and capsule.get("version") == 2 \
                and capsule_record_type(capsule) != "FACT":
            results.append(
                {"index": index,
                 "capsule_id": capsule.get("capsule_id"),
                 "verdict": "FAILED",
                 "errors": ["this capsule is a %s capsule; "
                            "feed samples carry FACT capsules "
                            "only"
                            % capsule_record_type(capsule)]})
            counts["FAILED"] += 1
            continue
        # The record inside the capsule is what was attested.
        # When the item also carries a record of its own, it
        # must be the same record, or the sample does not match
        # its receipts.
        if "record" in item and item["record"] != \
                capsule_payload(capsule):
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
            extracts=item.get("extracts"),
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
                  chain_path=None, version: int = 1,
                  record_type: str = "FACT", extracts=None,
                  author_previous=None) -> dict:
    """Attest one record: build its capsule and, when a chain
    path is given, append it to that chain. Returns the capsule
    and, for a chained attestation, the chain entry.

    version picks the envelope: 1 seals the version 1 capsule
    (the library default, unchanged for existing callers), 2
    seals the unified envelope with a record type and an
    author link. For a chained version 2 attestation the
    author link is read from the chain itself: the last entry
    signed by this same key. For an unchained one the caller
    may pass author_previous, and an author first capsule
    passes None.
    """
    if retrieved_at is None:
        retrieved_at = utc_now()
    attested_at = utc_now()
    link = None
    previous_entry_hash = None
    sequence = None
    path = None
    entries = []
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
    if version == 2:
        if chain_path is not None:
            public = ed25519.public_key_from_seed(seed)
            author = ed25519.key_id(public)
            author_previous = None
            for entry in entries:
                other = entry.get("capsule") or {}
                other_signer = other.get("signer") or {}
                if other_signer.get("key_id") == author:
                    author_previous = entry.get("capsule_id")
        sealed_extracts = extracts
        if sealed_extracts is None:
            sealed_extracts = [extract] \
                if extract is not None else []
        capsule = build_capsule_v2(
            record, source, sealed_extracts, retrieved_at,
            seed, record_type=record_type,
            author_previous=author_previous, chain_link=link,
            attested_at=attested_at)
    elif version == 1:
        capsule = build_capsule(record, source, extract,
                                retrieved_at, seed,
                                chain_link=link,
                                attested_at=attested_at)
    else:
        raise ProvenanceError("version must be 1 or 2")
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
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / ("%s.json" % date)
    if target.is_file():
        raise ProvenanceError(
            "A root artifact for %s already exists at %s. A "
            "root is sealed once; it is never quietly replaced."
            % (date, target))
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
        # A root speaks for the entries inside the sequence
        # range it declares, and for no others. Entries a
        # chain gains later the same day, after the root was
        # sealed, stand on their own links and signatures
        # until a later root chains back to this one; they do
        # not reach back and change what this root says.
        first_seq = root.get("first_sequence")
        last_seq = root.get("last_sequence")
        if root.get("entry_count"):
            ranged = sorted(
                (e for e in entries
                 if isinstance(e.get("sequence"), int)
                 and isinstance(first_seq, int)
                 and isinstance(last_seq, int)
                 and first_seq <= e["sequence"] <= last_seq),
                key=lambda e: e["sequence"])
        else:
            ranged = []
        ranged_dates = {
            (e.get("capsule") or {}).get(
                "attested_at", "")[:10]
            for e in ranged}
        if ranged_dates and ranged_dates != {date}:
            check(label, False,
                  "The root claims date %s but its entries "
                  "were attested on %s. A root cannot speak "
                  "for a day its entries do not belong to."
                  % (date, ", ".join(sorted(ranged_dates))))
            continue
        fold = _fold_root([e["entry_hash"] for e in ranged])
        ok = fold == root.get("root_hash") \
            and len(ranged) == (root.get("entry_count") or 0) \
            and (not ranged or (
                ranged[0]["sequence"] == first_seq
                and ranged[-1]["sequence"] == last_seq))
        check(label, ok,
              "The root folds exactly the entries in the "
              "sequence range it declares for %s." % date
              if ok else
              "The root does not match the entries in the "
              "sequence range it declares for %s: the fold, "
              "the count, or the range is off. The root was "
              "made from different entries than the chain "
              "holds." % date)

    if verdict["errors"]:
        verdict["verdict"] = "FAILED"
    return verdict


# ---------------------------------------------------------------------------
# the gate: export
# ---------------------------------------------------------------------------

def export_author(chain_path, author=None, roots_dir=None) -> dict:
    """Export everything one author has written into one
    portable bundle: every capsule by that author key, in
    chain order, the author public key document, and the
    daily root artifacts for the dates those capsules carry.
    The bundle carries its capsule count and a fold over the
    capsule ids, so a capsule dropped from the bundle is
    detectable by anyone holding it.

    author is a key id or a public key hex. When it is not
    given, the author of the chain first capsule is exported:
    the common case, one author and one chain.
    """
    entries = read_chain(chain_path)
    if not entries:
        raise ProvenanceError(
            "The chain at %s holds no entries, so there is "
            "nothing to export." % chain_path)
    if author is None:
        first_signer = (entries[0].get("capsule") or {}) \
            .get("signer") or {}
        author = first_signer.get("key_id")
    mine = []
    for entry in entries:
        capsule = entry.get("capsule") or {}
        signer = capsule.get("signer") or {}
        if author in (signer.get("key_id"),
                      signer.get("public_key")):
            mine.append(entry)
    if not mine:
        raise ProvenanceError(
            "No capsule in the chain was signed by author %s."
            % author)
    public = bytes.fromhex(
        mine[0]["capsule"]["signer"]["public_key"])
    roots = []
    if roots_dir is not None:
        folder = Path(os.path.expanduser(str(roots_dir)))
        for date in sorted({e.get("date") for e in mine}):
            candidate = folder / ("%s.json" % date)
            if candidate.is_file():
                try:
                    doc = json.loads(candidate.read_text(
                        encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(doc, dict) and \
                        doc.get("format") == ROOT_FORMAT:
                    roots.append(doc)
    return {
        "format": EXPORT_FORMAT,
        "version": 1,
        "author": public_key_document(public),
        "exported_at": utc_now(),
        "capsule_count": len(mine),
        "capsules_fold": _fold_root(
            [e["capsule_id"] for e in mine]),
        "capsules": [e["capsule"] for e in mine],
        "roots": roots,
        "notes": [HONEST_LIMIT_V2],
    }


def _bundle_chain_entries(capsules) -> list:
    """Rebuild chain style entries from the capsules in an
    export bundle, so the ordinary capsule checks (the author
    link above all) run against the bundle exactly as they
    run against a chain file."""
    entries = []
    for capsule in capsules:
        if not isinstance(capsule, dict):
            continue
        chain_block = capsule.get("chain") or {}
        entries.append({
            "sequence": chain_block.get("sequence"),
            "date": chain_block.get("date"),
            "capsule_id": capsule.get("capsule_id"),
            "previous_capsule_id": chain_block.get("previous"),
            "capsule": capsule,
        })
    return entries


def verify_export(bundle, trusted_public_key=None) -> dict:
    """Verify an export bundle on its own: the bundle shape,
    the capsule count and the fold over the capsule ids (a
    dropped capsule breaks both), the author consistency of
    every capsule, every capsule verdict, the author links
    across the bundle, and every root artifact it carries
    (signature, trust, and the fold wherever the bundle holds
    the whole sequence range the root declares, counting from
    the start of the chain)."""
    verdict = {
        "provenance": __version__,
        "format": bundle.get("format")
        if isinstance(bundle, dict) else None,
        "verdict": "INVALID",
        "checks": [],
        "errors": [],
        "capsules": {"VERIFIED": 0, "FAILED": 0, "INVALID": 0},
        "notes": [HONEST_LIMIT_V2],
    }

    def check(name, ok, detail):
        verdict["checks"].append(
            {"check": name, "ok": ok, "detail": detail})
        if ok is False:
            verdict["errors"].append("%s: %s" % (name, detail))
        return ok

    if not isinstance(bundle, dict) \
            or bundle.get("format") != EXPORT_FORMAT:
        check("structure", False,
              "This is not a Provenance export bundle.")
        return verdict
    capsules = bundle.get("capsules")
    author_doc = bundle.get("author") or {}
    if not isinstance(capsules, list) \
            or not author_doc.get("public_key"):
        check("structure", False,
              "The bundle has no capsule list or no author "
              "public key.")
        return verdict
    check("structure", True,
          "Bundle format, author key, and capsule list are "
          "present.")

    count_ok = bundle.get("capsule_count") == len(capsules)
    check("capsule_count", count_ok,
          "The bundle holds the %s capsules it claims."
          % len(capsules) if count_ok else
          "The bundle claims %s capsules and holds %s. A "
          "capsule was dropped or added after export."
          % (bundle.get("capsule_count"), len(capsules)))

    ids = [c.get("capsule_id") if isinstance(c, dict) else None
           for c in capsules]
    fold_ok = bundle.get("capsules_fold") == _fold_root(ids) \
        if all(ids) else False
    check("capsules_fold", fold_ok,
          "The fold over the capsule ids recomputes. The "
          "bundle holds the capsules it was exported with, "
          "in order." if fold_ok else
          "The fold over the capsule ids does not recompute. "
          "A capsule was dropped, added, or reordered after "
          "export.")

    author_key = author_doc.get("public_key")
    consistent = all(
        isinstance(c, dict)
        and (c.get("signer") or {}).get("public_key")
        == author_key
        for c in capsules)
    check("author_consistency", consistent,
          "Every capsule in the bundle was signed by the "
          "bundle author key." if consistent else
          "A capsule in the bundle was signed by a different "
          "key than the bundle author.")

    entries = _bundle_chain_entries(capsules)
    for capsule in capsules:
        result = verify_capsule(
            capsule,
            trusted_public_key=trusted_public_key
            or author_key,
            chain_entries=entries)
        verdict["capsules"][result["verdict"]] += 1
        if result["verdict"] != "VERIFIED":
            verdict["errors"].append(
                "capsule %s: %s"
                % (capsule.get("capsule_id")
                   if isinstance(capsule, dict) else None,
                   "; ".join(result["errors"])))
    check("capsules",
          verdict["capsules"]["FAILED"] == 0
          and verdict["capsules"]["INVALID"] == 0,
          "Every capsule in the bundle verifies."
          if verdict["capsules"]["FAILED"] == 0
          and verdict["capsules"]["INVALID"] == 0 else
          "At least one capsule in the bundle does not "
          "verify.")

    # Root artifacts: entry hashes recompute only from the
    # start of the chain, so the fold check runs when the
    # bundle carries a gapless run of entries from sequence 1
    # covering the root range. Otherwise the root is checked
    # for signature and trust, and the fold is reported as
    # not checked, never as passed.
    by_sequence = {}
    for capsule in capsules:
        if not isinstance(capsule, dict):
            continue
        chain_block = capsule.get("chain") or {}
        if isinstance(chain_block.get("sequence"), int):
            by_sequence[chain_block["sequence"]] = capsule
    entry_hashes = {}
    previous_hash = GENESIS_HASH
    sequence = 1
    while sequence in by_sequence:
        capsule_id = by_sequence[sequence].get("capsule_id")
        entry_hashes[sequence] = _entry_hash(
            previous_hash, capsule_id or "")
        previous_hash = entry_hashes[sequence]
        sequence += 1
    for root in bundle.get("roots") or []:
        label = "root %s" % root.get("date")
        if not verify_root_signature(root):
            check(label, False,
                  "The root signature does not verify "
                  "against the signer key inside the artifact.")
            continue
        # A root is sealed by whoever runs the chain, which
        # is not always the author being exported: on a
        # multi author chain the sealer and the exporter can
        # be different keys. The signature above already
        # proves the root is authentic to the signer named
        # inside it. Trust is enforced only when the caller
        # named a trusted key; otherwise the root signer is
        # reported in the fold check details, never hidden.
        if trusted_public_key is not None:
            trusted_hex = trusted_public_key.hex() \
                if isinstance(trusted_public_key, bytes) \
                else str(trusted_public_key).strip().lower()
            if str((root.get("signer") or {}).get(
                    "public_key", "")).lower() != trusted_hex:
                check(label, False,
                      "The root was signed by a key that is "
                      "not the trusted key.")
                continue
        root_signer = (root.get("signer") or {}).get(
            "key_id", "an unnamed key")
        first_seq = root.get("first_sequence")
        last_seq = root.get("last_sequence")
        count = root.get("entry_count") or 0
        if count == 0:
            check(label,
                  root.get("root_hash") == _fold_root([]),
                  "The empty day root folds the empty day."
                  if root.get("root_hash") == _fold_root([])
                  else "The empty day root hash does not "
                       "recompute.")
            continue
        covered = isinstance(first_seq, int) \
            and isinstance(last_seq, int) \
            and all(s in entry_hashes
                    for s in range(first_seq, last_seq + 1)) \
            and all(
                (by_sequence[s].get("chain") or {}).get("date")
                == root.get("date")
                for s in range(first_seq, last_seq + 1))
        if not covered:
            verdict["checks"].append(
                {"check": label, "ok": None,
                 "detail": "Signature verified; the root was "
                           "sealed by key %s. The fold was "
                           "not checked: the bundle does not "
                           "carry the whole sequence range "
                           "this root declares, counting from "
                           "the start of the chain."
                           % root_signer})
            continue
        fold = _fold_root([entry_hashes[s] for s in range(
            first_seq, last_seq + 1)])
        check(label, fold == root.get("root_hash")
              and (last_seq - first_seq + 1) == count,
              "The root, sealed by key %s, folds exactly the "
              "bundle entries in the range it declares."
              % root_signer
              if fold == root.get("root_hash")
              and (last_seq - first_seq + 1) == count else
              "The root fold does not match the bundle "
              "entries in the range it declares.")

    if verdict["errors"]:
        verdict["verdict"] = "FAILED"
    else:
        verdict["verdict"] = "VERIFIED"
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
    # The tool surface seals the unified envelope by default:
    # version 2, record type FACT unless one is named. Pass
    # version 1 to mint a version 1 capsule. The payload may
    # arrive under payload (the envelope name) or record (the
    # version 1 name); both name the same argument.
    version = arguments.get("version", 2)
    payload = arguments.get("payload")
    if payload is None:
        payload = arguments.get("record")
    extracts = arguments.get("extracts")
    if version == 2 and extracts is None \
            and "extract" not in arguments:
        # A version 2 capsule rests on named extracts. With
        # none supplied there is nothing to seal against, and
        # the builder refuses rather than sealing an empty
        # extract the caller never captured.
        extracts = []
    result = attest_record(
        payload,
        arguments.get("source") or {},
        arguments.get("extract", ""),
        seed,
        retrieved_at=arguments.get("retrieved_at"),
        chain_path=chain_path,
        version=version,
        record_type=arguments.get("record_type", "FACT"),
        extracts=extracts,
        author_previous=arguments.get("author_previous"))
    out = {"capsule": result["capsule"]}
    if result["chain_entry"] is not None:
        entry = result["chain_entry"]
        out["chain"] = {
            "file": str(chain_path),
            "sequence": entry["sequence"],
            "entry_hash": entry["entry_hash"],
            "date": entry["date"],
        }
    out["notes"] = [HONEST_LIMIT_V2 if version == 2
                    else HONEST_LIMIT]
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
        extracts=arguments.get("extracts"),
        trusted_public_key=arguments.get("trusted_public_key"),
        chain_entries=chain_entries)


def tool_export_author(arguments: dict) -> dict:
    chain_path = default_chain_path(arguments.get("chain_path"))
    if not chain_path:
        raise ProvenanceError(
            "No chain file. Pass chain_path or set %s."
            % CHAIN_ENV)
    return export_author(
        chain_path,
        author=arguments.get("author"),
        roots_dir=default_roots_dir(arguments.get("roots_dir")))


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
