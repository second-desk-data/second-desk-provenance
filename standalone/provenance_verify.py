#!/usr/bin/env python3
"""Second Desk Provenance: the standalone verifier.

One file. Standard library only. No imports from the
Provenance package, no server, no account, no network. Copy
this file anywhere, run it with a capsule or an export bundle
and the author public key, and it prints the verdict with the
full evidence trail: the same checks the server runs, from
the open format definition in FORMAT.md alone.

    python3 provenance_verify.py capsule.json \
        --public-key-file seconddesk-provenance.pub.json
    python3 provenance_verify.py export.json \
        --public-key 08ed9cd0...
    python3 provenance_verify.py capsule.json \
        --extract extract.txt

Exit code 0 when the verdict is VERIFIED, 1 otherwise.

The honest limit travels with every verdict this file
prints: a capsule proves the record matches the source
extracts captured at the time stamped on it, and that it
sits where its author chain says it sits. It does not prove
the source itself was right, and it does not prove that the
lesson in an experience record is true, only that its author
wrote it, signed it, and has not quietly rewritten it since.
"""

import argparse
import hashlib
import json
import sys

CAPSULE_FORMAT = "second-desk-provenance-capsule"
EXPORT_FORMAT = "second-desk-provenance-export"
ROOT_FORMAT = "second-desk-provenance-root"
RECORD_TYPES = ("FACT", "OBLIGATION", "SOURCE", "EXPERIENCE")
GENESIS_HASH = "0" * 64

HONEST_LIMIT = (
    "A capsule proves the record matches the source extract "
    "captured at the time stamped on it. It does not prove "
    "the source itself was right.")
HONEST_LIMIT_V2 = (
    "A capsule proves the record matches the source extracts "
    "captured at the time stamped on it, and that it sits "
    "where its author chain says it sits. It does not prove "
    "the source itself was right, and it does not prove that "
    "the lesson in an experience record is true, only that "
    "its author wrote it, signed it, and has not quietly "
    "rewritten it since.")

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

SOURCE_LEVELS = ("federal", "state", "local", "web_layer",
                 "international")
SOURCE_SCALE_BASES = ("holder_stated", "held_count",
                      "unknown")


# ---------------------------------------------------------------------------
# Ed25519 verification, RFC 8032, pure Python. Verification
# only: this file never signs anything.
# ---------------------------------------------------------------------------

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _hint(data):
    return int.from_bytes(_sha512(data), "little")


def _inv(x):
    return pow(x, _Q - 2, _Q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, (_BX * _BY) % _Q)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _Q
    b = (p[1] + p[0]) * (q[1] + q[0]) % _Q
    c = 2 * _D * p[3] * q[3] % _Q
    d = 2 * p[2] * q[2] % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _point_double(p):
    a = p[0] * p[0] % _Q
    b = p[1] * p[1] % _Q
    c = 2 * p[2] * p[2] % _Q
    d = (-a) % _Q
    e = (p[0] + p[1]) * (p[0] + p[1]) - a - b
    e %= _Q
    g = (d + b) % _Q
    f = (g - c) % _Q
    h = (d - b) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _scalarmult(p, e):
    result = _IDENTITY
    addend = p
    while e > 0:
        if e & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        e >>= 1
    return result


def _point_encode(p):
    zinv = _inv(p[2])
    x = p[0] * zinv % _Q
    y = p[1] * zinv % _Q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8))
        for i in range(32))


def _point_decode(data):
    if len(data) != 32:
        raise ValueError("encoded point must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = (data[31] >> 7) & 1
    if y >= _Q:
        raise ValueError("point y coordinate out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise ValueError("point is not on the curve")
    return (x, y, 1, (x * y) % _Q)


def ed25519_verify(public, message, signature):
    try:
        if len(public) != 32 or len(signature) != 64:
            return False
        a_point = _point_decode(public)
        r_enc = signature[:32]
        r_point = _point_decode(r_enc)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = _hint(r_enc + public + message) % _L
        left = _scalarmult(_B, s)
        right = _point_add(r_point, _scalarmult(a_point, k))
        return _point_encode(left) == _point_encode(right)
    except (ValueError, IndexError):
        return False


# ---------------------------------------------------------------------------
# format primitives
# ---------------------------------------------------------------------------

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(obj):
    text = json.dumps(obj, sort_keys=True,
                      separators=(",", ":"),
                      ensure_ascii=False)
    return text.encode("utf-8")


def capsule_id_of(body):
    trimmed = {k: v for k, v in body.items()
               if k not in ("capsule_id", "signature")}
    return sha256_bytes(canonical_bytes(trimmed))


def fold_root(hashes):
    level = list(hashes)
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


def entry_hash(previous_entry_hash, capsule_id):
    return sha256_bytes(
        (previous_entry_hash + capsule_id).encode("utf-8"))


def record_type_of(capsule):
    if isinstance(capsule, dict) \
            and capsule.get("version") == 2:
        return str(capsule.get("record_type") or "FACT")
    return "FACT"


def payload_of(capsule):
    if not isinstance(capsule, dict):
        return None
    if capsule.get("version") == 2:
        return capsule.get("payload")
    return capsule.get("record")


def payload_shape_errors(record_type, payload):
    if not isinstance(payload, dict):
        return ["payload is missing or is not an object"]
    errors = ["payload for record type %s is missing %s"
              % (record_type, key)
              for key in PAYLOAD_REQUIRED.get(record_type, ())
              if key not in payload]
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


def structure_errors(capsule):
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
            errors.append("record_type is not one of %s"
                          % ", ".join(RECORD_TYPES))
        else:
            errors.extend(payload_shape_errors(
                record_type, capsule.get("payload")))
        hashes = capsule.get("extract_hashes")
        if not isinstance(hashes, list) or not hashes \
                or not all(isinstance(h, str)
                           and len(h) == 64 for h in hashes):
            errors.append("extract_hashes must be a non "
                          "empty list of SHA-256 hashes")
        if "author_previous" not in capsule:
            errors.append("author_previous is missing")
        elif capsule["author_previous"] is not None and (
                not isinstance(capsule["author_previous"], str)
                or len(capsule["author_previous"]) != 64):
            errors.append("author_previous must be a capsule "
                          "id or null")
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


# ---------------------------------------------------------------------------
# capsule verification
# ---------------------------------------------------------------------------

def verify_capsule(capsule, extracts=None,
                   trusted_public_key=None, chain_entries=None):
    version = capsule.get("version") \
        if isinstance(capsule, dict) else None
    verdict = {
        "verifier": "provenance standalone verifier",
        "format": capsule.get("format")
        if isinstance(capsule, dict) else None,
        "version": version,
        "record_type": record_type_of(capsule)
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

    errors = structure_errors(capsule)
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
        matches = sha256_bytes(
            canonical_bytes(capsule["payload"])) \
            == capsule["payload_hash"]
        check("payload_hash", matches,
              "The payload as presented hashes to the "
              "recorded payload_hash." if matches else
              "The payload as presented does not hash to the "
              "recorded payload_hash. The payload was "
              "altered after attestation, or the wrong "
              "payload was supplied.")
        if extracts is not None:
            sealed = capsule["extract_hashes"]
            supplied_hashes = [sha256_bytes(e)
                               for e in extracts]
            matched = [h for h in supplied_hashes
                       if h in sealed]
            ok = len(matched) == len(supplied_hashes)
            check("extract_hashes", ok,
                  "Every supplied source extract hashes to "
                  "one of the sealed extract hashes (%d of "
                  "%d sealed extracts covered)."
                  % (len(set(matched)), len(sealed)) if ok
                  else
                  "A supplied source extract does not hash "
                  "to any of the sealed extract hashes. This "
                  "record did not rest on that extract, or "
                  "the extract was altered.")
        else:
            verdict["checks"].append(
                {"check": "extract_hashes", "ok": None,
                 "detail": "Not checked: no source extracts "
                           "were supplied with this "
                           "verification."})
    else:
        matches = sha256_bytes(
            canonical_bytes(capsule["record"])) \
            == capsule["record_hash"]
        check("record_hash", matches,
              "The record as presented hashes to the "
              "recorded record_hash." if matches else
              "The record as presented does not hash to the "
              "recorded record_hash. The record was altered "
              "after attestation, or the wrong record was "
              "supplied.")
        if extracts is not None:
            ok = len(extracts) == 1 and sha256_bytes(
                extracts[0]) == capsule["extract_hash"]
            check("extract_hash", ok,
                  "The supplied source extract hashes to "
                  "the recorded extract_hash." if ok else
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
    check("capsule_id", id_matches,
          "The capsule body hashes to its capsule id."
          if id_matches else
          "The capsule body does not hash to its capsule "
          "id. A field in the capsule was altered after "
          "signing.")

    try:
        public = bytes.fromhex(capsule["signer"]["public_key"])
        signature = bytes.fromhex(capsule["signature"])
        sig_ok = ed25519_verify(
            public, capsule["capsule_id"].encode("utf-8"),
            signature)
    except (ValueError, KeyError):
        sig_ok = False
    check("signature", sig_ok,
          "The Ed25519 signature over the capsule id "
          "verifies against the signer public key in the "
          "capsule." if sig_ok else
          "The signature does not verify. The capsule was "
          "not signed by the holder of the key it names, or "
          "the signature was altered.")

    if trusted_public_key is not None:
        trusted_hex = str(trusted_public_key).strip().lower()
        signer_hex = str(
            capsule["signer"]["public_key"]).strip().lower()
        check("signer_trust", signer_hex == trusted_hex,
              "The signer is the trusted key."
              if signer_hex == trusted_hex else
              "The signer is NOT the trusted key. This "
              "capsule was signed by a different key than "
              "the one you asked to trust.")
    else:
        verdict["checks"].append(
            {"check": "signer_trust", "ok": None,
             "detail": "Not checked: no trusted public key "
                       "was supplied. The signature proves "
                       "the capsule matches the key inside "
                       "it; only a trusted key proves whose "
                       "capsule it is."})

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
                check("author_link", claimed == expected,
                      "The capsule links back to its author "
                      "previous capsule in the chain."
                      if claimed == expected else
                      "The capsule claims author_previous %s "
                      "but the chain holds %s as this author "
                      "previous capsule. The link was "
                      "swapped, removed, or forged."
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
                  "The capsule claims sequence %s but no "
                  "entry with its capsule id exists in the "
                  "chain." % chain_block.get("sequence"))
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
                  "The chain entry for this capsule does "
                  "not match the link the capsule claims.")
    elif chain_block:
        verdict["checks"].append(
            {"check": "chain_link", "ok": None,
             "detail": "Not checked: the capsule carries a "
                       "chain link but no chain was "
                       "supplied."})

    failed = [c for c in verdict["checks"] if c["ok"] is False]
    verdict["verdict"] = "FAILED" if failed else "VERIFIED"
    return verdict


# ---------------------------------------------------------------------------
# export bundle verification
# ---------------------------------------------------------------------------

def bundle_chain_entries(capsules):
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


def verify_root_signature(root):
    try:
        public = bytes.fromhex(root["signer"]["public_key"])
        signature = bytes.fromhex(root["signature"])
        body = {k: v for k, v in root.items()
                if k != "signature"}
        message = sha256_bytes(
            canonical_bytes(body)).encode("utf-8")
        return ed25519_verify(public, message, signature)
    except (ValueError, KeyError):
        return False


def verify_export(bundle, trusted_public_key=None):
    verdict = {
        "verifier": "provenance standalone verifier",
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
    fold_ok = all(ids) and bundle.get("capsules_fold") \
        == fold_root(ids)
    check("capsules_fold", bool(fold_ok),
          "The fold over the capsule ids recomputes. The "
          "bundle holds the capsules it was exported with, "
          "in order." if fold_ok else
          "The fold over the capsule ids does not "
          "recompute. A capsule was dropped, added, or "
          "reordered after export.")

    author_key = author_doc.get("public_key")
    consistent = all(
        isinstance(c, dict)
        and (c.get("signer") or {}).get("public_key")
        == author_key
        for c in capsules)
    check("author_consistency", consistent,
          "Every capsule in the bundle was signed by the "
          "bundle author key." if consistent else
          "A capsule in the bundle was signed by a "
          "different key than the bundle author.")

    entries = bundle_chain_entries(capsules)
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
        entry_hashes[sequence] = entry_hash(
            previous_hash, capsule_id or "")
        previous_hash = entry_hashes[sequence]
        sequence += 1
    for root in bundle.get("roots") or []:
        label = "root %s" % root.get("date")
        if not verify_root_signature(root):
            check(label, False,
                  "The root signature does not verify "
                  "against the signer key inside the "
                  "artifact.")
            continue
        # A root is sealed by whoever runs the chain, which
        # is not always the author being exported. The
        # signature above proves the root is authentic to
        # the signer named inside it. Trust is enforced only
        # when the caller named a trusted key; otherwise the
        # root signer is reported, never hidden.
        if trusted_public_key is not None:
            trusted_hex = str(trusted_public_key).strip() \
                .lower()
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
            ok = root.get("root_hash") == fold_root([])
            check(label, ok,
                  "The empty day root folds the empty day."
                  if ok else
                  "The empty day root hash does not "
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
                 "detail": "Signature verified; the root "
                           "was sealed by key %s. The fold "
                           "was not checked: the bundle "
                           "does not carry the whole "
                           "sequence range this root "
                           "declares, counting from the "
                           "start of the chain."
                           % root_signer})
            continue
        fold = fold_root([entry_hashes[s] for s in range(
            first_seq, last_seq + 1)])
        ok = fold == root.get("root_hash") \
            and (last_seq - first_seq + 1) == count
        check(label, ok,
              "The root, sealed by key %s, folds exactly "
              "the bundle entries in the range it "
              "declares." % root_signer if ok else
              "The root fold does not match the bundle "
              "entries in the range it declares.")

    verdict["verdict"] = "FAILED" if verdict["errors"] \
        else "VERIFIED"
    return verdict


# ---------------------------------------------------------------------------
# command line
# ---------------------------------------------------------------------------

def _read_json(path):
    if path == "-":
        return json.loads(sys.stdin.read())
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _read_public_key(args):
    if args.public_key:
        return args.public_key.strip().lower()
    if args.public_key_file:
        doc = _read_json(args.public_key_file)
        if isinstance(doc, dict) and doc.get("public_key"):
            return str(doc["public_key"]).strip().lower()
        with open(args.public_key_file, "r",
                  encoding="utf-8") as handle:
            return handle.read().strip().lower()
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="provenance_verify",
        description="Verify a Second Desk Provenance "
                    "capsule or export bundle from the open "
                    "format alone. Prints the verdict and "
                    "the evidence trail as JSON.")
    parser.add_argument(
        "file",
        help="A capsule JSON file or an export bundle JSON "
             "file, or - for standard input.")
    parser.add_argument(
        "--public-key", default=None,
        help="The trusted signer public key, as hex. When "
             "given, anything signed by another key fails "
             "the trust check.")
    parser.add_argument(
        "--public-key-file", default=None,
        help="A public key document (the .pub.json shape) "
             "or a file holding the key hex.")
    parser.add_argument(
        "--extract", action="append", default=None,
        metavar="FILE",
        help="A source extract file to check against the "
             "capsule. Repeat for a capsule resting on "
             "several extracts. Ignored for a bundle.")
    args = parser.parse_args(argv)
    try:
        doc = _read_json(args.file)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps(
            {"verdict": "INVALID",
             "errors": ["the input could not be read as "
                        "JSON: %s" % exc]}, indent=2))
        return 1
    trusted = _read_public_key(args)
    if isinstance(doc, dict) \
            and doc.get("format") == EXPORT_FORMAT:
        verdict = verify_export(doc,
                                trusted_public_key=trusted)
    elif isinstance(doc, dict) \
            and doc.get("format") == CAPSULE_FORMAT:
        extracts = None
        if args.extract:
            extracts = []
            for path in args.extract:
                with open(path, "rb") as handle:
                    extracts.append(handle.read())
        verdict = verify_capsule(
            doc, extracts=extracts,
            trusted_public_key=trusted)
    else:
        verdict = {
            "verdict": "INVALID",
            "errors": ["the input is neither a Provenance "
                       "capsule nor a Provenance export "
                       "bundle"],
            "notes": [HONEST_LIMIT_V2],
        }
    print(json.dumps(verdict, indent=2))
    return 0 if verdict.get("verdict") == "VERIFIED" else 1


if __name__ == "__main__":
    sys.exit(main())
