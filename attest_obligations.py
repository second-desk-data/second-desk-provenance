"""Attest one countdown register emission batch of OBLIGATION
capsules into the production Provenance chain.

Usage:

    python3 attest_obligations.py BATCH.jsonl [--dry-run]
            [--chain CHAIN.jsonl]

The batch is a JSON lines file emitted by the countdown
register exporter: one line per register row, each carrying
register_ref, record_type OBLIGATION, the payload, its
payload_hash, the source extract text, the extract_hashes the
payload rests on, the source reference, and retrieved_at.

Discipline, the same the first emission batch ran under:

- Preflight before anything is appended: every payload hash
  and every source extract hash in the batch is recomputed
  and must match what the batch carries, every payload must
  satisfy the OBLIGATION shape, and register references must
  be unique. Any mismatch refuses the whole batch and nothing
  is signed.
- Attestation is idempotent by register reference: a capsule
  source record_id carries the register_ref as a string, and
  references already in the chain are skipped, so a stopped
  run resumes where it stopped.
- Capsules are appended only through the Provenance core,
  in register_ref order, with the batch retrieved_at sealed
  as given. Chain head linkage is checked as each entry
  appends, and one full chain verification runs at the close.

Exit codes: 0 full success (every reference in the batch is
in the chain and the closing verification passes), 2 partial
stop (an append failed mid run; rerun to resume), 1 preflight
or verify failure.

The signing key loads from the PROVENANCE_SIGNING_KEY
environment variable when it is set, and otherwise from
~/.second-desk-provenance/signing-key.json. The key is never
printed. The signer must be the production key; any other key
refuses before anything is signed."""

import argparse
import json
import os
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE / "server" / "src"))

from provenance import core  # noqa: E402
from provenance import ed25519  # noqa: E402
from provenance.errors import ProvenanceError  # noqa: E402

DEFAULT_CHAIN = BASE / "chain" / "provenance-chain.jsonl"
KEY_PATH = Path.home() / ".second-desk-provenance" / \
    "signing-key.json"
PRODUCTION_KEY_ID = "c3a0999a09b8f2b7"


def load_production_seed() -> bytes:
    if os.environ.get(core.SIGNING_KEY_ENV):
        seed = core.load_seed()
    else:
        seed = core.load_seed(str(KEY_PATH))
    public = ed25519.public_key_from_seed(seed)
    if ed25519.key_id(public) != PRODUCTION_KEY_ID:
        raise ProvenanceError(
            "the loaded signer is not the production key "
            "(%s); nothing was signed" % PRODUCTION_KEY_ID)
    return seed


def read_batch(batch_path) -> list:
    lines = []
    text = Path(batch_path).read_text(encoding="utf-8")
    for raw in text.splitlines():
        raw = raw.strip()
        if raw:
            lines.append(json.loads(raw))
    return lines


def preflight(lines) -> list:
    """Recompute every hash the batch carries. Returns a list
    of problems; an empty list means the batch may attest."""
    problems = []
    seen_refs = set()
    for position, item in enumerate(lines, start=1):
        tag = "batch line %d" % position
        ref = item.get("register_ref")
        if not isinstance(ref, int):
            problems.append(
                "%s: register_ref %r is not an integer"
                % (tag, ref))
        elif ref in seen_refs:
            problems.append(
                "%s: register_ref %d appears twice"
                % (tag, ref))
        else:
            seen_refs.add(ref)
        if item.get("record_type") != "OBLIGATION":
            problems.append(
                "%s: record_type %r is not OBLIGATION"
                % (tag, item.get("record_type")))
        payload = item.get("payload")
        if not isinstance(payload, dict):
            problems.append("%s: payload is not an object"
                            % tag)
            continue
        shape = core.payload_shape_errors("OBLIGATION",
                                          payload)
        if shape:
            problems.append("%s: %s"
                            % (tag, "; ".join(shape)))
        digest = core.sha256_bytes(
            core.canonical_bytes(payload))
        if digest != item.get("payload_hash"):
            problems.append(
                "%s: payload hash mismatch (recomputed %s, "
                "batch carries %s)"
                % (tag, digest, item.get("payload_hash")))
        extract = item.get("extract_text")
        if extract is None:
            problems.append("%s: no extract_text" % tag)
            continue
        extract_digest = core.sha256_bytes(
            core.extract_bytes(extract))
        if item.get("extract_hashes") != [extract_digest]:
            problems.append(
                "%s: extract hash mismatch (recomputed %s, "
                "batch carries %s)"
                % (tag, extract_digest,
                   item.get("extract_hashes")))
        source = item.get("source") or {}
        if not source.get("name") or not source.get("locator"):
            problems.append(
                "%s: source reference lacks a name or a "
                "locator" % tag)
    return problems


def attested_refs(chain_path) -> set:
    """Register references already in the chain, read from
    the OBLIGATION capsules source record_id, which carries
    the register_ref as a string."""
    refs = set()
    for entry in core.read_chain(str(chain_path)):
        capsule = entry.get("capsule") or {}
        if core.capsule_record_type(capsule) != "OBLIGATION":
            continue
        record_id = (capsule.get("source") or {}).get(
            "record_id")
        try:
            refs.add(int(record_id))
        except (TypeError, ValueError):
            continue
    return refs


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Attest a countdown register emission "
                    "batch into the production chain.")
    parser.add_argument("batch",
                        help="the emission batch JSON lines "
                             "file")
    parser.add_argument("--dry-run", action="store_true",
                        help="preflight and report only; "
                             "append nothing")
    parser.add_argument("--chain", default=str(DEFAULT_CHAIN),
                        help="chain file (default: the "
                             "production chain beside this "
                             "script)")
    args = parser.parse_args(argv)

    try:
        lines = read_batch(args.batch)
    except (OSError, json.JSONDecodeError) as exc:
        print("cannot read batch: %s" % exc)
        return 1
    if not lines:
        print("batch is empty; nothing to attest")
        return 1

    problems = preflight(lines)
    if problems:
        for problem in problems[:20]:
            print("PREFLIGHT:", problem)
        print("preflight failed with %d problems; nothing "
              "was appended" % len(problems))
        return 1
    print("preflight: %d records passed (every payload hash "
          "and extract hash recomputed and matched)"
          % len(lines))

    lines.sort(key=lambda item: item["register_ref"])
    present = attested_refs(args.chain)
    pending = [item for item in lines
               if item["register_ref"] not in present]
    print("batch references %d to %d; already in chain: %d; "
          "to attest: %d"
          % (lines[0]["register_ref"],
             lines[-1]["register_ref"],
             len(lines) - len(pending), len(pending)))
    if args.dry_run:
        print("dry run: nothing appended")
        return 0

    try:
        seed = load_production_seed()
    except ProvenanceError as exc:
        print("signing key refused: %s" % exc)
        return 1

    entries = core.read_chain(str(args.chain))
    head_hash = entries[-1]["entry_hash"] if entries \
        else core.GENESIS_HASH
    head_sequence = len(entries)
    attested = 0
    for item in pending:
        source = {
            "name": item["source"]["name"],
            "locator": item["source"]["locator"],
            "record_id": str(item["register_ref"]),
        }
        try:
            result = core.attest_record(
                item["payload"], source,
                item["extract_text"], seed,
                retrieved_at=item.get("retrieved_at"),
                chain_path=str(args.chain), version=2,
                record_type="OBLIGATION")
        except (ProvenanceError, OSError) as exc:
            print("append stopped at register_ref %d after "
                  "%d appends: %s"
                  % (item["register_ref"], attested, exc))
            return 2
        entry = result["chain_entry"]
        if entry["sequence"] != head_sequence + 1 \
                or entry["previous_entry_hash"] != head_hash:
            print("chain head linkage broke at register_ref "
                  "%d (sequence %s, previous %s)"
                  % (item["register_ref"], entry["sequence"],
                     entry["previous_entry_hash"]))
            return 1
        head_hash = entry["entry_hash"]
        head_sequence = entry["sequence"]
        attested += 1
        if attested % 250 == 0:
            print("attested %d (register_ref %d, sequence %d)"
                  % (attested, item["register_ref"],
                     head_sequence))

    verdict = core.verify_chain(str(args.chain))
    print("closing verification: %s, %d entries, capsules %s"
          % (verdict["verdict"], verdict["entries_checked"],
             verdict["capsules"]))
    if verdict["verdict"] != "VERIFIED":
        for error in verdict["errors"][:20]:
            print("VERIFY:", error)
        return 1
    print("attested %d obligations; chain head sequence %d"
          % (attested, head_sequence))
    return 0


if __name__ == "__main__":
    sys.exit(main())
