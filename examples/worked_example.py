#!/usr/bin/env python3
"""The worked example: real records, real capsules, real chain.

Reads real rows from the Court Records Search sample store
(the Western District of North Carolina slice that ships with
that server), treats each row exactly as captured as its
source extract, attests the records into a chain, seals the
day into a signed root, and then verifies everything: every
capsule, a feed sample built from the same rows, and the whole
chain against its root.

Run it against a throwaway key and chain (the default), or
point it at a real key folder and chain to run production
attestations:

    python3 worked_example.py
    python3 worked_example.py --key-dir ~/.second-desk-provenance \
        --chain ../chain/provenance-chain.jsonl \
        --roots ../chain/roots

With no key folder, a demo key pair is generated in a
temporary folder and thrown away at the end. A demo run proves
the mechanics. It signs nothing that outlives the run.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "server" / "src"))

from provenance import core  # noqa: E402

DEFAULT_DB = Path(__file__).resolve().parents[3] / \
    "glama-new-servers" / "records-search" / "data" / "sample.db"

FIELDS = ("company_key", "company_name", "role", "court_name",
          "docket_id", "date_filed", "date_terminated", "status",
          "nature_of_suit", "has_outcome")

SOURCE_NAME = "Court records dataset, U.S. District Court " \
              "for the Western District of North Carolina"
SOURCE_LOCATOR = "Second Desk court records store, sample " \
                 "slice (sample.db, records table)"


def extract_of(row: dict) -> str:
    """The source extract for one row: one field=value line per
    field, in schema order, over the row exactly as captured.
    This is the extract contract INTEGRATION.md defines."""
    return "\n".join("%s=%s" % (field, row[field])
                     for field in FIELDS)


def load_rows(db_path: Path, count: int) -> list:
    con = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(
        "SELECT %s FROM records ORDER BY id LIMIT ?"
        % ", ".join(FIELDS), (count,))]
    con.close()
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Attest real court records into a "
                    "Provenance chain and verify the result.")
    parser.add_argument("--db", default=str(DEFAULT_DB),
                        help="Path to the sample records store.")
    parser.add_argument("--count", type=int, default=5,
                        help="How many records to attest.")
    parser.add_argument("--key-dir", default=None,
                        help="Folder holding signing-key.json. "
                             "Default: a throwaway demo key.")
    parser.add_argument("--chain", default=None,
                        help="Chain file to append to. Default: "
                             "a throwaway chain in the demo "
                             "folder.")
    parser.add_argument("--roots", default=None,
                        help="Folder for the daily root "
                             "artifact. Default: the demo "
                             "folder.")
    parser.add_argument("--retrieved-at", default=None,
                        help="Retrieval timestamp to stamp on "
                             "the capsules, UTC. Default: now.")
    args = parser.parse_args(argv)

    demo = tempfile.TemporaryDirectory(prefix="provenance-demo-")
    if args.key_dir:
        seed = core.load_seed(
            str(Path(args.key_dir) / "signing-key.json"))
        mode = "production key at %s" % args.key_dir
    else:
        seed, _ = core.generate_keypair()
        mode = "throwaway demo key (nothing outlives this run)"
    public = core.ed25519.public_key_from_seed(seed)
    chain_path = args.chain or str(
        Path(demo.name) / "chain.jsonl")
    roots_dir = args.roots or str(Path(demo.name) / "roots")
    retrieved_at = args.retrieved_at or core.utc_now()

    print("Mode: %s" % mode)
    print("Signer key id: %s" % core.ed25519.key_id(public))
    print("Chain: %s" % chain_path)

    rows = load_rows(Path(args.db), args.count)
    print("Records read from the sample store: %d" % len(rows))

    items = []
    date = None
    for row in rows:
        out = core.attest_record(
            row,
            {"name": SOURCE_NAME, "locator": SOURCE_LOCATOR,
             "record_id": row["docket_id"]},
            extract_of(row), seed,
            retrieved_at=retrieved_at, chain_path=chain_path)
        capsule = out["capsule"]
        date = capsule["chain"]["date"]
        items.append({"record": row, "extract": extract_of(row),
                      "capsule": capsule})
        print("  attested docket %s as capsule %s (sequence %d)"
              % (row["docket_id"], capsule["capsule_id"][:16],
                 capsule["chain"]["sequence"]))

    sealed = core.seal_day(chain_path, date, seed, roots_dir)
    root = sealed["root"]
    print("Daily root for %s: %s" % (date, root["root_hash"]))
    print("  entries folded: %d, artifact: %s"
          % (root["entry_count"], sealed["file"]))

    entries = core.read_chain(chain_path)
    first = core.verify_capsule(
        items[0]["capsule"], extract=items[0]["extract"],
        trusted_public_key=public.hex(), chain_entries=entries)
    print("First capsule verdict: %s" % first["verdict"])
    for check in first["checks"]:
        print("  check %-14s %s" % (check["check"], check["ok"]))

    sample = core.verify_feed_sample(
        items, trusted_public_key=public.hex(),
        chain_entries=entries)
    print("Feed sample: %d of %d verified"
          % (sample["summary"]["VERIFIED"], sample["total"]))

    chain_verdict = core.verify_chain(
        chain_path, roots=[root],
        trusted_public_key=public.hex())
    print("Chain verdict: %s (%d entries, capsules %s)"
          % (chain_verdict["verdict"],
             chain_verdict["entries_checked"],
             json.dumps(chain_verdict["capsules"])))

    ok = first["verdict"] == "VERIFIED" \
        and sample["all_verified"] \
        and chain_verdict["verdict"] == "VERIFIED"
    print("Worked example result: %s"
          % ("ALL VERIFIED" if ok else "FAILED"))
    demo.cleanup()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
