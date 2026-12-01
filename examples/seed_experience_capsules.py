"""Seed the production chain with its first EXPERIENCE
capsules: four real events from the night the chain started,
each resting on the build record it came from, hashed the
same way a fact rests on its source extract.

Run by hand, against the production chain:

    PYTHONPATH=server/src python3 \
        examples/seed_experience_capsules.py

The script is safe to rerun: seed capsules already in the
chain are recognized by title, in order, and skipped, and
anything past the first five entries that is not a prefix
of these seeds stops the run cold.
It checks the sealed root and the first five chain lines
against their recorded hashes before and after appending,
so the December 1 root and the capsules under it are proven
untouched by the seeding itself."""

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]
                       / "server" / "src"))

from provenance import core  # noqa: E402
from provenance.errors import ProvenanceError  # noqa: E402

BASE = Path(__file__).resolve().parents[1]
CHAIN_PATH = BASE / "chain" / "provenance-chain.jsonl"
ROOT_PATH = BASE / "chain" / "roots" / "2026-12-01.json"
KEY_PATH = Path.home() / ".second-desk-provenance" / \
    "signing-key.json"
EXTRACTS = BASE / "examples" / "seed-extracts"

# Recorded when the chain started and again when the version
# 2 work began. If either hash moves, the seeding must not
# proceed: the sealed history is not ours to rewrite.
FIRST_FIVE_SHA256 = "7daa63fd39751f4b7041581e1a684cc2486" \
                    "f8c7c7751175e4bb67644c3d240e1"
ROOT_FILE_SHA256 = "79d9dfa12d7e9ebb11889a735ca5f5f8d66fb" \
                   "0b991661a41e6c15c59250bd6fa"

SEEDS = [
    {
        "source": {
            "name": "Glama listing build record",
            "locator": "examples/seed-extracts/"
                       "glama-key-incident.md",
            "record_id": None,
        },
        "extract_file": "glama-key-incident.md",
        "retrieved_at": "2026-12-01T04:31:00Z",
        "payload": {
            "title": "A placeholder key in a listing config "
                     "broke the build tests, and real keys "
                     "fixed it",
            "what_happened": (
                "The filings API server listing on Glama "
                "carried a placeholder value, 123, in place "
                "of the real filings API key. Three build "
                "tests failed on November 30, 2026, at "
                "01:29, 01:35, and 01:44 UTC, because the "
                "server could not answer with a key that was "
                "never real. The real production keys were "
                "put in place of the placeholder, and the "
                "build test on November 30, 2026, at 22:31 "
                "Central ran clean in 3 minutes 34.1 "
                "seconds, reading 5827957 records across 9 "
                "states. The attention warning on the "
                "listing cleared and release 0.1.1 went out "
                "at 22:56 Central."),
            "outcome": (
                "Fixed, and verified by a passing build "
                "test. The lesson stands: a placeholder "
                "value in a configuration is a silent "
                "failure waiting for an audience. Anything "
                "public gets checked with the real value in "
                "place, and a build record gets read before "
                "a listing is called done."),
            "related_capsules": [],
        },
    },
    {
        "source": {
            "name": "Bulwark build test evidence",
            "locator": "examples/seed-extracts/"
                       "bulwark-test-evidence-v1.md",
            "record_id": None,
        },
        "extract_file": "bulwark-test-evidence-v1.md",
        "retrieved_at": "2026-12-01T05:53:00Z",
        "payload": {
            "title": "Bulwark build: a defense scanner for "
                     "the doors AI attack agents walk "
                     "through",
            "what_happened": (
                "Built Bulwark as a read only scanner with "
                "seven audit tools, a detection pack of six "
                "Sigma rules written for the ARTEX "
                "fingerprints in FBI FLASH-20261113-001, "
                "and a canary kit that plants decoy files "
                "and listens for touches. It was run end to "
                "end against a local fixture with planted "
                "weaknesses."),
            "outcome": (
                "49 of 49 tests passed, 38 in the server "
                "suite and 11 in the canary suite. The "
                "fixture run returned 13 findings in the "
                "order the FBI bulletin lists the "
                "weaknesses, and no complete secret value "
                "appears anywhere in the output. Honest "
                "score 94 of 100. Named gaps: the Sigma "
                "rules have not run in a live SIEM, fixed "
                "route and port inventories can miss "
                "renamed consoles, and the secret scan "
                "reads at most 25 files on one origin."),
            "related_capsules": [],
        },
    },
    {
        "source": {
            "name": "Citadel build test evidence",
            "locator": "examples/seed-extracts/"
                       "citadel-test-evidence-v1.md",
            "record_id": None,
        },
        "extract_file": "citadel-test-evidence-v1.md",
        "retrieved_at": "2026-12-01T06:02:00Z",
        "payload": {
            "title": "Citadel build: the combined wall, "
                     "Trust and Bulwark engines in one "
                     "server",
            "what_happened": (
                "Built Citadel by fusing the Trust audit "
                "engines and the Bulwark scanner into one "
                "server with 18 tools, and added three new "
                "layers: file pinning that snapshots a tree "
                "and later proves it intact or names what "
                "changed, a recheck that diffs a fresh scan "
                "against the last one, and canary status "
                "read from the canary log."),
            "outcome": (
                "77 of 77 tests passed across the Trust, "
                "Bulwark, canary, and new layer suites. A "
                "pinned tree with one file edited, one "
                "added, and one removed came back CHANGED "
                "naming all three, and a manifest signed "
                "with the wrong key was refused. Honest "
                "score 92 of 100. Named gaps: stdio "
                "transport only, the Docker image is proven "
                "by the Glama build test rather than a "
                "local build, and the Bulwark limits carry "
                "over."),
            "related_capsules": [],
        },
    },
    {
        "source": {
            "name": "Provenance build test evidence",
            "locator": "examples/seed-extracts/"
                       "provenance-test-evidence-v1.md",
            "record_id": None,
        },
        "extract_file": "provenance-test-evidence-v1.md",
        "retrieved_at": "2026-12-01T06:21:00Z",
        "payload": {
            "title": "Provenance build: the proof engine "
                     "core and the start of this chain",
            "what_happened": (
                "Built the capsule core: a signed record "
                "format tying a record to the hash of the "
                "source extract it rests on, an append only "
                "chain, and a signed daily root. The "
                "signature code is pure Python Ed25519 and "
                "reproduces the RFC 8032 section 7.1 test "
                "vector exactly. Ten planted tamper cases "
                "were run against it."),
            "outcome": (
                "55 of 55 tests passed, and all ten tamper "
                "cases failed verification, each on the "
                "check that names the lie. The production "
                "chain started on December 1, 2026 with "
                "five court record capsules, and its first "
                "daily root was sealed the same day. "
                "Honest score 91 of 100. This capsule is "
                "the fourth seed entry, and the three it "
                "follows are listed as related."),
            "related_capsules": [],
        },
    },
]


def _first_five_sha256():
    lines = CHAIN_PATH.read_bytes().splitlines(keepends=True)
    return hashlib.sha256(b"".join(lines[:5])).hexdigest()


def main():
    entries = core.read_chain(str(CHAIN_PATH))
    if len(entries) < 5:
        raise ProvenanceError(
            "The production chain holds %d entries, fewer "
            "than the 5 it started with. Nothing was "
            "appended." % len(entries))
    already = []
    for entry in entries[5:]:
        capsule = entry.get("capsule") or {}
        payload = capsule.get("payload") or {}
        already.append(payload.get("title"))
    expected = [spec["payload"]["title"] for spec in SEEDS]
    if already != expected[:len(already)]:
        raise ProvenanceError(
            "The chain holds entries past the first five "
            "that are not a prefix of these seed capsules. "
            "Nothing was appended.")
    if _first_five_sha256() != FIRST_FIVE_SHA256:
        raise ProvenanceError(
            "The first five chain lines no longer hash to "
            "the recorded value. Nothing was appended.")
    if hashlib.sha256(ROOT_PATH.read_bytes()).hexdigest() \
            != ROOT_FILE_SHA256:
        raise ProvenanceError(
            "The December 1 root artifact no longer hashes "
            "to the recorded value. Nothing was appended.")

    seed = core.load_seed(str(KEY_PATH))
    written = [entry["capsule_id"] for entry in entries[5:]]
    for index, spec in enumerate(SEEDS):
        if index < len(written):
            print("already written, sequence %d  %s  %s" % (
                index + 6, written[index],
                spec["payload"]["title"]))
            continue
        if index == len(SEEDS) - 1:
            # The Provenance capsule names the three seeds
            # it follows. related_capsules sits inside the
            # sealed payload, so the ids are filled in here,
            # before sealing, from the capsules just written.
            spec["payload"]["related_capsules"] = \
                list(written)
        extract = (EXTRACTS / spec["extract_file"]) \
            .read_bytes()
        result = core.attest_record(
            spec["payload"], spec["source"], extract, seed,
            retrieved_at=spec["retrieved_at"],
            chain_path=str(CHAIN_PATH), version=2,
            record_type="EXPERIENCE")
        written.append(result["capsule"]["capsule_id"])
        print("sequence %d  %s  %s" % (
            result["chain_entry"]["sequence"],
            result["capsule"]["capsule_id"],
            spec["payload"]["title"]))

    verdict = core.verify_chain(str(CHAIN_PATH))
    print("chain verdict:", verdict["verdict"],
          "entries:", verdict.get("entries_checked"))
    if _first_five_sha256() != FIRST_FIVE_SHA256:
        raise ProvenanceError(
            "The first five chain lines changed during "
            "seeding. This must not happen.")
    if hashlib.sha256(ROOT_PATH.read_bytes()).hexdigest() \
            != ROOT_FILE_SHA256:
        raise ProvenanceError(
            "The December 1 root artifact changed during "
            "seeding. This must not happen.")
    print("first five lines and the December 1 root are "
          "byte for byte untouched")
    return written


if __name__ == "__main__":
    main()
