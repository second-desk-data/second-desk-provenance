"""The production chain itself, guarded by test: the five
version 1 fact capsules the chain started with on December
1, 2026, the four version 2 experience capsules seeded the
same night, and the December 1 daily root that was sealed
over the first five before the seeds existed. The root
artifact is pinned by its file hash: a root is sealed once,
and any change to that file must fail loudly here."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from provenance import core

BASE = Path(__file__).resolve().parents[2]
CHAIN_PATH = BASE / "chain" / "provenance-chain.jsonl"
ROOTS_DIR = BASE / "chain" / "roots"
ROOT_PATH = ROOTS_DIR / "2026-12-01.json"
PUB_PATH = BASE / "keys" / "seconddesk-provenance.pub.json"
STANDALONE = BASE / "standalone" / "provenance_verify.py"

ROOT_FILE_SHA256 = "79d9dfa12d7e9ebb11889a735ca5f5f8d66fb" \
                   "0b991661a41e6c15c59250bd6fa"
ROOT_HASH = "28d5697819dcf042cb0200d6b422204468848a77805" \
            "f171324b4802ba2e48ae1"

SEED_TITLES = [
    "A placeholder key in a listing config broke the "
    "build tests, and real keys fixed it",
    "Bulwark build: a defense scanner for the doors AI "
    "attack agents walk through",
    "Citadel build: the combined wall, Trust and Bulwark "
    "engines in one server",
    "Provenance build: the proof engine core and the "
    "start of this chain",
]


class TestProductionChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = core.read_chain(str(CHAIN_PATH))
        cls.root = core.load_root(str(ROOT_PATH))
        cls.public_hex = json.loads(
            PUB_PATH.read_text(encoding="utf-8"))[
                "public_key"]

    def test_root_artifact_untouched(self):
        digest = hashlib.sha256(
            ROOT_PATH.read_bytes()).hexdigest()
        self.assertEqual(digest, ROOT_FILE_SHA256)
        self.assertEqual(self.root["root_hash"], ROOT_HASH)
        self.assertEqual(self.root["entry_count"], 5)
        self.assertEqual(self.root["first_sequence"], 1)
        self.assertEqual(self.root["last_sequence"], 5)

    def test_nine_entries_mixed_versions(self):
        self.assertEqual(len(self.entries), 9)
        for entry in self.entries[:5]:
            capsule = entry["capsule"]
            self.assertEqual(capsule["version"], 1)
            self.assertEqual(
                core.capsule_record_type(capsule), "FACT")
        titles = []
        for entry in self.entries[5:]:
            capsule = entry["capsule"]
            self.assertEqual(capsule["version"], 2)
            self.assertEqual(
                core.capsule_record_type(capsule),
                "EXPERIENCE")
            titles.append(capsule["payload"]["title"])
        self.assertEqual(titles, SEED_TITLES)

    def test_author_links_run_through_the_seeds(self):
        capsules = [e["capsule"] for e in self.entries]
        for entry in self.entries[5:]:
            capsule = entry["capsule"]
            previous = capsules[
                capsule["chain"]["sequence"] - 2]
            self.assertEqual(capsule["author_previous"],
                             previous["capsule_id"])
        last = self.entries[-1]["capsule"]
        self.assertEqual(
            last["payload"]["related_capsules"],
            [e["capsule_id"] for e in self.entries[5:8]])

    def test_chain_verifies_end_to_end(self):
        verdict = core.verify_chain(
            str(CHAIN_PATH), roots=[self.root],
            trusted_public_key=self.public_hex)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["entries_checked"], 9)
        self.assertEqual(verdict["capsules"]["VERIFIED"], 9)

    def test_production_export_verifies_with_root_fold(self):
        bundle = core.export_author(
            str(CHAIN_PATH), roots_dir=str(ROOTS_DIR))
        self.assertEqual(bundle["capsule_count"], 9)
        verdict = core.verify_export(
            bundle, trusted_public_key=self.public_hex)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        root_checks = {c["check"]: c
                       for c in verdict["checks"]}
        root_check = root_checks["root 2026-12-01"]
        self.assertIs(root_check["ok"], True)
        self.assertIn("folds exactly", root_check["detail"])

    def test_standalone_verifier_on_production_export(self):
        bundle = core.export_author(
            str(CHAIN_PATH), roots_dir=str(ROOTS_DIR))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bundle.json")
            Path(path).write_text(json.dumps(bundle),
                                  encoding="utf-8")
            env = {k: v for k, v in os.environ.items()
                   if k != "PYTHONPATH"}
            proc = subprocess.run(
                [sys.executable, str(STANDALONE), path,
                 "--public-key", self.public_hex],
                cwd=tmp, env=env, capture_output=True,
                text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stdout)
        verdict = json.loads(proc.stdout)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["capsules"]["VERIFIED"], 9)


if __name__ == "__main__":
    unittest.main()
