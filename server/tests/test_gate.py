"""The gate, tested: the open format carries an export of
everything one author has written, and a single self
contained verifier file, run from a different directory with
none of the package importable, reaches the same verdicts.
If the server and the whole code tree vanished tomorrow,
these are the two paths that keep the proofs standing."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from provenance import core
from tests.helpers import RECORD, extract_of, source_of

STANDALONE = Path(__file__).resolve().parents[2] / \
    "standalone" / "provenance_verify.py"

EXPERIENCE = {
    "title": "The gate test entry",
    "what_happened": "Sealed a fact and an experience into "
                     "one chain, then exported the author",
    "outcome": "The export verified on its own",
    "related_capsules": [],
}


def _failed_checks(verdict):
    return {c["check"] for c in verdict["checks"]
            if c["ok"] is False}


class TestExport(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.chain_path = os.path.join(self.dir, "chain.jsonl")
        self.roots_dir = os.path.join(self.dir, "roots")
        self.seed, self.public = core.generate_keypair()
        core.attest_record(
            RECORD, source_of(RECORD), extract_of(RECORD),
            self.seed, retrieved_at="2026-12-01T05:30:00Z",
            chain_path=self.chain_path, version=2)
        core.attest_record(
            EXPERIENCE,
            {"name": "Build log", "locator": "gate test",
             "record_id": None},
            "the build log, exactly as written", self.seed,
            retrieved_at="2026-12-01T05:31:00Z",
            chain_path=self.chain_path, version=2,
            record_type="EXPERIENCE")
        core.seal_day(self.chain_path, "2026-12-01",
                      self.seed, self.roots_dir)

    def tearDown(self):
        self._tmp.cleanup()

    def test_bundle_shape_and_contents(self):
        bundle = core.export_author(
            self.chain_path, roots_dir=self.roots_dir)
        self.assertEqual(bundle["format"],
                         "second-desk-provenance-export")
        self.assertEqual(bundle["capsule_count"], 2)
        self.assertEqual(len(bundle["capsules"]), 2)
        types = [c["record_type"] for c in bundle["capsules"]]
        self.assertEqual(types, ["FACT", "EXPERIENCE"])
        self.assertEqual(
            bundle["author"]["public_key"], self.public.hex())
        self.assertEqual(len(bundle["roots"]), 1)
        self.assertEqual(bundle["roots"][0]["date"],
                         "2026-12-01")
        self.assertEqual(bundle["roots"][0]["entry_count"], 2)

    def test_export_verifies(self):
        bundle = core.export_author(
            self.chain_path, roots_dir=self.roots_dir)
        verdict = core.verify_export(bundle)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        root_checks = {c["check"]: c
                       for c in verdict["checks"]}
        root_check = root_checks["root 2026-12-01"]
        self.assertIs(root_check["ok"], True)
        self.assertIn("folds exactly", root_check["detail"])

    def test_dropped_capsule_fails(self):
        """One capsule silently removed from the bundle,
        count and fold left as they were. The bundle own
        count and fold must name the loss."""
        bundle = core.export_author(
            self.chain_path, roots_dir=self.roots_dir)
        bundle["capsules"] = bundle["capsules"][:1]
        verdict = core.verify_export(bundle)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = _failed_checks(verdict)
        self.assertIn("capsule_count", failed)
        self.assertIn("capsules_fold", failed)

    def test_two_author_export_holds_only_that_author(self):
        other_seed, other_public = core.generate_keypair()
        core.attest_record(
            RECORD, source_of(RECORD), extract_of(RECORD),
            other_seed, retrieved_at="2026-12-01T05:32:00Z",
            chain_path=self.chain_path, version=2)
        bundle = core.export_author(
            self.chain_path, author=other_public.hex(),
            roots_dir=self.roots_dir)
        self.assertEqual(bundle["capsule_count"], 1)
        self.assertEqual(
            bundle["capsules"][0]["signer"]["key_id"],
            core.ed25519.key_id(other_public))
        verdict = core.verify_export(bundle)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        mine = core.export_author(
            self.chain_path, roots_dir=self.roots_dir)
        self.assertEqual(mine["capsule_count"], 2)


class TestStandaloneVerifier(unittest.TestCase):
    """The verifier file runs as a plain script from a
    scratch directory, with the package kept off the import
    path on purpose. It must reach the same verdicts the
    library reaches."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.seed, self.public = core.generate_keypair()
        self.capsule = core.build_capsule_v2(
            RECORD, source_of(RECORD), [extract_of(RECORD)],
            "2026-12-01T05:30:00Z", self.seed)
        self.capsule_path = os.path.join(
            self.dir, "capsule.json")
        Path(self.capsule_path).write_text(
            json.dumps(self.capsule), encoding="utf-8")
        self.extract_path = os.path.join(
            self.dir, "extract.txt")
        Path(self.extract_path).write_text(
            extract_of(RECORD), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *args):
        env = {k: v for k, v in os.environ.items()
               if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, str(STANDALONE), *args],
            cwd=self.dir, env=env, capture_output=True,
            text=True, timeout=120)
        return proc.returncode, json.loads(proc.stdout)

    def test_fresh_v2_capsule_verifies(self):
        code, verdict = self._run(
            self.capsule_path,
            "--public-key", self.public.hex(),
            "--extract", self.extract_path)
        self.assertEqual(code, 0)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["record_type"], "FACT")

    def test_tampered_capsule_fails(self):
        bad = copy.deepcopy(self.capsule)
        bad["payload"]["company_name"] = "Somebody Else, Inc."
        path = os.path.join(self.dir, "tampered.json")
        Path(path).write_text(json.dumps(bad),
                              encoding="utf-8")
        code, verdict = self._run(
            path, "--public-key", self.public.hex(),
            "--extract", self.extract_path)
        self.assertEqual(code, 1)
        self.assertEqual(verdict["verdict"], "FAILED")

    def test_v1_capsule_verifies(self):
        capsule_v1 = core.build_capsule(
            RECORD, source_of(RECORD), extract_of(RECORD),
            "2026-12-01T05:30:00Z", self.seed)
        path = os.path.join(self.dir, "capsule-v1.json")
        Path(path).write_text(json.dumps(capsule_v1),
                              encoding="utf-8")
        code, verdict = self._run(
            path, "--public-key", self.public.hex(),
            "--extract", self.extract_path)
        self.assertEqual(code, 0)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["version"], 1)

    def test_export_bundle_verifies(self):
        chain_path = os.path.join(self.dir, "chain.jsonl")
        roots_dir = os.path.join(self.dir, "roots")
        core.attest_record(
            RECORD, source_of(RECORD), extract_of(RECORD),
            self.seed, retrieved_at="2026-12-01T05:30:00Z",
            chain_path=chain_path, version=2)
        bundle = core.export_author(
            chain_path, roots_dir=roots_dir)
        path = os.path.join(self.dir, "bundle.json")
        Path(path).write_text(json.dumps(bundle),
                              encoding="utf-8")
        code, verdict = self._run(path)
        self.assertEqual(code, 0)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["capsules"]["VERIFIED"], 1)


if __name__ == "__main__":
    unittest.main()
