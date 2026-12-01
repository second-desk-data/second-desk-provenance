import os
import unittest

from provenance import core
from tests.helpers import ChainFixture


class TestChain(unittest.TestCase):
    def setUp(self):
        self.fx = ChainFixture()
        self.addCleanup(self.fx.cleanup)

    def test_entries_link_in_order(self):
        entries = self.fx.entries()
        self.assertEqual(len(entries), 3)
        self.assertEqual([e["sequence"] for e in entries],
                         [1, 2, 3])
        self.assertIsNone(entries[0]["previous_capsule_id"])
        self.assertEqual(entries[0]["previous_entry_hash"],
                         core.GENESIS_HASH)
        self.assertEqual(entries[1]["previous_capsule_id"],
                         entries[0]["capsule_id"])
        self.assertEqual(entries[2]["previous_entry_hash"],
                         entries[1]["entry_hash"])
        for entry in entries:
            self.assertEqual(
                entry["entry_hash"],
                core._entry_hash(entry["previous_entry_hash"],
                                 entry["capsule_id"]))

    def test_capsules_carry_their_links(self):
        for capsule, entry in zip(self.fx.capsules,
                                  self.fx.entries()):
            self.assertEqual(capsule["chain"]["sequence"],
                             entry["sequence"])
            self.assertEqual(capsule["chain"]["previous"],
                             entry["previous_capsule_id"])
            verdict = core.verify_capsule(
                capsule,
                chain_entries=self.fx.entries())
            self.assertEqual(verdict["verdict"], "VERIFIED")
            by_name = {c["check"]: c["ok"]
                       for c in verdict["checks"]}
            self.assertTrue(by_name["chain_link"])

    def test_chain_status(self):
        status = core.chain_status(self.fx.chain_path,
                                   roots_dir=self.fx.roots_dir)
        self.assertEqual(status["entries"], 3)
        self.assertEqual(
            status["head_capsule_id"],
            self.fx.capsules[-1]["capsule_id"])
        total = sum(status["dates"].values())
        self.assertEqual(total, 3)

    def test_seal_day_writes_a_self_contained_root(self):
        sealed = self.fx.seal_today()
        root = sealed["root"]
        self.assertTrue(os.path.isfile(sealed["file"]))
        self.assertEqual(root["entry_count"], 3)
        self.assertEqual(root["first_sequence"], 1)
        self.assertEqual(root["last_sequence"], 3)
        self.assertIsNone(root["previous_root_hash"])
        self.assertEqual(root["signer"]["public_key"],
                         self.fx.public.hex())
        self.assertTrue(core.verify_root_signature(root))
        loaded = core.load_root(sealed["file"])
        self.assertEqual(loaded["root_hash"], root["root_hash"])

    def test_chain_verify_clean(self):
        sealed = self.fx.seal_today()
        verdict = core.verify_chain(
            self.fx.chain_path, roots=[sealed["root"]],
            trusted_public_key=self.fx.public.hex())
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["entries_checked"], 3)
        self.assertEqual(verdict["capsules"],
                         {"VERIFIED": 3, "FAILED": 0,
                          "INVALID": 0})

    def test_missing_chain_is_an_empty_chain(self):
        missing = os.path.join(self.fx.dir, "nope.jsonl")
        self.assertEqual(core.read_chain(missing), [])
        status = core.chain_status(missing)
        self.assertEqual(status["entries"], 0)
        verdict = core.verify_chain(missing)
        self.assertEqual(verdict["verdict"], "VERIFIED")


if __name__ == "__main__":
    unittest.main()
