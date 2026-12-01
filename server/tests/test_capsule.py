import copy
import unittest

from provenance import core
from tests.helpers import (RECORD, extract_of, source_of)


class TestAttestAndVerify(unittest.TestCase):
    def setUp(self):
        self.seed, self.public = core.generate_keypair()
        self.capsule = core.build_capsule(
            RECORD, source_of(RECORD), extract_of(RECORD),
            "2026-12-01T05:30:00Z", self.seed)

    def test_capsule_shape(self):
        capsule = self.capsule
        self.assertEqual(capsule["format"],
                         "second-desk-provenance-capsule")
        self.assertEqual(capsule["record"], RECORD)
        self.assertEqual(
            capsule["record_hash"],
            core.sha256_bytes(core.canonical_bytes(RECORD)))
        self.assertEqual(
            capsule["extract_hash"],
            core.sha256_bytes(
                extract_of(RECORD).encode("utf-8")))
        self.assertEqual(capsule["source"]["record_id"],
                         "5641305")
        self.assertNotIn("chain", capsule)
        # The extract itself is never stored in the capsule,
        # only its hash.
        self.assertNotIn("extract", capsule)

    def test_capsule_id_recomputes(self):
        self.assertEqual(core.capsule_id_of(self.capsule),
                         self.capsule["capsule_id"])

    def test_valid_capsule_verifies_with_full_trail(self):
        verdict = core.verify_capsule(
            self.capsule, extract=extract_of(RECORD),
            trusted_public_key=self.public.hex())
        self.assertEqual(verdict["verdict"], "VERIFIED")
        by_name = {c["check"]: c["ok"]
                   for c in verdict["checks"]}
        self.assertEqual(
            by_name,
            {"structure": True, "record_hash": True,
             "extract_hash": True, "capsule_id": True,
             "signature": True, "signer_trust": True})
        self.assertEqual(verdict["errors"], [])
        self.assertTrue(any("does not prove the source" in n
                            for n in verdict["notes"]))

    def test_verify_without_extract_marks_it_not_checked(self):
        verdict = core.verify_capsule(self.capsule)
        by_name = {c["check"]: c["ok"]
                   for c in verdict["checks"]}
        self.assertIsNone(by_name["extract_hash"])
        self.assertIsNone(by_name["signer_trust"])
        self.assertEqual(verdict["verdict"], "VERIFIED")

    def test_inspect_reads_the_claims(self):
        view = core.inspect_capsule(self.capsule)
        self.assertTrue(view["readable"])
        self.assertEqual(view["source"]["record_id"], "5641305")
        self.assertIn("company_name", view["record_fields"])
        self.assertIsNone(view["chain"])
        self.assertTrue(view["has_signature"])

    def test_inspect_rejects_non_capsule(self):
        view = core.inspect_capsule("not a capsule")
        self.assertFalse(view["readable"])

    def test_garbage_capsule_is_invalid(self):
        verdict = core.verify_capsule({"format": "nope"})
        self.assertEqual(verdict["verdict"], "INVALID")
        self.assertTrue(verdict["errors"])

    def test_attest_needs_a_real_source(self):
        with self.assertRaises(core.ProvenanceError):
            core.build_capsule(RECORD, {"name": "x"},
                               extract_of(RECORD),
                               "2026-12-01T05:30:00Z", self.seed)


if __name__ == "__main__":
    unittest.main()
