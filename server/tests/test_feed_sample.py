import copy
import unittest

from provenance import core
from tests.helpers import (RECORD, RECORD_2, RECORD_3,
                           extract_of, source_of)


class TestFeedSample(unittest.TestCase):
    def setUp(self):
        self.seed, self.public = core.generate_keypair()
        self.items = []
        for record in (RECORD, RECORD_2, RECORD_3):
            capsule = core.build_capsule(
                record, source_of(record), extract_of(record),
                "2026-12-01T05:30:00Z", self.seed)
            self.items.append(
                {"record": record, "extract": extract_of(record),
                 "capsule": capsule})

    def test_clean_sample_verifies(self):
        result = core.verify_feed_sample(
            self.items, trusted_public_key=self.public.hex())
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["summary"],
                         {"VERIFIED": 3, "FAILED": 0,
                          "INVALID": 0})
        self.assertTrue(result["all_verified"])
        self.assertEqual(
            [r["verdict"] for r in result["results"]],
            ["VERIFIED"] * 3)

    def test_one_bad_record_fails_alone(self):
        items = copy.deepcopy(self.items)
        items[1]["extract"] = items[1]["extract"].replace(
            "terminated", "open_or_unknown")
        result = core.verify_feed_sample(
            items, trusted_public_key=self.public.hex())
        self.assertEqual(result["summary"]["VERIFIED"], 2)
        self.assertEqual(result["summary"]["FAILED"], 1)
        self.assertFalse(result["all_verified"])
        self.assertEqual(result["results"][1]["verdict"],
                         "FAILED")

    def test_record_outside_its_capsule_fails(self):
        items = copy.deepcopy(self.items)
        items[0]["record"] = dict(items[0]["record"],
                                  status="open_or_unknown")
        result = core.verify_feed_sample(
            items, trusted_public_key=self.public.hex())
        self.assertEqual(result["results"][0]["verdict"],
                         "FAILED")

    def test_item_without_capsule_is_invalid(self):
        result = core.verify_feed_sample(
            [{"record": RECORD, "extract": extract_of(RECORD)}])
        self.assertEqual(result["summary"]["INVALID"], 1)


if __name__ == "__main__":
    unittest.main()
