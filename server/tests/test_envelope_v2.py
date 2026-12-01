"""The version 2 unified envelope: four record types in one
capsule shape, the author link sealed in the body, and the
new tamper cases the envelope adds. A tamper case that comes
back VERIFIED is a build failure, full stop."""

import copy
import os
import tempfile
import unittest

from provenance import core
from provenance.errors import ProvenanceError
from tests.helpers import RECORD, extract_of, source_of

OBLIGATION = {
    "entity": "Biesse America, Inc.",
    "obligation": "Keep the BIPD insurance filing in force",
    "due_date": "2027-01-01",
    "source": "FMCSA insurance filings register",
    "stakes": "Operating authority lapses if the filing "
              "drops",
}

SOURCE_ENTRY = {
    "register_id": "SM-001",
    "name": "FMCSA Licensing and Insurance filings",
    "holder": "Federal Motor Carrier Safety Administration",
    "level": "federal",
    "url": "https://li-public.fmcsa.dot.gov",
    "contents": "Motor carrier insurance filings, BMC-91 "
                "and BMC-35, with effective dates",
    "access_method": "Public download, licensing and "
                     "insurance filings search",
    "cadence": "Daily",
    "scale": "About 800 thousand active carriers",
    "scale_basis": "holder_stated",
    "has_dated_obligations": True,
    "adapter_status": "First adapter, in build",
    "legal_note": "United States government release, public "
                  "records",
}

EXPERIENCE = {
    "title": "The demo capsule verifies",
    "what_happened": "Sealed a sample record, then checked "
                     "the capsule with the public key alone",
    "outcome": "Verdict VERIFIED with the full trail",
    "related_capsules": [],
}

EXTRACT = "the register row, exactly as captured"


def _verify(capsule, seed_public, **kwargs):
    kwargs.setdefault("extracts", [EXTRACT])
    kwargs.setdefault("trusted_public_key", seed_public.hex())
    return core.verify_capsule(capsule, **kwargs)


class TestFourTypes(unittest.TestCase):
    def setUp(self):
        self.seed, self.public = core.generate_keypair()
        self.source = {"name": "Test register",
                       "locator": "test register, row 1",
                       "record_id": "1"}

    def _build(self, payload, record_type):
        return core.build_capsule_v2(
            payload, self.source, [EXTRACT],
            "2026-12-01T05:30:00Z", self.seed,
            record_type=record_type)

    def test_fact_attests_and_verifies(self):
        capsule = self._build(RECORD, "FACT")
        verdict = _verify(capsule, self.public)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["record_type"], "FACT")
        self.assertEqual(verdict["version"], 2)

    def test_obligation_attests_and_verifies(self):
        capsule = self._build(OBLIGATION, "OBLIGATION")
        verdict = _verify(capsule, self.public)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["record_type"], "OBLIGATION")

    def test_source_attests_and_verifies(self):
        capsule = self._build(SOURCE_ENTRY, "SOURCE")
        verdict = _verify(capsule, self.public)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["record_type"], "SOURCE")

    def test_experience_attests_and_verifies(self):
        capsule = self._build(EXPERIENCE, "EXPERIENCE")
        verdict = _verify(capsule, self.public)
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["record_type"], "EXPERIENCE")

    def test_multiple_extracts(self):
        capsule = core.build_capsule_v2(
            RECORD, self.source, [EXTRACT, "a second extract"],
            "2026-12-01T05:30:00Z", self.seed)
        verdict = core.verify_capsule(
            capsule, extracts=[EXTRACT],
            trusted_public_key=self.public.hex())
        self.assertEqual(verdict["verdict"], "VERIFIED")
        checks = {c["check"]: c for c in verdict["checks"]}
        self.assertTrue(checks["extract_hashes"]["ok"])

    def test_shape_refused_at_attest(self):
        bad = dict(OBLIGATION)
        del bad["due_date"]
        with self.assertRaises(ProvenanceError):
            self._build(bad, "OBLIGATION")
        bad = dict(SOURCE_ENTRY)
        del bad["legal_note"]
        with self.assertRaises(ProvenanceError):
            self._build(bad, "SOURCE")

    def test_source_register_fields_refused_at_attest(self):
        """The five fields the source register carries
        (register_id, name, level, url, scale_basis) are
        required in a SOURCE payload, and the two closed
        vocabularies are enforced: a scale without an honest
        basis does not get signed."""
        for field in ("register_id", "name", "level", "url",
                      "scale_basis"):
            bad = dict(SOURCE_ENTRY)
            del bad[field]
            with self.assertRaises(ProvenanceError,
                                   msg=field):
                self._build(bad, "SOURCE")
        bad = dict(SOURCE_ENTRY)
        bad["scale_basis"] = "estimated"
        with self.assertRaises(ProvenanceError):
            self._build(bad, "SOURCE")
        bad = dict(SOURCE_ENTRY)
        bad["level"] = "county"
        with self.assertRaises(ProvenanceError):
            self._build(bad, "SOURCE")

    def test_no_extract_refused(self):
        with self.assertRaises(ProvenanceError):
            core.build_capsule_v2(
                RECORD, self.source, [],
                "2026-12-01T05:30:00Z", self.seed)

    def test_version1_capsule_reports_fact(self):
        capsule = core.build_capsule(
            RECORD, source_of(RECORD), extract_of(RECORD),
            "2026-12-01T05:30:00Z", self.seed)
        verdict = core.verify_capsule(
            capsule, extract=extract_of(RECORD),
            trusted_public_key=self.public.hex())
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertEqual(verdict["record_type"], "FACT")
        self.assertEqual(verdict["version"], 1)


class TestAuthorChain(unittest.TestCase):
    """Two authors writing into one chain: each author link
    chain stays separate, and the whole chain verifies."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.chain_path = os.path.join(
            self._tmp.name, "chain.jsonl")
        self.seed_a, self.public_a = core.generate_keypair()
        self.seed_b, self.public_b = core.generate_keypair()
        self.source = {"name": "Test register",
                       "locator": "test register",
                       "record_id": None}
        self.capsules = []
        plan = ((self.seed_a, "A1"), (self.seed_b, "B1"),
                (self.seed_a, "A2"), (self.seed_b, "B2"),
                (self.seed_a, "A3"))
        for seed, label in plan:
            out = core.attest_record(
                {"label": label}, self.source, EXTRACT, seed,
                retrieved_at="2026-12-01T05:30:00Z",
                chain_path=self.chain_path, version=2)
            self.capsules.append(out["capsule"])

    def test_links_form_separate_author_chains(self):
        a_ids = [self.capsules[i]["capsule_id"]
                 for i in (0, 2, 4)]
        b_ids = [self.capsules[i]["capsule_id"]
                 for i in (1, 3)]
        self.assertIsNone(
            self.capsules[0]["author_previous"])
        self.assertIsNone(
            self.capsules[1]["author_previous"])
        self.assertEqual(
            self.capsules[2]["author_previous"], a_ids[0])
        self.assertEqual(
            self.capsules[3]["author_previous"], b_ids[0])
        self.assertEqual(
            self.capsules[4]["author_previous"], a_ids[1])

    def test_each_capsule_author_link_verifies(self):
        entries = core.read_chain(self.chain_path)
        for capsule in self.capsules:
            public = self.public_a \
                if capsule["signer"]["key_id"] \
                == core.ed25519.key_id(self.public_a) \
                else self.public_b
            verdict = core.verify_capsule(
                capsule, extracts=[EXTRACT],
                trusted_public_key=public.hex(),
                chain_entries=entries)
            self.assertEqual(verdict["verdict"], "VERIFIED",
                             verdict["errors"])
            checks = {c["check"]: c
                      for c in verdict["checks"]}
            self.assertTrue(checks["author_link"]["ok"])

    def test_whole_chain_verifies(self):
        verdict = core.verify_chain(self.chain_path)
        self.assertEqual(verdict["verdict"], "VERIFIED")


class TestEnvelopeTampering(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.chain_path = os.path.join(
            self._tmp.name, "chain.jsonl")
        self.seed, self.public = core.generate_keypair()
        self.source = {"name": "Test register",
                       "locator": "test register",
                       "record_id": None}
        self.first = core.attest_record(
            {"label": "one"}, self.source, EXTRACT, self.seed,
            retrieved_at="2026-12-01T05:30:00Z",
            chain_path=self.chain_path,
            version=2)["capsule"]
        self.second = core.attest_record(
            OBLIGATION, self.source, EXTRACT, self.seed,
            retrieved_at="2026-12-01T05:30:00Z",
            chain_path=self.chain_path, version=2,
            record_type="OBLIGATION")["capsule"]
        self.entries = core.read_chain(self.chain_path)

    def _verify(self, capsule):
        return core.verify_capsule(
            capsule, extracts=[EXTRACT],
            trusted_public_key=self.public.hex(),
            chain_entries=self.entries)

    @staticmethod
    def _failed_checks(verdict):
        return {c["check"] for c in verdict["checks"]
                if c["ok"] is False}

    def _rewrite_chain_with(self, forged):
        """Replace the chain entry at the forged capsule
        claimed sequence with the forged capsule, recomputing
        the entry hashes from that position forward, the way
        an attacker rewriting history would have to. Returns
        the rewritten entries."""
        entries = copy.deepcopy(self.entries)
        position = forged["chain"]["sequence"] - 1
        entries[position]["capsule"] = forged
        entries[position]["capsule_id"] = forged["capsule_id"]
        for index in range(position, len(entries)):
            entry = entries[index]
            if index:
                entry["previous_entry_hash"] = \
                    entries[index - 1]["entry_hash"]
                entry["previous_capsule_id"] = \
                    entries[index - 1]["capsule_id"]
                entry["capsule"]["chain"]["previous"] = \
                    entries[index - 1]["capsule_id"]
            entry["entry_hash"] = core._entry_hash(
                entry["previous_entry_hash"],
                entry["capsule_id"])
        with open(self.chain_path, "w",
                  encoding="utf-8") as handle:
            for entry in entries:
                handle.write(core.canonical_json(entry) + "\n")
        return core.read_chain(self.chain_path)

    def test_record_type_swapped_fails(self):
        """A sealed OBLIGATION capsule relabeled as a FACT
        capsule. The type sits inside the sealed body, so the
        body no longer hashes to the capsule id."""
        bad = copy.deepcopy(self.second)
        bad["record_type"] = "FACT"
        verdict = self._verify(bad)
        self.assertEqual(verdict["verdict"], "FAILED")
        self.assertIn("capsule_id",
                      self._failed_checks(verdict))

    def test_author_link_replaced_fails(self):
        """The author link is replaced with another capsule
        id and the capsule is re-sealed and re-signed with
        the real key, and the chain itself is rewritten to
        hold the forged capsule with its entry hashes
        recomputed, the full history rewrite. Every check
        passes except one: the link no longer matches the
        author chain, and that alone must fail the capsule
        and the chain."""
        body = copy.deepcopy(self.second)
        body["author_previous"] = "b" * 64
        body["capsule_id"] = core.capsule_id_of(body)
        body["signature"] = core.ed25519.sign(
            self.seed,
            body["capsule_id"].encode("utf-8")).hex()
        self.entries = self._rewrite_chain_with(body)
        verdict = self._verify(body)
        self.assertEqual(verdict["verdict"], "FAILED")
        self.assertEqual(self._failed_checks(verdict),
                         {"author_link"})
        chain = core.verify_chain(
            self.chain_path,
            trusted_public_key=self.public.hex())
        self.assertEqual(chain["verdict"], "FAILED")

    def test_author_link_removed_fails(self):
        """The author link is set to null on an author second
        capsule, re-sealed and re-signed with the real key,
        and the chain rewritten to hold it. The chain holds a
        previous capsule by this author, so a null link is a
        lie and fails on the link check alone. Deleting the
        field outright is a structure failure instead."""
        body = copy.deepcopy(self.second)
        body["author_previous"] = None
        body["capsule_id"] = core.capsule_id_of(body)
        body["signature"] = core.ed25519.sign(
            self.seed,
            body["capsule_id"].encode("utf-8")).hex()
        self.entries = self._rewrite_chain_with(body)
        verdict = self._verify(body)
        self.assertEqual(verdict["verdict"], "FAILED")
        self.assertEqual(self._failed_checks(verdict),
                         {"author_link"})

        deleted = copy.deepcopy(self.second)
        del deleted["author_previous"]
        verdict = self._verify(deleted)
        self.assertEqual(verdict["verdict"], "INVALID")

    def test_obligation_due_date_altered_fails(self):
        """The due date inside a sealed OBLIGATION payload is
        moved. The payload hash and the capsule id both
        break."""
        bad = copy.deepcopy(self.second)
        bad["payload"]["due_date"] = "2027-06-01"
        verdict = self._verify(bad)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = self._failed_checks(verdict)
        self.assertIn("payload_hash", failed)
        self.assertIn("capsule_id", failed)

    def test_wrong_extract_fails(self):
        verdict = core.verify_capsule(
            self.second, extracts=["some other extract"],
            trusted_public_key=self.public.hex(),
            chain_entries=self.entries)
        self.assertEqual(verdict["verdict"], "FAILED")
        self.assertEqual(self._failed_checks(verdict),
                         {"extract_hashes"})


if __name__ == "__main__":
    unittest.main()
