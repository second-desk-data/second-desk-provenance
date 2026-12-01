"""The proof bar: planted tampering must fail verification in
every case. Each test names the attack it plants. A tamper case
that comes back VERIFIED is a build failure, full stop."""

import copy
import json
import unittest

from provenance import core
from tests.helpers import (ChainFixture, RECORD, extract_of,
                           source_of)


class TestCapsuleTampering(unittest.TestCase):
    def setUp(self):
        self.seed, self.public = core.generate_keypair()
        self.capsule = core.build_capsule(
            RECORD, source_of(RECORD), extract_of(RECORD),
            "2026-12-01T05:30:00Z", self.seed)
        self.extract = extract_of(RECORD)

    def verify(self, capsule, **kwargs):
        kwargs.setdefault("extract", self.extract)
        kwargs.setdefault("trusted_public_key", self.public.hex())
        return core.verify_capsule(capsule, **kwargs)

    def test_altered_record_fails(self):
        """A field of the record is changed after attestation
        (a terminated case quietly becomes an open one)."""
        bad = copy.deepcopy(self.capsule)
        bad["record"]["status"] = "open_or_unknown"
        verdict = self.verify(bad)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = {c["check"] for c in verdict["checks"]
                  if c["ok"] is False}
        self.assertIn("record_hash", failed)
        self.assertIn("capsule_id", failed)

    def test_swapped_date_fails(self):
        """The retrieval date is swapped for an earlier one, to
        make the record look older than the capture is."""
        bad = copy.deepcopy(self.capsule)
        bad["retrieved_at"] = "2026-11-15T05:30:00Z"
        verdict = self.verify(bad)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = {c["check"] for c in verdict["checks"]
                  if c["ok"] is False}
        # The date sits inside the sealed body, so the body no
        # longer hashes to the capsule id the signature covers.
        # The binding is what catches the swap.
        self.assertIn("capsule_id", failed)

    def test_forged_capsule_wrong_key_fails(self):
        """An attacker seals the same record with their own key
        and presents the capsule as ours. Checked against the
        trusted key, it must fail."""
        attacker_seed, _ = core.generate_keypair()
        forged = core.build_capsule(
            RECORD, source_of(RECORD), extract_of(RECORD),
            "2026-12-01T05:30:00Z", attacker_seed)
        verdict = self.verify(forged)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = {c["check"] for c in verdict["checks"]
                  if c["ok"] is False}
        self.assertEqual(failed, {"signer_trust"})

    def test_extract_mismatch_fails(self):
        """The capsule is genuine but the extract supplied with
        it is not the extract it was sealed from."""
        wrong_extract = self.extract.replace(
            "terminated", "open_or_unknown")
        verdict = self.verify(self.capsule, extract=wrong_extract)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = {c["check"] for c in verdict["checks"]
                  if c["ok"] is False}
        self.assertEqual(failed, {"extract_hash"})

    def test_signature_tamper_fails(self):
        """One byte of the signature is flipped."""
        bad = copy.deepcopy(self.capsule)
        raw = bytearray(bytes.fromhex(bad["signature"]))
        raw[0] ^= 1
        bad["signature"] = bytes(raw).hex()
        verdict = self.verify(bad)
        self.assertEqual(verdict["verdict"], "FAILED")
        failed = {c["check"] for c in verdict["checks"]
                  if c["ok"] is False}
        self.assertIn("signature", failed)

    def test_capsule_id_tamper_fails(self):
        """The capsule id is replaced with a plausible one."""
        bad = copy.deepcopy(self.capsule)
        bad["capsule_id"] = "a" * 64
        verdict = self.verify(bad)
        self.assertEqual(verdict["verdict"], "FAILED")


class TestChainTampering(unittest.TestCase):
    def setUp(self):
        self.fx = ChainFixture()
        self.addCleanup(self.fx.cleanup)
        sealed = self.fx.seal_today()
        self.root = sealed["root"]
        self.date = self.root["date"]

    def _rewrite_chain(self, entries):
        with open(self.fx.chain_path, "w",
                  encoding="utf-8") as handle:
            for entry in entries:
                handle.write(core.canonical_json(entry) + "\n")

    def _verify(self, roots):
        return core.verify_chain(
            self.fx.chain_path, roots=roots,
            trusted_public_key=self.fx.public.hex())

    def test_clean_chain_verifies(self):
        verdict = self._verify([self.root])
        self.assertEqual(verdict["verdict"], "VERIFIED")

    def test_removed_entry_fails(self):
        """The middle entry is deleted from the chain file."""
        entries = self.fx.entries()
        del entries[1]
        self._rewrite_chain(entries)
        verdict = self._verify([self.root])
        self.assertEqual(verdict["verdict"], "FAILED")

    def test_altered_entry_fails(self):
        """A record inside a chained capsule is edited in
        place, in the chain file itself."""
        entries = self.fx.entries()
        entries[0]["capsule"]["record"]["status"] = \
            "open_or_unknown"
        self._rewrite_chain(entries)
        verdict = self._verify([self.root])
        self.assertEqual(verdict["verdict"], "FAILED")

    def test_backdated_root_fails(self):
        """A root artifact claims yesterday for entries that
        were attested today. It is folded and signed with the
        real key over the real entries, so only the date is a
        lie, and the date alone must sink it."""
        entries = self.fx.entries()
        body = {
            "format": core.ROOT_FORMAT,
            "version": 1,
            "date": "2026-11-30",
            "root_hash": core._fold_root(
                [e["entry_hash"] for e in entries]),
            "entry_count": len(entries),
            "first_sequence": entries[0]["sequence"],
            "last_sequence": entries[-1]["sequence"],
            "previous_root_hash": None,
            "chain_head_hash": entries[-1]["entry_hash"],
            "signer": core.signer_block(self.fx.public),
            "public_key_fingerprint":
                core.ed25519.key_fingerprint(self.fx.public),
            "generated_at": core.utc_now(),
        }
        from provenance import ed25519
        body["signature"] = ed25519.sign(
            self.fx.seed,
            core.sha256_bytes(
                core.canonical_bytes(body)).encode("utf-8")).hex()
        verdict = self._verify([body])
        self.assertEqual(verdict["verdict"], "FAILED")
        root_checks = [c for c in verdict["checks"]
                       if c["check"] == "root 2026-11-30"]
        self.assertTrue(root_checks)
        self.assertFalse(root_checks[0]["ok"])

    def test_root_from_wrong_key_fails(self):
        """A root folded correctly but signed by an attacker
        key fails the trust check."""
        attacker_seed, attacker_public = core.generate_keypair()
        entries = self.fx.entries()
        body = {
            "format": core.ROOT_FORMAT,
            "version": 1,
            "date": self.date,
            "root_hash": core._fold_root(
                [e["entry_hash"] for e in entries]),
            "entry_count": len(entries),
            "first_sequence": entries[0]["sequence"],
            "last_sequence": entries[-1]["sequence"],
            "previous_root_hash": None,
            "chain_head_hash": entries[-1]["entry_hash"],
            "signer": core.signer_block(attacker_public),
            "public_key_fingerprint":
                core.ed25519.key_fingerprint(attacker_public),
            "generated_at": core.utc_now(),
        }
        from provenance import ed25519
        body["signature"] = ed25519.sign(
            attacker_seed,
            core.sha256_bytes(
                core.canonical_bytes(body)).encode("utf-8")).hex()
        verdict = self._verify([body])
        self.assertEqual(verdict["verdict"], "FAILED")


if __name__ == "__main__":
    unittest.main()
