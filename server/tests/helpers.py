"""Shared fixtures for the Provenance suites: one key pair, one
record in the shape of the court records the worked example
uses, and a helper that builds a small attested chain in a
temporary folder."""

import os
import tempfile

from provenance import core

RECORD = {
    "company_name": "Biesse America, Inc.",
    "role": "defendant",
    "court_name": "District Court, W.D. North Carolina",
    "docket_id": "5641305",
    "date_filed": "2015-09-18",
    "date_terminated": "2016-09-14",
    "status": "terminated",
    "nature_of_suit": "Civil Rights: Jobs",
    "has_outcome": 0,
}

RECORD_2 = {
    "company_name": "National Delivery Systems, Inc.",
    "role": "defendant",
    "court_name": "District Court, W.D. North Carolina",
    "docket_id": "7872706",
    "date_filed": "2018-09-13",
    "date_terminated": "2018-10-24",
    "status": "terminated",
    "nature_of_suit": "710 Labor: Fair Standards",
    "has_outcome": 0,
}

RECORD_3 = {
    "company_name": "Wells Fargo Bank, N.A.",
    "role": "defendant",
    "court_name": "District Court, W.D. North Carolina",
    "docket_id": "72065604",
    "date_filed": "2025-12-22",
    "date_terminated": "",
    "status": "open_or_unknown",
    "nature_of_suit": "890 Other Statutory Actions",
    "has_outcome": 0,
}

FIELDS = ("company_name", "role", "court_name", "docket_id",
          "date_filed", "date_terminated", "status",
          "nature_of_suit", "has_outcome")

SOURCE_NAME = "Court records dataset, U.S. District Court " \
              "for the Western District of North Carolina"
SOURCE_LOCATOR = "Second Desk court records store, sample " \
                 "slice (sample.db, records table)"


def extract_of(record):
    """The source extract for a record, in the shape the
    integration contract defines: one field=value line per
    field, in schema order, over the row exactly as captured."""
    return "\n".join("%s=%s" % (field, record[field])
                     for field in FIELDS)


def source_of(record):
    return {"name": SOURCE_NAME, "locator": SOURCE_LOCATOR,
            "record_id": record["docket_id"]}


class ChainFixture:
    """A temporary folder holding a chain with the three
    fixture records attested into it, plus its roots folder."""

    def __init__(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.chain_path = os.path.join(self.dir, "chain.jsonl")
        self.roots_dir = os.path.join(self.dir, "roots")
        self.seed, self.public = core.generate_keypair()
        self.capsules = []
        for record in (RECORD, RECORD_2, RECORD_3):
            out = core.attest_record(
                record, source_of(record), extract_of(record),
                self.seed,
                retrieved_at="2026-12-01T05:30:00Z",
                chain_path=self.chain_path)
            self.capsules.append(out["capsule"])

    def cleanup(self):
        self._tmp.cleanup()

    def entries(self):
        return core.read_chain(self.chain_path)

    def seal_today(self):
        date = self.capsules[0]["chain"]["date"]
        return core.seal_day(self.chain_path, date, self.seed,
                             self.roots_dir)
