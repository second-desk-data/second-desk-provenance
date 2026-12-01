"""Second Desk Provenance: every fact ships with its receipt."""

__version__ = "2.0.0"

CAPSULE_FORMAT = "second-desk-provenance-capsule"
CHAIN_FORMAT = "second-desk-provenance-chain"
ROOT_FORMAT = "second-desk-provenance-root"
EXPORT_FORMAT = "second-desk-provenance-export"

# The four record types that ride in the version 2 envelope.
# A version 1 capsule is a FACT capsule written before the
# envelope had a name for its type.
RECORD_TYPES = ("FACT", "OBLIGATION", "SOURCE", "EXPERIENCE")

HONEST_LIMIT = (
    "A capsule proves the record matches the source extract "
    "captured at the time stamped on it. It does not prove the "
    "source itself was right.")

HONEST_LIMIT_V2 = (
    "A capsule proves the record matches the source extracts "
    "captured at the time stamped on it, and that it sits "
    "where its author chain says it sits. It does not prove "
    "the source itself was right, and it does not prove that "
    "the lesson in an experience record is true, only that "
    "its author wrote it, signed it, and has not quietly "
    "rewritten it since.")
