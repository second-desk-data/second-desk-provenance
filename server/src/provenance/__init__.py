"""Second Desk Provenance: every fact ships with its receipt."""

__version__ = "1.0.0"

CAPSULE_FORMAT = "second-desk-provenance-capsule"
CHAIN_FORMAT = "second-desk-provenance-chain"
ROOT_FORMAT = "second-desk-provenance-root"

HONEST_LIMIT = (
    "A capsule proves the record matches the source extract "
    "captured at the time stamped on it. It does not prove the "
    "source itself was right.")
