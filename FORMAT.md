# The Provenance format, version 1

This file is the contract. A capsule, a chain entry, and a daily
root are each one JSON object, defined here field by field, so a
verifier written by anyone, anywhere, checks the same bytes the
same way and lands on the same verdict.

## Canonical serialization

Every digest and every signature input in this format is computed
over the canonical serialization of a JSON object: keys sorted,
compact separators, UTF-8, no trailing newline. In Python that is
json.dumps with sort_keys=True, separators=(",", ":"),
ensure_ascii=False, encoded as UTF-8. Two implementations that
disagree about the canonical bytes disagree about everything, so
this rule comes first.

All hashes are SHA-256, written as 64 lowercase hex characters.
All timestamps are UTC, ISO 8601, second precision, with a Z
suffix: 2026-12-01T06:18:00Z. All dates are the UTC date,
YYYY-MM-DD.

## The capsule

A capsule is the receipt for one record. Format string:
second-desk-provenance-capsule.

| Field | Meaning |
| --- | --- |
| format | The format string above. |
| version | 1. |
| record | The record payload, a JSON object, sealed exactly as given. |
| record_hash | SHA-256 of the canonical serialization of record. |
| source | An object: name (the source the record came from), locator (where the source lives: a URL, or a dataset plus a table or file reference), record_id (the id of this record inside the source, or null when the source has none). |
| extract_hash | SHA-256 of the source extract, over its UTF-8 bytes exactly as captured. The extract itself is never stored in the capsule. |
| retrieved_at | When the record was retrieved from its source. |
| attested_at | When the capsule was made. The chain date of a capsule is the UTC date of attested_at. |
| signer | An object: algorithm (ed25519), public_key (64 hex characters), key_id (the first 16 hex characters of the SHA-256 of the public key bytes). |
| chain | Present only when the capsule sits in a chain. An object: sequence (its position, counting from 1), previous (the capsule id of the entry before it, or null for the first), date (the chain date). |
| capsule_id | SHA-256 of the canonical serialization of the capsule with the capsule_id and signature fields removed. |
| signature | The Ed25519 signature, 128 hex characters, over the UTF-8 bytes of the capsule_id hex string, made with the signer key. |

The sealing rule is the one CapsuleKit proved: the digest covers
the whole body with the digest field itself left out, so anyone
holding the capsule can recompute it from the capsule alone.

## The extract

The extract is the piece of the source the record came from: the
row, the filing, the page section, byte for byte as captured. A
feed defines its own extract serialization once and holds it
stable (INTEGRATION.md gives the rules and the court records
example). Verification hashes the extract a verifier supplies and
compares it to extract_hash. No extract supplied means that one
check is reported as not checked; it is never silently passed.

## The chain

A chain is a JSON lines file, one entry per line, in sequence
order. Format string for each entry:
second-desk-provenance-chain.

| Field | Meaning |
| --- | --- |
| format | The format string above. |
| sequence | The position, counting from 1, with no gaps. |
| date | The chain date of the entry: the UTC date of its capsule attested_at. |
| capsule_id | The id of the capsule this entry holds. |
| previous_capsule_id | The capsule id of the entry before it, or null for the first entry. |
| previous_entry_hash | The entry hash of the entry before it. For the first entry, 64 zero characters. |
| entry_hash | SHA-256 of the concatenation previous_entry_hash + capsule_id, as UTF-8 text. |
| capsule | The full capsule, verbatim. |

Because every entry names the hash of the entry before it, a
removed entry breaks the sequence and the link at once, and an
altered entry breaks its own capsule checks and every later
link that was computed over it.

## The daily root

One artifact per day, a single JSON object, self contained: a
static page can carry it and a mirror can copy it byte for byte
with no other context. File name: the date, YYYY-MM-DD.json.
Format string: second-desk-provenance-root.

| Field | Meaning |
| --- | --- |
| format | The format string above. |
| version | 1. |
| date | The day this root speaks for. |
| root_hash | The fold of that day entry hashes (below). |
| entry_count | How many entries the day holds. |
| first_sequence | The sequence of the day first entry, or null on an empty day. |
| last_sequence | The sequence of the day last entry, or null on an empty day. |
| previous_root_hash | The root hash of the most recent earlier root, or null for the first root ever sealed. |
| chain_head_hash | The entry hash of the last chain entry at sealing time. |
| signer | The signer object, same shape as the capsule signer. |
| public_key_fingerprint | The full SHA-256 of the public key bytes, 64 hex characters. |
| generated_at | When the root was sealed. |
| signature | The Ed25519 signature over the UTF-8 bytes of the SHA-256 hex of the canonical serialization of the root with the signature field removed. |

The fold: take the day entry hashes in sequence order. Pair
adjacent hashes and hash the concatenation of each pair; an odd
last hash is paired with itself. Repeat until one hash remains.
An empty day folds to the SHA-256 of the text
second-desk-provenance-empty-day, so an empty day still has a
root and a gap in publication is visible as a missing artifact,
never as a missing day nobody can see.

A root fails verification when any of these is true: its
signature does not verify; it was signed by a key other than the
trusted key; its date does not match the attested dates of the
entries it claims (the backdating case); its fold, count, or
sequence range does not match the entries the chain holds for
that date.

## The verdict object

verify_capsule returns one object: the capsule id, the verdict
(VERIFIED, FAILED, or INVALID), a checks list where every check
that ran names itself and its result (true, false, or null when
the check could not run because its input was not supplied), an
errors list naming each failure in words, and the notes, which
always carry the honest limit. INVALID means the object cannot
be read as a capsule at all. FAILED means it reads as a capsule
and at least one check failed. VERIFIED means every check that
ran passed, with the checks that did not run named as not
checked in the same response.

chain_verify returns the same shape at chain scale: the entry
link check, the per capsule counts, and one check per root
artifact supplied.

## Keys

The signer key pair is Ed25519. The private key is a 32 byte
seed, held by the signer only, in a file with owner only
permissions, outside any repo. The public key is 32 bytes,
published freely; the public key document (format
second-desk-provenance-public-key) carries the key, its key id,
and its full SHA-256 fingerprint. Verification needs the public
key and nothing secret. A signature proves a capsule matches the
key inside it; only checking that key against a trusted key the
verifier already holds proves whose capsule it is. That is why
the signer_trust check exists, and why it reports not checked
when no trusted key is supplied.
