# The Provenance format, versions 1 and 2

This format is open. It belongs to no company. Anyone may
implement it, verify with it, or build on it, from this file
alone, without asking anyone and without paying anyone. The
file below is the whole contract: if a detail is not written
here, it is not part of the format.

A capsule, a chain entry, a daily root, and an export bundle
are each one JSON object, defined here field by field, so a
verifier written by anyone, anywhere, checks the same bytes the
same way and lands on the same verdict.

Version 1 is the original capsule: one record, one source, one
extract. Version 2 is the unified envelope: the same capsule
carrying one of four record types, a link to the author
previous capsule, and as many source extracts as the record
rests on. Both versions are defined in this file, and both stay
defined. The versioning rule is plain: a verifier states which
versions it accepts, and version 1 remains acceptable. A
version 1 capsule verifies under the version 1 rules forever;
nothing in version 2 reaches back and changes what a version 1
capsule means.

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

One rule about ranges matters: a root folds exactly the entries
inside the sequence range it declares, first_sequence through
last_sequence, and no others. A root is sealed once, at one
moment. Entries appended later on the same date stand on their
own links and signatures; they do not reach back and change
what an earlier root says, and a verifier must not fold them
into it.

## The capsule, version 2: the unified envelope

Version 2 keeps the version 1 sealing rule, the canonical
serialization, the signer object, the chain object, and the
signature construction exactly as they are. What changes is
what the capsule carries. Format string:
second-desk-provenance-capsule.

| Field | Meaning |
| --- | --- |
| format | The format string above. |
| version | 2. |
| record_type | One of FACT, OBLIGATION, SOURCE, EXPERIENCE. Sealed inside the body, so a capsule relabeled to another type no longer hashes to its capsule id. |
| payload | The record itself, a JSON object, sealed exactly as given. Its shape depends on the record type, defined below. |
| payload_hash | SHA-256 of the canonical serialization of payload. The version 2 counterpart of record_hash. |
| source | The same object as version 1: name, locator, record_id. For a FACT it names the source the record came from. For an OBLIGATION it names the register the row came from. For a SOURCE it names the register entry the description rests on. For an EXPERIENCE it names the report or record the account rests on. |
| extract_hashes | A list of SHA-256 hashes, one per source extract the record rests on, each over the extract UTF-8 bytes exactly as captured. Never empty: a capsule rests on at least one extract. The extracts themselves are never stored in the capsule. |
| retrieved_at | When the record was retrieved or the account was taken from its source. |
| attested_at | When the capsule was made. The chain date is the UTC date of attested_at, as in version 1. |
| author_previous | The capsule id of the author previous capsule, or null when this is the author first capsule. Sealed inside the body. The author is the signer: two capsules share an author when they share a signer key id. |
| signer | The signer object, same shape as version 1. |
| chain | Present only when the capsule sits in a chain, same shape as version 1. |
| capsule_id | SHA-256 of the canonical serialization of the capsule with the capsule_id and signature fields removed, as in version 1. |
| signature | The Ed25519 signature over the UTF-8 bytes of the capsule_id hex string, as in version 1. |

The author link: across a chain, each author capsules form
their own chain inside the chain. A version 2 capsule
author_previous must equal the capsule id of the latest earlier
chain entry signed by the same key, or null when no earlier
entry carries that key. Verification checks the link whenever a
chain is supplied and the capsule is part of it: the expected
link is computed from the chain, and a claimed link that
differs, whether replaced with another capsule id or removed
back to null, fails the author_link check. Outside a chain the
link is still sealed in the body and covered by the capsule id,
so it cannot be edited quietly; it is the chain that proves
which link was correct. Version 1 capsules carry no
author_previous field: a version 1 capsule counts as a FACT
capsule whose author link is its chain position, and it takes
part in the author chain as the author previous capsule for
whatever the author seals next.

Verification of a version 2 capsule runs the version 1 checks
with payload_hash in place of record_hash and extract_hashes in
place of extract_hash, plus the author_link check. The extract
check changes shape in one way: a verifier may supply any
number of extracts; every supplied extract must hash to a value
in extract_hashes, and the check reports how many of the sealed
extracts the supplied ones cover. Supplying none leaves the
check not checked, never silently passed, as in version 1.

### Payload shapes by record type

FACT: the record itself, as in version 1. Any JSON object. The
worked shape for public records is one field per source column,
sealed exactly as captured.

OBLIGATION: a dated duty, one register row. Required fields:
entity (who owes the duty), obligation (what the duty is),
due_date (when it falls due, YYYY-MM-DD), source (where the
duty is recorded), stakes (what happens if the date passes).
For register rows the obligation value is drawn from the
register controlled list of obligation types, kept with the
register schema. Two optional fields are named here so every
feed uses the same names for the same facts:
due_date_precision (how exact the due date is: exact, month,
or estimated, for the sources that give a month or a window
rather than a day), and noise_note (why a row may be noisy or
low confidence, in plain words). A feed may add further
fields; the five above must be present.

SOURCE: an entry describing where a dataset lives. Required
fields: register_id (the register own stable id for the entry),
name (the source name), holder (who holds the source), level
(one of federal, state, local, web_layer, international), url
(where the source lives), contents (what the source holds),
access_method (how the source is reached), cadence (how often
it changes), scale (how much it holds), scale_basis (what the
scale figure rests on: holder_stated when the holder claims it,
held_count when it is a count of what is actually held, unknown
when neither is known), has_dated_obligations (true when the
source holds dated duty fields, false when it does not),
adapter_status (where the work of reading it stands),
legal_note (the note the entry is held under). The scale and
scale_basis pair is deliberate: a scale quoted without its
basis reads as more certain than it is.

EXPERIENCE: a lesson or an event with its outcome, written by
a person or by an AI. Required fields: title (a summary of the
event), what_happened (what was tried or decided), outcome
(what came of it, stated as it happened). One optional field:
related_capsules, a list of capsule ids the account bears on.
An experience capsule proves its author wrote the account,
signed it, and has not quietly rewritten it since. It does not
prove the lesson in it is true, and the verdict notes say so.

## The export bundle

An author can take everything they have written out of any
server, in this open format, at any time. The export is one
JSON object. Format string: second-desk-provenance-export.

| Field | Meaning |
| --- | --- |
| format | The format string above. |
| version | 1. |
| author | The author public key document, same shape as the published key document: the key, its key id, and its fingerprint. |
| exported_at | When the export was made. |
| capsule_count | How many capsules the bundle holds. |
| capsules_fold | The fold (the same pairing fold the daily root uses) over the capsule ids, in bundle order. |
| capsules | Every capsule by this author, verbatim, in chain order. Version 1 and version 2 capsules both travel as they are. |
| roots | The daily root artifacts for the dates this author capsules carry, verbatim, where root artifacts exist. A root is sealed by whoever runs the chain, which is not always the author being exported. |
| notes | The honest limit, in words. |

The count and the fold are the drop detectors: a bundle with
one capsule silently removed fails both, because the count no
longer matches the list and the fold over the remaining ids no
longer recomputes. Verifying a bundle checks the shape, the
count, the fold, that every capsule was signed by the bundle
author key, every capsule verdict with the bundle itself as
the chain context (so author links check across the bundle),
and every root it carries: signature first, trust against a
trusted key when the verifier supplies one, and the fold
whenever the bundle holds the whole sequence range the root
declares, counting from the start of the chain. Where the
bundle does not hold that range, the fold is reported as not
checked, never as passed.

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

verify_capsule on a version 2 capsule also reports its version
and its record_type, and the notes carry the version 2 honest
limit: a capsule proves the record matches the source extracts
captured at the time stamped on it, and that it sits where its
author chain says it sits; it does not prove the source itself
was right, and it does not prove that the lesson in an
experience record is true, only that its author wrote it,
signed it, and has not quietly rewritten it since.

Export verification returns the same shape again: the bundle
checks by name (structure, capsule_count, capsules_fold,
author_consistency, capsules), one check per root artifact,
the per capsule counts, and the notes.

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
