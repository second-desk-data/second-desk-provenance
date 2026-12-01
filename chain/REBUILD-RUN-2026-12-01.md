# Production chain rebuild run

Run date: 2026-12-01. Base verification about 16:37 UTC,
SOURCE re-attestation about 16:40 UTC, obligation
re-attestation about 16:43 to 16:54 UTC, final verification
about 16:56 UTC, test suite about 16:58 to 17:02 UTC.

## What happened

The working chain file, chain/provenance-chain.jsonl, was
deleted on December 1, 2026, in the same storage sweep that
took other working files that day. The original chain held
5,337 entries. No other copy of the full chain survived. The
signer private key was never touched, and the December 1
root artifact survived.

The committed prefix was restored from git commit 987fedd:
exactly 9 entries (sequences 1 to 5, version 1 FACT
capsules; sequences 6 to 9, version 2 EXPERIENCE capsules).
Sequences 10 onward were re-attested on December 1, 2026,
from the durable input files, in the original order, under
the original signer key (key id c3a0999a09b8f2b7):

- Sequences 10 to 337: the 328 SOURCE payloads from
  niche-ai-products/179-countdown-engine/source-map/
  source-payloads.jsonl, in file order, attested through
  the Provenance core by the same method
  chain/SOURCE-ATTESTATION-RUN.md records: preflight over
  every payload (thirteen required fields, enforced
  vocabularies, boolean flag, every basis extract SHA-256
  recomputed and matched, register reference agreement,
  payload fields agreeing with the register entry in
  source-register.json), then batches of 50 with a full
  chain verification after each batch. Preflight passed
  328 of 328; all seven batch verifications returned
  VERIFIED; refused 0.
- Sequences 338 to 5,337: the 5,000 OBLIGATION rows of
  countdown register emission batch 1, from
  niche-ai-products/179-countdown-engine/emissions/
  batch-0001.jsonl, SHA-256
  2c944bb3f6708a68a1fb04351942e46466653ef7d66ed7415ab00df6bd77686b
  (recomputed before the run; it matches the recorded
  value). Attested by attest_obligations.py, rewritten this
  run to the recorded spec (see below). Preflight passed
  5,000 of 5,000 (every payload hash and every extract hash
  recomputed and matched). The run finished with exit code
  0; head linkage was checked as each entry appended, and
  the driver's closing verification returned VERIFIED over
  5,337 entries.

## What is identical and what is not

The re-attested capsules carry new attestation timestamps:
attested_at is the rebuild moment, and for the SOURCE
capsules retrieved_at is also the rebuild moment, because
the payload file carries no per entry retrieval timestamp
(the same honest note the original run recorded). The
OBLIGATION capsules seal the batch retrieved_at as given,
as the originals did. Timestamp derived fields therefore
differ from the originals: capsule ids, entry hashes, and
the chain head hash are new. The payloads, their order, and
the signer are identical to the originals. Nothing already
in the chain was edited, and the December 1 root was not
re-sealed.

One reconstruction choice is named plainly: the original
SOURCE capsules' source reference strings were recorded
only in the deleted chain. Following the description in
chain/SOURCE-ATTESTATION-RUN.md, each rebuilt SOURCE
capsule names the Second Desk source map register, its
locator points at the register entry in
source-register.json (with the register id as the anchor),
and its record id is the register id. The payloads
themselves are byte for byte the register payloads.

## Verification

Final verification, run directly against the rebuilt chain
with the December 1 root artifact supplied and the
published signer key as the trusted key: VERIFIED. 5,337
entries checked, 5,337 capsules VERIFIED, 0 FAILED,
0 INVALID. Composition: FACT 5, EXPERIENCE 4, SOURCE 328,
OBLIGATION 5,000. Spot checks: sequence 10 is SM-001,
sequence 337 is SM-328, sequence 338 carries register
reference 1, sequence 5,337 carries register reference
5,000, all signed by c3a0999a09b8f2b7. The root check
passes: the root folds exactly the entries in the sequence
range it declares.

December 1 root: untouched at every stage. The artifact at
chain/roots/2026-12-01.json hashes to
79d9dfa12d7e9ebb11889a735ca5f5f8d66fb0b991661a41e6c15c59250bd6fa
before and after the rebuild, and the first five chain
lines still hash to
7daa63fd39751f4b7041581e1a684cc2486f8c7c7751175e4bb67644c3d240e1.

Rebuilt chain head: entry hash
0debffb35696e14ea8689a7bb40028452bf74a9a852346c59d2e442609d2e29c
(sequence 5,337), capsule id
69a1446e822c86309cc216ed638a834a6d6c50584f925cc1e562f8d147a6f833.
The rebuilt chain file hashes to
b6f2179f2d96741470c21320877b22cf9193746634940fcb28ec0348d8864b68
(5,337 lines, 11,326,290 bytes).

## The pinned originals, as evidence

server/tests/test_production_chain.py was read before any
test ran. It is locally modified relative to commit
987fedd and pins the original chain's sealed values:

- ROOT_FILE_SHA256
  79d9dfa12d7e9ebb11889a735ca5f5f8d66fb0b991661a41e6c15c59250bd6fa
- ROOT_HASH (the December 1 root hash)
  28d5697819dcf042cb0200d6b422204468848a77805f171324b4802ba2e48ae1
- FIRST_FIVE_SHA256
  7daa63fd39751f4b7041581e1a684cc2486f8c7c7751175e4bb67644c3d240e1
- The root artifact's own chain_head_hash field, the entry
  hash of sequence 5 at sealing time:
  f887f55482f5467b542e7c137ce7171c259245ff37d81e8cc8d628f7e195a663

The original 5,337 entry chain's final head entry hash was
recorded only in the obligation run record, which was
deleted with the chain file; it is not recoverable, and
this record does not invent one. The rebuilt head above is
a new head over identical payloads in identical order, not
the original head.

## Test suite

Full suite (cd server, PYTHONPATH=src:., unittest
discover): 87 tests ran, 87 passed, OK. The production
chain module was also run on its own: 7 tests, 7 passed,
including test_root_artifact_untouched,
test_first_five_chain_lines_untouched,
test_chain_verifies_end_to_end,
test_production_export_verifies_with_root_fold, and
test_standalone_verifier_on_production_export over the
full 5,337 capsule export.

This is stated plainly because a failure was expected: the
production chain tests pin the sealed opening of the chain
(the root artifact, its hash, and the first five lines)
rather than the grown chain's head, and the rebuild
preserved that opening byte for byte, so the module passes
against the rebuilt chain. No test was edited to reach
this result.

## The rewritten driver

attest_obligations.py, at the provenance repo root, was
deleted with the other untracked working files and is
rewritten to the recorded spec: the batch file path is a
command line argument, --dry-run runs preflight only, exit
codes are 0 for full success, 2 for a partial stop, and 1
for a preflight or verify failure; preflight recomputes
every payload hash and source extract hash and refuses any
mismatch before anything is appended; each capsule's
source record_id carries the register_ref as a string;
attestation is idempotent by register reference, so a
stopped run resumes; the signing key loads from the
PROVENANCE_SIGNING_KEY environment variable when set, else
~/.second-desk-provenance/signing-key.json, and the driver
refuses any signer other than the production key.
