# Chain recovery run, second recovery of December 1

Run date: 2026-12-01, about 20:23 to 20:37 UTC.
This record sits beside chain/REBUILD-RUN-2026-12-01.md,
which documents the first rebuild of the same day. Read
that record for the full history; this one covers only
what this run found and did.

## What happened

A schema check run after the first rebuild found the test
suite at 77 of 87, with all ten failures tracing to two
files missing from the working tree:
chain/provenance-chain.jsonl and
standalone/provenance_verify.py, both shown as deleted in
git status. A later deletion round, after the first
rebuild had finished and verified, took them again. The
rebuilt chain had never been committed, so git held only
the nine entry base chain of commit 987fedd.

Nothing else was missing. The signer key was untouched.
The December 1 root artifact survived. The attestation
driver attest_obligations.py survived as an untracked
file, and both durable inputs survived:
source-payloads.jsonl (328 payloads) in the source map
lane and emissions/batch-0001.jsonl in the countdown lane,
the batch recomputing to its recorded SHA-256
2c944bb3f6708a68a1fb04351942e46466653ef7d66ed7415ab00df6bd77686b.

## What this run did

- standalone/provenance_verify.py: restored from git,
  byte exact (it was tracked; the restored file is
  identical to the committed version).
- Base chain, sequences 1 to 9: restored from git commit
  987fedd.
- Sequences 10 to 337: the 328 SOURCE payloads
  re-attested in file order through the Provenance core,
  under the production signer (key id c3a0999a09b8f2b7),
  with the same preflight the recorded method names:
  thirteen required fields, enforced vocabularies, the
  boolean flag, every basis extract SHA-256 recomputed
  and matched, register reference agreement, and payload
  fields agreeing with the register entry in
  source-register.json (verbatim fields directly, the
  renamed fields contents, cadence, and scale against
  what_it_holds, update_cadence, and record_scale, and
  has_dated_obligations derived from
  dated_obligation_fields, yes and partial meaning true;
  the derived distribution, 212 true and 116 false,
  matches the original run record). Preflight passed 328
  of 328. Attestation ran in batches of 50 with a full
  chain verification after each batch; all seven batch
  verifications returned VERIFIED. Each capsule source
  reference names the Second Desk source map register,
  its locator points at the register entry in
  source-register.json with the register id as the
  anchor, and its record id is the register id, the same
  reconstruction the first rebuild recorded.
- Sequences 338 to 5,337: the 5,000 OBLIGATION rows of
  emission batch 1, attested by attest_obligations.py as
  it stands. Preflight passed 5,000 of 5,000 (every
  payload hash and extract hash recomputed and matched);
  the run finished with exit code 0 and its closing
  verification returned VERIFIED over 5,337 entries.

## Verification

Final verification, run directly against the recovered
chain with the December 1 root artifact supplied and the
published signer key as the trusted key: VERIFIED.
5,337 entries checked, 5,337 capsules VERIFIED, 0 FAILED,
0 INVALID. Composition: FACT 5, EXPERIENCE 4, SOURCE 328,
OBLIGATION 5,000. Spot checks: sequence 10 is SM-001,
sequence 337 is SM-328, sequence 338 carries register
reference 1, sequence 5,337 carries register reference
5,000, all signed by c3a0999a09b8f2b7.

The sealed opening is preserved byte for byte: the root
artifact still hashes to
79d9dfa12d7e9ebb11889a735ca5f5f8d66fb0b991661a41e6c15c59250bd6fa
and the first five chain lines still hash to
7daa63fd39751f4b7041581e1a684cc2486f8c7c7751175e4bb67644c3d240e1,
the values pinned in server/tests/test_production_chain.py.
The root was not re-sealed and nothing already in the
chain was edited.

Full test suite (cd server, PYTHONPATH=src:., unittest
discover): 87 tests ran, 87 passed, OK, including the
production chain module and its standalone verifier test
over the full 5,337 capsule export.

## What is identical and what is not

The re-attested capsules again carry new attestation
timestamps, so capsule ids, entry hashes, and the chain
head are new, exactly as the first rebuild recorded. The
payloads, their order, and the signer are identical to
the originals. Recovered chain head: entry hash
40e133401db936d20f4423c3b2be4ac60ec3c1c5fdc721813606b1047b9f9447
(sequence 5,337), capsule id
6809382d09c840d2e472d2a8d4190e60928d108d34d661facb6e94c30ad4e7c5.
The chain file hashes to
0c500f2e968322561cd8c0a087f6051a51dfcfd5bf36b1627cdd2a31be96883b
(5,337 lines, 11,326,290 bytes, the same byte size as the
first rebuild's file).

## Lock in

This recovery ends with a local git commit holding the
full 5,337 entry chain, the attestation driver, and the
run records (this file, REBUILD-RUN-2026-12-01.md, and
SOURCE-ATTESTATION-RUN.md), so a later deletion of working
files can be undone with a checkout instead of a third
re-attestation. The commit is local only; the push to the
GitHub home remains a separate owed step.
