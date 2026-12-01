# Test evidence: Second Desk Provenance v1

Everything below comes from my own build run on December 1,
2026. The suite, the transport checks, the worked example, and
the production chain start were all run against the code in
this repo, on my own machine, with nothing outside it touched.

## The suite: 55 of 55 passing

```
cd server && PYTHONPATH=src:. python3 -m unittest discover -s tests -t .
Ran 55 tests in 7.826s
OK
```

What the suite holds, by file:

- test_ed25519.py (10 tests): the RFC 8032 section 7.1 test
  vector reproduced exactly (same public key from the same
  seed, same signature over the empty message), sign and verify
  round trips, determinism, and the failure cases: wrong
  message, wrong key, a flipped signature byte, malformed
  inputs failing closed.
- test_capsule.py (8 tests): capsule shape and hashes, the
  capsule id recomputation, a valid capsule verifying with the
  full trail (structure, record hash, extract hash, capsule id,
  signature, signer trust), the not checked reporting when no
  extract or trusted key is supplied, inspection, and a garbage
  capsule landing on INVALID.
- test_tamper.py (11 tests): the proof bar, detailed below.
- test_chain.py (6 tests): entry links in order, capsules
  carrying their links, chain status, the self contained root
  artifact written and reloaded, a clean chain verifying end
  to end, and a missing chain file reading as an empty chain.
- test_feed_sample.py (4 tests): a clean sample verifying, one
  bad record failing alone, a record that is not the record
  inside its capsule failing, and an item with no capsule
  landing on INVALID.
- test_mcp.py (9 tests): dispatch for attest, verify, inspect,
  and feed sample, unknown tool and missing argument errors,
  and the JSON-RPC flow: initialize, tools/list naming all
  seven tools, a tools/call round trip, notifications answered
  with silence.
- test_rest.py (7 tests): health, the public key document,
  attest then verify over HTTP with the verdict and the full
  trail in one response body, verify sample over HTTP, capsule
  lookup by id from a configured chain, a 404 for an unknown
  route and an unknown capsule id, and a 400 for a body that is
  not JSON.

## The proof bar: planted tampering, every case FAILED

The build was not called built until each of these came back
FAILED. Each one is a named test in test_tamper.py.

1. **Altered record.** A terminated case in a sealed capsule
   was quietly changed to open. FAILED on the record hash and
   the capsule id.
2. **Swapped date.** The retrieval date was replaced with an
   earlier one, to make the capture look older. FAILED on the
   capsule id: the date sits inside the sealed body, so the
   body no longer hashes to the id the signature covers.
3. **Forged capsule.** The same record sealed under an
   attacker key and presented as ours. Checked against the
   trusted key, FAILED on signer trust, and on nothing else:
   the forgery is internally perfect, which is exactly why the
   trust check exists.
4. **Extract mismatch.** A genuine capsule verified against an
   extract that is not the extract it was sealed from. FAILED
   on the extract hash alone.
5. **Signature tamper.** One byte of the signature flipped.
   FAILED on the signature check.
6. **Capsule id tamper.** The capsule id replaced with a
   plausible one. FAILED.
7. **Removed chain entry.** The middle entry of a three entry
   chain deleted from the chain file. FAILED: the sequence and
   the links break at once.
8. **Altered chain entry.** A record edited inside its capsule
   in the chain file itself. FAILED on that capsule checks.
9. **Backdated root.** A root artifact claiming November 30
   for entries attested on December 1, folded and signed with
   the real key over the real entries, so the date is the only
   lie. FAILED: a root cannot speak for a day its entries do
   not belong to, and its fold matches no day the chain holds.
10. **Root from a wrong key.** A correctly folded root signed
    by an attacker key. FAILED on the trust check.

The positive cases sit beside them in the same suite: a valid
capsule verifies with its full trail, a feed sample batch
verifies, and the daily chain verifies end to end.

## The worked example

examples/worked_example.py reads real rows from the Court
Records Search sample store (the Western District of North
Carolina slice, 18,475 records), treats each row exactly as
captured as its source extract, attests, seals the day, and
verifies. Demo run, throwaway key:

```
Records read from the sample store: 5
  attested docket 5641305 as capsule 828aaa314cf0069d (sequence 1)
  attested docket 72065604 as capsule f2c6de8461855e0c (sequence 2)
  attested docket 7872706 as capsule 49de419a551c23be (sequence 3)
  attested docket 61726470 as capsule 1b4ad6d4ce68b06d (sequence 4)
  attested docket 6901908 as capsule 4d9f3e6fbf876056 (sequence 5)
Daily root for 2026-12-01: 3e545d570463f372fe5c7d92b8e8006f6fda80453ec0a18fcbb87a48bf06afa7
First capsule verdict: VERIFIED
Feed sample: 5 of 5 verified
Chain verdict: VERIFIED (5 entries, capsules {"VERIFIED": 5, "FAILED": 0, "INVALID": 0})
Worked example result: ALL VERIFIED
```

## Transport checks

Over real stdio, initialize answered with serverInfo name
provenance, version 1.0.0, and tools/list named the seven
tools. Over real HTTP on localhost, GET /health answered 200
with status ok and GET /public-key answered 200 with the
signer public key document.

## The production chain start

The chain only gets valuable by running, and yesterday root
cannot be backfilled, so the production chain started the day
this build landed.

- Chain start date: **2026-12-01** (UTC).
- Signer key id: **c3a0999a09b8f2b7**. The private seed sits
  outside this repo, in an owner only folder with owner only
  permissions, and appears nowhere in this repo, the chain
  file, or any artifact. The public key ships in this repo at
  keys/seconddesk-provenance.pub.json, fingerprint
  c3a0999a09b8f2b7f59022cfed7dd6096adb0475583135bc76edfec2d1110659.
- First entries: the same five court records from the worked
  example, attested into chain/provenance-chain.jsonl as
  sequences 1 to 5.
- First daily root: **28d5697819dcf042cb0200d6b422204468848a77805f171324b4802ba2e48ae1**,
  five entries folded, artifact at chain/roots/2026-12-01.json.
- The production run of the worked example against that key
  and chain ended with the same line as the demo: capsule
  VERIFIED with all seven checks true, feed sample 5 of 5,
  chain VERIFIED, ALL VERIFIED.

# Test evidence: version 2, the unified envelope

Added December 1, 2026, the same night as the version 1 record
above. The version 1 evidence stands as written; this section
records the version 2 run.

## The suite: 86 of 86 passing

```
cd server && PYTHONPATH=src:. python3 -m unittest discover -s tests -t .
Ran 86 tests in 11.381s
OK
```

The 55 version 1 tests pass unchanged, except one: the MCP
tool count test now expects eight tools, because export_author
is a required addition, not a change to any existing tool. The
31 new tests, by file:

- test_envelope_v2.py (17 tests): each of the four record
  types attests and verifies, with the verdict reporting its
  version and type; a capsule resting on two extracts verifies
  with one supplied; payload shapes are refused at attestation
  (an OBLIGATION missing its due date, a SOURCE missing its
  legal note); the five source register fields (register_id,
  name, level, url, scale_basis) are each required, and the
  level and scale_basis vocabularies are enforced; empty
  extracts are refused; a version 1 capsule verifies through
  the same path and reports type FACT, version 1. A two author
  chain keeps each author links separate and every capsule
  verifies against the full chain.
- test_gate.py (8 tests): the export bundle shape, count,
  fold, author key, and roots; the export verifies standalone;
  the two author export holds only that author capsules; and
  the standalone verifier, run as a plain script from a
  scratch directory with the package kept off the import path,
  verifies a fresh version 2 capsule, fails a tampered one
  with exit code 1, verifies a version 1 capsule, and verifies
  an export bundle.
- test_production_chain.py (6 tests): the production chain
  itself, guarded. Detailed below.

## The new tamper cases, one by one

Every case below came back FAILED or INVALID, on the check
named. A tamper case that comes back VERIFIED is a build
failure, full stop.

1. Record type swapped on a sealed capsule: an OBLIGATION
   capsule relabeled FACT. FAILED, on capsule_id: the type
   sits inside the sealed body, so the body no longer hashes
   to the id.
2. Author link replaced: the link on an author second capsule
   replaced with another capsule id, the body re-sealed and
   re-signed with the real key, and the chain itself rewritten
   to hold the forged capsule with its entry hashes recomputed,
   the full history rewrite. FAILED on author_link alone, and
   the rewritten chain FAILED with it. Every other check
   passed; the link check is what catches a rewritten history.
3. Author link removed: the same rewrite with the link set to
   null. FAILED on author_link alone. The field deleted
   outright instead lands INVALID on structure.
4. OBLIGATION due date altered: the due date inside a sealed
   payload moved from 2027-01-01 to 2027-06-01. FAILED on
   payload_hash and capsule_id.
5. Export bundle with one capsule dropped: one capsule
   silently removed, count and fold left as exported. FAILED
   on capsule_count and capsules_fold, the two detectors the
   bundle format defines for exactly this.
6. Wrong extract against a version 2 capsule: FAILED on
   extract_hashes alone.

## One design fix the tests forced

The December 1 root was sealed over sequences 1 to 5 before
the seed capsules existed, and the seeds are also dated
December 1. The version 1 chain verifier folded every entry
of a date into that date root, which would have failed the
sealed root the moment the seeds landed. The rule now stands
as FORMAT.md states it: a root folds exactly the entries in
the sequence range it declares. The version 1 tamper tests
(the backdated root, the wrong key root) pass under the new
rule, and seal_day now refuses to overwrite an existing root
artifact at all: a root is sealed once, never quietly
replaced. One consequence is named plainly: entries 6 to 9
are dated December 1 and were appended after that day root
was sealed, so they stand on their chain links and signatures
with no root fold over them. The December 2 root is the first
root that folds a day whole under the new rule.

A second fix came out of the two author export test: a root
is sealed by whoever runs the chain, which is not always the
author being exported, so export verification enforces root
trust only when the caller names a trusted key, and otherwise
reports the root signer in the check detail, never hidden.
The standalone verifier carries the same rule.

## The production chain after seeding

- Entries: **9**. Sequences 1 to 5 are version 1 FACT
  capsules, the five court records. Sequences 6 to 9 are
  version 2 EXPERIENCE capsules, in event order: sequence 6,
  the Glama dummy key failure and its fix (capsule
  17b099c1a45af046b38a0549b56102340bb34932f13d5dc34288ee109419a0e0);
  sequence 7, the Bulwark build, 49 of 49 tests (capsule
  ca40c36b3b9f8dd1bb6780649eea079df920be9ba63be9d8251234ac97c017a3);
  sequence 8, the Citadel build, 77 of 77 tests (capsule
  2d9ac32b274478cd3e5d756f1f5cbb8c7f50ad4fc458a1d571d3b0fade97e3cf);
  sequence 9, the Provenance build itself, 55 of 55 tests and
  the chain started (capsule
  dc4f1013504388e8eafdc2a474c998f45734cd30cfd368cba7096ea3334e3d15),
  naming the other three seeds in related_capsules.
- Each seed rests on a snapshot of the evidence file it came
  from, taken before any evidence file was extended, in
  examples/seed-extracts/. The living files will grow; the
  snapshots will not, so the seed extract hashes check
  forever.
- Chain verdict: **VERIFIED**, 9 of 9 capsules, with the
  December 1 root supplied and the published public key as
  the trusted key. The author links run through the seeds:
  each seed author_previous is the capsule before it,
  counting the version 1 capsules as the author earlier work.
- The December 1 root is untouched: the artifact file still
  hashes to
  79d9dfa12d7e9ebb11889a735ca5f5f8d66fb0b991661a41e6c15c59250bd6fa,
  its root hash is still
  28d5697819dcf042cb0200d6b422204468848a77805f171324b4802ba2e48ae1,
  and the first five chain lines still hash to
  7daa63fd39751f4b7041581e1a684cc2486f8c7c7751175e4bb67644c3d240e1.
  A test pins all three values; any change fails the suite
  loudly.
- The export of the production author holds all 9 capsules
  and verifies standalone, with the December 1 root fold
  actually checked and passing, and the standalone verifier
  run against that export returns VERIFIED.

Over real stdio, initialize answered with serverInfo name
provenance, version 2.0.0, and tools/list named the eight
tools, attest_record among them with record_type, extracts,
and version in its parameters, and export_author in the list.
Over real HTTP on localhost, POST /export against the
production chain returned the bundle itself: 9 capsules, and
verify_export on that response returned VERIFIED.
