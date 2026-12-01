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
