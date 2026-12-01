# Second Desk Provenance

Every fact ships with its receipt: a signed capsule that ties a record to the source extract it came from, so a stranger can check the claim mechanically instead of trusting the seller.

I sell data. Every dataset I ship rests on the same request: believe me. Believe the count, believe the date, believe the row came from the register I say it came from. That request does not scale, and it should not have to be made. Provenance is the engine I built to stop making it. When a record is captured, Provenance seals it into a capsule: the record, where it came from, the hash of the exact source extract it was taken from, and the time it was retrieved, signed with an Ed25519 key whose public half anyone can hold. From that moment the claim checks itself. A buyer recomputes the hashes, checks the signature, and gets a verdict with the full evidence trail. No account with me, no call home, no trust required.

The capsules also chain. Every attestation appends to one chain, each entry linked to the one before it, and every day the chain folds into a signed root artifact that a static page can carry and a mirror can copy byte for byte. That is the part that cannot be backfilled: a root published today proves the records existed today, in this order, in this form. Quietly changing a record later, or quietly moving its date, breaks the chain in a place anyone can point to.

The numbers up front, all of them from the test record in this repo: seven tools across two doors (an MCP server and a REST service, one core). Fifty five tests, all passing, including the tamper suite where planted attacks must fail: an altered record, a swapped date, a capsule forged under a stranger key, an extract that does not match, a chain entry removed, a chain entry altered, a daily root backdated. The signing code is Ed25519 in pure Python and it reproduces the RFC 8032 test vector exactly. And the worked example runs on real records: five rows from my court records dataset, attested, sealed into a daily root, and verified end to end.

## Tools

| Tool | What it does |
| --- | --- |
| attest_record | Wraps one record in a signed capsule: the record, its source reference, the hash of its source extract, and the retrieval timestamp. Appends to the chain when one is configured. |
| verify_capsule | Recomputes every hash, checks the signature, checks the signer against a trusted key when you supply one, and checks the chain link when a chain is supplied. Returns the verdict and the full evidence trail in one response. |
| verify_feed_sample | Verifies a batch of records from one feed against their capsules and extracts, one verdict per record plus a summary count. |
| capsule_inspect | Reads a capsule in one pass: the record fields it covers, its source, its hashes, its timestamps, its signer, its chain link. Verifies nothing. |
| chain_status | Reports the chain state: entry count, the dates covered, the head entry, and the root artifacts on file. |
| chain_verify | Verifies the whole chain: every entry link, every capsule in it, and every daily root artifact. A removed entry, an altered entry, and a backdated root all fail here. |
| chain_seal_day | Folds one day of the chain into its signed root artifact, ready to publish unchanged. |

The REST service exposes the same operations over HTTP (attest, verify, verify sample, inspect, capsule lookup by id, chain status, chain verify, seal day), bound to localhost by default. The verify response is the complete verdict object, evidence trail included, in one response: it is the response a public verify page renders.

The format is a contract, not an implementation detail: FORMAT.md defines the capsule, the chain entry, and the daily root field by field. INTEGRATION.md is the exact contract a feed follows to ship its records with capsules.

## Setup

You need Python on the machine. I test on Python 3.12. The server is Python standard library only: nothing to install.

1. Make a signing key. The private half stays on your machine, outside any repo, with owner only permissions. The public half is made to be published.

```
PYTHONPATH=server/src python3 -m provenance keygen ~/.second-desk-provenance
```

2. Point your MCP client at the server, with the key and the chain in the environment:

```json
{
  "mcpServers": {
    "provenance": {
      "command": "python3",
      "args": ["-m", "provenance"],
      "env": {
        "PYTHONPATH": "/path/to/provenance/server/src",
        "PROVENANCE_SIGNING_KEY": "/home/you/.second-desk-provenance/signing-key.json",
        "PROVENANCE_CHAIN": "/home/you/provenance-chain.jsonl",
        "PROVENANCE_ROOTS": "/home/you/provenance-roots"
      }
    }
  }
}
```

3. Attest at capture time, verify anywhere, seal the day after it closes in UTC with chain_seal_day, and publish the root artifact unchanged.

To run the REST service instead: PYTHONPATH=server/src python3 -m provenance rest (it binds 127.0.0.1, port 8791, unless PROVENANCE_REST_HOST and PROVENANCE_REST_PORT say otherwise).

If you would rather run it in a container, the Dockerfile in this repo builds the same stdio server.

## Examples

The worked example in examples/ reads five real rows from the Court Records Search sample store, attests them, seals the day, and verifies everything. Its output, from the run recorded in TEST-EVIDENCE.md:

```
Records read from the sample store: 5
  attested docket 5641305 as capsule 828aaa314cf0069d (sequence 1)
  ...
Daily root for 2026-12-01: 3e545d570463f372fe5c7d92b8e8006f6fda80453ec0a18fcbb87a48bf06afa7
First capsule verdict: VERIFIED
  check structure      True
  check record_hash    True
  check extract_hash   True
  check capsule_id     True
  check signature      True
  check signer_trust   True
  check chain_link     True
Feed sample: 5 of 5 verified
Chain verdict: VERIFIED (5 entries, capsules {"VERIFIED": 5, "FAILED": 0, "INVALID": 0})
Worked example result: ALL VERIFIED
```

And the production chain is already running. It started on December 1, 2026, with the same five court records as its first entries, under signer key id c3a0999a09b8f2b7. The first daily root hash is 28d5697819dcf042cb0200d6b422204468848a77805f171324b4802ba2e48ae1, and the artifact sits in chain/roots/2026-12-01.json in this repo, next to the chain file itself. The public key is in keys/seconddesk-provenance.pub.json. Anyone can verify that root today, and every root after it chains back to this one. That is the point of starting now: yesterday root cannot be made tomorrow.

## Limits

Know the limits before you rely on it. A capsule proves the record matches the source extract captured at the time stamped on it. It does not prove the source itself was right. If the register was wrong, the capsule faithfully proves you copied the register. Verification is only as strong as the trusted key: a signature proves a capsule matches the key inside it, and only checking that key against the published key proves whose capsule it is, which is why the signer_trust check reports not checked when no trusted key is supplied, instead of quietly passing. A check whose input was not supplied, like the extract check on a capsule verified without its extract, is reported as not checked in the same response, never as passed. The chain proves order and existence from the day it started; it says nothing about records captured before it existed, and nothing in this repo backdates a claim into it. The daily root protects history only once it is published somewhere the signer cannot rewrite, so publish it, and mirror it. Pure Python Ed25519 signs a capsule in tens of milliseconds, which is plenty for record attestation and the wrong tool for signing a million rows a minute. The MCP server speaks stdio; the REST service is a plain HTTP service on localhost by default, and putting it on a public address with attestation open means anyone can ask your key to sign, so attest behind your own gate or not at all.

## License

MIT. The code is open; what a purchase buys is the finished package, the setup help, and the support.
