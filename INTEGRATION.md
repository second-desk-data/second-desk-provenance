# Integration contract: putting capsules on a feed

This is the exact contract a feed follows to ship its records
with provenance capsules, written for the lanes that wire it in
next: the filings API responses and the deadline product feeds,
Deadline Book first. Nothing here needs redesign to adopt. If a
feed does what this file says, its records verify with the
unmodified Provenance tools, and its buyers can check a record
without trusting the feed.

The format itself is defined in FORMAT.md. This file is about
who produces what, in what shape, and when.

## What a feed produces, per record

For every record the feed ships, four things exist at capture
time:

1. **The record**: the row as the feed ships it, as one JSON
   object. The capsule seals the record exactly as given, so
   the feed must attest the record it ships, not a draft of it.
   If the shipped row changes, it is a new attestation.
2. **The extract**: the piece of the source the record came
   from, exactly as captured, as text. The feed defines its
   extract serialization once, in writing, and holds it stable
   forever, because every later verification hashes the extract
   the same way. The rule for choosing it: the extract is the
   smallest piece of the source that fully determines the
   record, serialized in a fixed field order with fixed
   separators. Worked example, from the court records feed that
   already runs this contract in the worked example: one
   field=value line per field, in schema order, joined with
   newlines, over the row exactly as it sits in the source
   store. A feed that cannot state its extract rule in one
   paragraph is not ready to attest.
3. **The source reference**: an object with name, locator, and
   record_id.
   - name: the source itself, in the form a buyer would
     recognize. Conventions the adopting lanes use: for a
     Deadline Book row, the FMCSA dataset the row came from;
     for a filings API record, the state registry the filing
     came from.
   - locator: where the source lives. A URL when the source is
     public at a stable address; otherwise the dataset name
     plus the table, file, or register reference a person with
     access to the source would use to find the same extract
     again.
   - record_id: the id of the record inside the source (the
     docket number, the entity id, the filing number), or null
     when the source has no per record id.
4. **retrieved_at**: when the feed retrieved the record from
   its source, UTC, ISO 8601 with a Z suffix. This is a claim
   the signer stands behind; it is the capture time of the
   extract, not the time the row was formatted for shipping.

## How attestation happens

The feed calls attest_record once per record, at capture time,
before the record ships. Three doors, one core; pick per stack:

- **MCP tool** attest_record with arguments: record (object),
  source (object as above), extract (string), retrieved_at
  (string, optional; defaults to the moment of the call, which
  is only honest when the call happens at capture),
  chain_path (optional when PROVENANCE_CHAIN is set in the
  server environment).
- **REST** POST /attest with the same fields as the JSON body.
- **Python** provenance.core.attest_record(record, source,
  extract, seed, retrieved_at=..., chain_path=...).

The signing key is the feed operator key, loaded from the
PROVENANCE_SIGNING_KEY environment variable (a key file path, a
key JSON document, or a 64 character hex seed). The private key
never ships, never sits in a repo, and never appears in a
response. All Second Desk feeds attest into the one production
chain, so their records share one history and one set of daily
roots.

The call returns the capsule. **The feed ships the capsule with
the record, verbatim, as one JSON object.** Recommended row
shape for a feed file or an API response:

```json
{
  "record": { "...": "the row as shipped" },
  "provenance": { "...": "the capsule, verbatim" }
}
```

A feed may add the capsule id at row level for indexing, but
the capsule itself is never edited, trimmed, or reformatted
after attestation. Any change to any field breaks the capsule
id, by design.

## What a buyer does with it

A buyer who holds a row and its capsule can verify without the
feed being involved at all:

1. Get the trusted signer public key from a place the buyer
   already trusts (the key document published on the Second
   Desk site and mirrored in this repo under keys/, fingerprint
   checked against the fingerprint published with it).
2. Call verify_capsule (MCP), POST /verify (REST), or
   provenance.core.verify_capsule with: the capsule, the
   extract when the buyer can pull the same source extract
   themselves, and trusted_public_key set to the published key.
3. Read the verdict object. VERIFIED means every check that ran
   passed. The checks list says exactly what ran: structure,
   record_hash, extract_hash, capsule_id, signature,
   signer_trust, and chain_link when a chain was supplied.
   A check marked null was not checked, and the response says
   why. Nobody has to guess what a verdict rests on.

To check a sample of a feed before buying the whole feed, the
buyer asks for a sample in the verify_feed_sample shape: a list
of items, each with record, extract, and capsule, and runs one
call. The response gives a verdict per record and a summary
count.

To check that a capsule really sits in the public chain, the
buyer runs chain_verify against a copy of the chain file and
the published root artifacts, or waits for the public verify
page that renders the same verdict object.

## The daily seal, and publication

Once a day, after the day closes in UTC, the operator runs
chain_seal_day for that date against the production chain. It
writes one root artifact, named by date, into the roots folder.
The artifact is published unchanged: the same bytes go to the
site and to any mirror. Rules that keep publication honest:

- A root is sealed once. If a day was sealed wrong, the fix is
  a new attestation day and a note, never a quietly replaced
  artifact; mirrors make replacement visible anyway.
- A day with no attestations still gets a root (the empty day
  fold is defined in FORMAT.md), so a missing artifact always
  means a missed publication, never a quiet day.
- The chain file itself is append only. Corrections to a
  record are new records and new capsules; history is never
  rewritten.

## Versioning and rejection rules

Every object carries its format string and version. A verifier
must reject, as INVALID, any capsule whose format is not
second-desk-provenance-capsule or whose version is not 1, and
must say so in the verdict rather than guessing. A future
version 2 will be a new format definition; version 1 capsules
keep verifying under version 1 rules forever, because the daily
roots already published speak for them.

## Errors a feed will see

Attestation refuses, with a plain error and nothing signed,
when: the record is not a JSON object; the source has no name
or no locator; or no signing key is configured. Verification
never refuses: a malformed capsule is a verdict of INVALID
with the reasons named, which is the answer a buyer needs.

## The honest limit, restated for feed copy

Any page or listing that describes a capsuled feed says this,
in plain words, next to the claim: a capsule proves the record
matches the source extract captured at the time stamped on it.
It does not prove the source itself was right. Provable dates
and provable matching are the product. Truth of the underlying
register stays the register keeper's job, and the capsule is
what lets a buyer check our work against it.
