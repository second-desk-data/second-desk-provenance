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

Since version 2, the capsule is the single shared envelope for
the whole operation, not a filings only format. Four writers
ride in it: data feeds write FACT capsules (the contract
below), the countdown engine register writes OBLIGATION
capsules, the source map writes SOURCE capsules, and the
operation itself writes EXPERIENCE capsules. The signing stays
in one place: every writer attests through the Provenance
signer, into the one production chain, under the one published
key. No lane runs its own signer and no lane runs its own
chain. A second chain would split the history buyers check,
and a second signer would split the trust they check it
against.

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

For a version 2 capsule the same doors take three more
arguments: record_type (FACT, OBLIGATION, SOURCE, or
EXPERIENCE), extracts (a list of extract strings, at least one;
extract stays accepted for the single extract case), and
version set to 2. The MCP attest_record tool seals version 2
by default; the Python core seals version 1 unless version=2
is passed, so existing library callers keep their behavior.
The author link is never an argument a writer sets by hand on
a chain: when a capsule is attested into a chain, the signer
computes author_previous from the chain itself, as the capsule
id of the latest entry carrying the signer key. A writer that
attests outside a chain passes author_previous explicitly, or
leaves it null for a first capsule.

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

## How the countdown register emits OBLIGATION capsules

The countdown engine keeps one obligations register: every
dated obligation from every public record family, normalized
to entity, obligation, due date, source, and stakes. The
register emits one OBLIGATION capsule per register row, at
capture time, when the row is first taken from its source:

- payload is the row itself: entity, obligation, due_date,
  source, stakes, plus any family fields the register keeps.
  Those five are the contract; a row missing one is not
  attested until it is complete.
- The extract is the source extract the row rests on: the
  filing, notice, or register entry the row was read from,
  serialized under the same one paragraph extract rule the
  FACT contract above defines. A row computed from more than
  one source rests on all of them: pass every extract, and
  extract_hashes carries one hash per source.
- The source reference names the register and the family: name
  is the register the row came from, locator finds the row
  inside it, record_id is the register row id.
- When an obligation is satisfied, corrected, or lapses, the
  register does not edit the capsule. It writes a new row and
  a new capsule, and the daily clock history stays readable:
  what was believed, when, and on what evidence. The register
  keeps its own bookkeeping (days left, open or closed) outside
  the capsule; the capsule is the evidence, not the workflow.

## How the source map emits SOURCE capsules

The source map is a living register of public data sources.
It emits one SOURCE capsule per register entry, when the entry
is first written and again whenever the entry materially
changes (a new capsule each time; the old one stays as the
record of what the entry said before). The payload is the
entry, with these fields, mapped one to one from the register:

- register_id: the register own stable id (the map SM-###
  ids). This is the field a reader cites.
- name: the source name as the register carries it.
- holder: who holds the source.
- level: one of federal, state, local, web_layer,
  international.
- url: where the source lives. Note the distinction the
  envelope keeps: payload url is the source own address,
  while the capsule source locator points at the register
  entry itself, the place this description rests on.
- contents, access_method, cadence: what the source holds,
  how it is reached, how often it changes.
- scale and scale_basis: how much the source holds, and what
  that figure rests on, one of holder_stated, held_count, or
  unknown. The register never upgrades a holder claim into a
  held count; the basis travels with the number or the
  capsule does not seal.
- has_dated_obligations: true when the source holds dated
  obligation fields. This flag is what ranks the adapter
  queue the countdown engine grows by.
- adapter_status and legal_note: where the reading work
  stands, and the note the entry is held under (the standing
  government records only rule, stated per source).

The extract for a SOURCE capsule is the register entry itself,
serialized as captured: the entry is the record, and the
register page or export it was taken from is the source it
rests on.

## EXPERIENCE capsules: who writes them

An EXPERIENCE capsule is an account of something that was
tried or decided, with its outcome, written by whoever did
the work, a person or an AI. The operation writes its own:
builds, predictions, launches, and their results, each resting
on the report or record it came from (a build TEST-EVIDENCE
file, a listing record, a result log), hashed exactly the way
a fact rests on its source extract. The source reference names
that report and where it lives. related_capsules names the
capsules the account bears on, where it bears on any.

The first four sit in the production chain at sequences 6
through 9, written the night the chain started: the Glama
dummy key failure and its fix, the Bulwark build (49 of 49
tests), the Citadel build (77 of 77 tests), and the Provenance
build itself (55 of 55 tests, and the chain started). They are
the worked example of the type: outcomes stated as they
happened, gaps named inside the outcome, and the extract is a
snapshot of the evidence file as it stood that night, so the
hash still checks after the living file grows.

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

Two more paths belong to the reader, and neither needs this
server at all:

- **Export.** The export_author tool (MCP), POST /export
  (REST), or the export_author CLI command writes out
  everything one author has sealed: every capsule by that
  author key id, in chain order, in the open format, plus the
  author public key document and the daily roots covering
  them, as one portable bundle file. The bundle carries a
  capsule count and a fold over the capsule ids, so a capsule
  dropped from the bundle after export is detectable by
  anyone. Taking your records out is a right the format
  guarantees, not a favor a server grants.
- **The standalone verifier.** standalone/provenance_verify.py
  is one self contained Python file, standard library only,
  importing nothing from this package. Anyone runs it with a
  capsule or an export bundle, plus a public key, and gets
  the verdict and the evidence trail. If this server and this
  whole code tree vanished tomorrow, that file still reads
  every capsule and every bundle the format defines, versions
  1 and 2 alike.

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
states which versions it accepts, and says so in the verdict
rather than guessing. The verifiers in this repo accept
versions 1 and 2. A capsule whose format is not
second-desk-provenance-capsule, or whose version the verifier
does not accept, is INVALID, with the reason named. Version 1
capsules keep verifying under version 1 rules forever, because
the daily roots already published speak for them; version 2
adds fields and types without changing one rule a version 1
capsule is checked by. A feed sample carries FACT capsules
only, in either version; an OBLIGATION, SOURCE, or EXPERIENCE
capsule inside a feed sample fails that item, because a sample
is a claim about shipped records, not about the register, the
map, or the log.

## Errors a feed will see

Attestation refuses, with a plain error and nothing signed,
when: the record is not a JSON object; the source has no name
or no locator; or no signing key is configured. Version 2
attestation also refuses when: the record type is not one of
the four; the payload is missing a field its type requires
(an OBLIGATION without a due date, a SOURCE without a legal
note or without any of register_id, name, level, url, or
scale_basis, a scale_basis or level outside its vocabulary);
or no extract is supplied, because a capsule rests on at
least one source extract. Verification never refuses: a
malformed capsule is a verdict of INVALID with the reasons
named, which is the answer a buyer needs.

## The honest limit, restated for feed copy

Any page or listing that describes a capsuled feed says this,
in plain words, next to the claim: a capsule proves the record
matches the source extract captured at the time stamped on it.
It does not prove the source itself was right. Provable dates
and provable matching are the product. Truth of the underlying
register stays the register keeper's job, and the capsule is
what lets a buyer check our work against it.

Copy that describes the register, the map, or the experience
log adds the second half of the version 2 limit: the capsule
also proves the record sits where its author chain says it
sits, and for an experience record it proves only that its
author wrote the account, signed it, and has not quietly
rewritten it since. It does not prove the lesson in it is
true.
