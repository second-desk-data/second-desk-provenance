# Source map attestation run

Run date and time: 2026-12-01, attestation completed at
about 07:12 UTC (01:12 Central). Record written the same
morning.

## What ran

The source map register payloads were attested into the
production chain as version 2 SOURCE capsules, through the
Provenance core, under the production signer key (key id
c3a0999a09b8f2b7, matching the published key document). Input:
source-payloads.jsonl and source-register.json from the
source map lane (niche-ai-products/179-countdown-engine/
source-map/).

Each capsule rests on the basis extract the payload file
carries, and the SHA-256 of every extract was recomputed
from the extract bytes and matched against the hash in the
file before anything was signed. Each capsule source
reference names the Second Desk source map register, with
the locator pointing at the register entry the description
rests on and the record id set to the register id.

## Counts

- Payloads read: 328
- Attested into the chain: 328 (sequences 10 through 337)
- Already present in the chain: 0 (the chain held no SOURCE
  capsules before this run)
- Refused: 0
- Chain entries before the run: 9
- Chain entries after the run: 337

Attestation ran in seven batches (six of 50, one of 28),
with a full chain verification after each batch. Every batch
verification returned VERIFIED, so the run never stopped.

## Preflight

Before any signing, every payload was checked without
writing anything: all thirteen required SOURCE fields
present, level and scale_basis inside the enforced
vocabularies, has_dated_obligations a boolean, the extract
hash recomputed and matched, the register reference in the
payload file agreeing with the payload register id and name,
and the payload fields agreeing with the register entry
itself on every field the register carries verbatim. All 328
payloads passed every check.

Field distribution as attested: level federal 133, state
164, local 7, web_layer 2, international 22. scale_basis
held_count 133, holder_stated 67, unknown 128.
has_dated_obligations true 212, false 116.

## Refusals

None. No payload was refused, and no payload was edited to
make it fit.

## Spelling mappings applied

None. The payload file arrived already normalized to the
enforced vocabularies, so the mapping step found nothing to
map. Zero mappings were applied. An earlier read of the
interim file had shown display spellings (for example a
level written as web and scale basis values written as
holder's stated count and our held count); the source map
lane re emitted the file in the final shape before this
pass, and the fresh preflight read confirmed every value
already sits inside the enforced sets.

## Chain verdict

Final verification over the whole chain, with the December
1 root artifact supplied and the published signer key as
the trusted key: VERIFIED. 337 entries checked, 337
capsules VERIFIED, 0 FAILED, 0 INVALID. Spot checks on the
first and last SOURCE capsules (SM-001 at sequence 10 and
SM-328 at sequence 337), each verified with its basis
extract and the chain as context, both returned VERIFIED
with their author links in place.

## December 1 root

Untouched. The root artifact at chain/roots/2026-12-01.json
hashes to
79d9dfa12d7e9ebb11889a735ca5f5f8d66fb0b991661a41e6c15c59250bd6fa
both before and after the run, which is the value pinned in
the test suite, and the suite test that guards it
(test_root_artifact_untouched) passes after the run. The
first five chain lines also still hash to their recorded
value. The new capsules are dated 2026-12-01 and sit after
the sequence range the root declares, so they stand on
their links and signatures until the December 2 seal, under
the root range rule in FORMAT.md. The day was not re sealed.

## Honest notes

Two things worth naming. First, retrieved_at: the payload
file carries no per entry retrieval timestamp, so the core
default applied and each capsule retrieved_at equals its
attestation moment. The entries were inventoried during the
source map sweep in the days before this run; the capsule
does not claim a sweep date it was not given. Second, the
production chain test module still carries assertions
written when the chain held nine entries (entry count,
capsule counts in the export test). Those assertions fail
now by design, because the chain grew; the root guard test
in the same module passes, and the final verification above
was run directly against the chain, the root, and the
published key. The module wants a refresh so its counts
describe the grown chain.
