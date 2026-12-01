# Incident record: the Glama dummy key, November 30, 2026

What happened, as recorded the night it happened.

The filings API MCP server was listed on Glama with a
placeholder key in its listing configuration: the environment
value FILINGS_API_KEY was set to the literal text 123. It was
a dummy value left in place from setup, and nobody caught it
because the live API itself worked the whole time under its
real keys.

The placeholder silently broke the Glama build test three
times on November 30, 2026, at 01:29, 01:35, and 01:44 UTC.
Each test built the server, the server read the dummy key,
and the checks that needed a working key failed. The listing
sat public with an attention warning while its build record
said failure.

The fix: the real production keys were taken from the private
key store and set in the listing configuration in place of
the placeholder. The build test that followed, on November
30, 2026 at 22:31 CST, succeeded in 3 minutes 34.1 seconds.
Its log carried the line: Filings MCP server: 5827957
records, 9 states, transport=stdio. The attention warning
cleared. Release 0.1.1 of the server was published at 22:56
CST the same night.

The lesson the operation keeps: a placeholder value in a
configuration is a silent failure waiting for an audience.
Anything public gets checked with the real value in place,
and a build record is read before a listing is called done.
