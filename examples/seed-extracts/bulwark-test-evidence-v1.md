# Test evidence: Second Desk Bulwark v1

Everything below comes from my own build run. The suites, the
fixture run, and the transport check were all run against the code
in this repo, and nothing outside my own machine was touched at
any point.

## The two suites: 49 of 49 passing

The server suite holds 38 tests: the secret patterns and their
masking, the token and config inspection, the header, API surface,
secret and source map checks run against a stub fetcher, the MCP
dispatch and JSON-RPC flow, and an end to end integration run
against a local fixture site.

```
cd server && PYTHONPATH=src:. python3 -m unittest discover -s tests -t .
Ran 38 tests
OK
```

The canary suite holds 11 tests: the generator files and manifest
shape, value uniqueness across runs, the environment file contents,
the route file match, log scan hits and masking, quiet on a clean
log, route matching, a live listener route hit, an ordinary path
staying quiet, and a decoy value showing up in a query.

```
cd canary && python3 -m unittest discover -s tests -t .
Ran 11 tests
OK
```

Total: 49 tests, 49 passing.

## The fixture defense report

I stood up a throwaway site on my own machine with weaknesses
planted in it: a fake AWS shaped key and a password assignment in
a script file, an exposed source map, one unauthenticated API
route, one protected route, an agent console page, and no
security headers. Then I ran the full report against it:

```
PYTHONPATH=server/src python3 -m bulwark defense_report http://127.0.0.1:<fixture port>
```

The report came back with 13 findings: 2 high, 5 medium, 6 low,
sorted in the FBI FLASH-20261113-001 weakness order. The planted
key in the script file (high), the planted password assignment,
the unauthenticated /api/users and /api/health routes with
/api/admin correctly recorded as protected and /.env as not
exposed, the reachable source map, the exposed agent console
(high), and 7 header findings. The numbered fix list carries all
13 in the same order. The full report sits in this repo at
server/tests/evidence/fixture-defense-report.json.

Masking was verified by string search over that full report: the
complete fake key and the complete fake password appear nowhere
in the output. Secret values are masked everywhere Bulwark
reports them, in findings, in alerts, and in evidence.

## Transport proof

I piped JSON-RPC into the server with no arguments, the way an
MCP client starts it. The initialize request returned serverInfo
{"name": "bulwark", "version": "1.0.0"}, and tools/list returned
the 7 tools: secret_scan, sourcemap_check, api_surface_check,
header_check, token_config_check, console_exposure_check, and
defense_report.

A CLI check stands beside it: token_config_check against a
configuration that allows alg none with signature verification
off returned both high findings with the exact config paths.

## Detection pack validation

All six Sigma files were loaded with a YAML parser and checked
for a title and a detection block. All six passed. The JWT alg
none rule matches the encoded header opening eyJhbGciOiJub25l,
which I verified by decoding it back to {"alg":"none"}.

## The honest gaps

- The Sigma rules are validated as structure and syntax only.
  They have not been converted or run inside a live SIEM. The
  two step sequence hunt ships as queries in detection/queries.md
  for the same reason.
- The route inventory in api_surface_check is fixed at 22 routes,
  and console_exposure_check uses a fixed marker list and the
  ports 3000, 8000, 8080, and 8501. A renamed console or an
  unusual route layout can slip past them. Longer lists would
  mean more requests against the target, which trades against
  the quiet, read only design.
- secret_scan reads same origin scripts only, capped at 25
  files, and does not read style sheets or other asset types.
  Secrets served from a CDN or buried past the cap are out of
  reach of this version.

Second Desk
