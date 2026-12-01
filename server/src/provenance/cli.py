"""Command line entry point. With no arguments the MCP server
runs on stdio. With the word rest, the REST service starts.
With a tool name and a JSON arguments object, one tool runs
once and its result prints as JSON. With keygen, a fresh
signing key pair is written to a folder you name.

Examples:
    python3 -m provenance
    python3 -m provenance rest
    python3 -m provenance keygen ~/.second-desk-provenance
    python3 -m provenance verify_capsule '{"capsule": {...}}'
"""

from __future__ import annotations

import argparse
import json
import sys

from .core import generate_keypair, write_key_files
from .errors import ProvenanceError
from .mcp_server import Server, serve_stdio

_TOOL_NAMES = ("attest_record", "verify_capsule",
               "verify_feed_sample", "capsule_inspect",
               "export_author",
               "chain_status", "chain_verify", "chain_seal_day")


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="provenance",
        description="Second Desk Provenance: every fact ships "
                    "with its receipt. Attest records into "
                    "signed capsules, verify them mechanically, "
                    "and keep a daily signed chain.")
    parser.add_argument(
        "command", nargs="?",
        help="rest, keygen, or one tool name. Omit to start "
             "the MCP server on stdio.")
    parser.add_argument(
        "value", nargs="?",
        help="For keygen: the folder for the key files. For a "
             "tool: its arguments as one JSON object.")
    args = parser.parse_args(argv)
    if args.command is None:
        serve_stdio()
        return 0
    if args.command == "rest":
        from .rest_server import serve
        serve()
        return 0
    if args.command == "keygen":
        if not args.value:
            parser.error("keygen needs a folder for the key "
                         "files")
        seed, _public = generate_keypair()
        written = write_key_files(args.value, seed)
        print(json.dumps(
            {"written": written,
             "note": "The seed file is private. The public key "
                     "file is safe to publish."}, indent=2))
        return 0
    if args.command not in _TOOL_NAMES:
        parser.error("unknown command: %s" % args.command)
    arguments = {}
    if args.value:
        try:
            arguments = json.loads(args.value)
        except json.JSONDecodeError as exc:
            print(json.dumps(
                {"error": "arguments are not valid JSON: %s"
                          % exc}, indent=2))
            return 1
    server = Server()
    try:
        result = server.call(args.command, arguments)
    except ProvenanceError as exc:
        print(json.dumps({"error": exc.message}, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
