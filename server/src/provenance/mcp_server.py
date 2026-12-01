"""The Provenance MCP server: attest a record, verify a
capsule, check a feed sample, and audit the daily chain, as
tools any agent can call.

Transport is MCP over stdio: newline delimited JSON-RPC 2.0,
implemented with the standard library only. Verification tools
are read only. Attestation signs with the key the operator
configured and appends to the chain the operator configured;
nothing is signed with a key baked into this code, and no key
ships in this repo.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from .core import (load_seed, tool_attest_record,
                   tool_capsule_inspect, tool_chain_seal_day,
                   tool_chain_status, tool_chain_verify,
                   tool_export_author, tool_verify_capsule,
                   tool_verify_feed_sample)
from .errors import ProvenanceError

PROTOCOL_VERSION = "2024-11-05"

_RECORD = {
    "type": "object",
    "description": "The record to attest, as a JSON object. "
                   "It is sealed into the capsule as given.",
}
_SOURCE = {
    "type": "object",
    "properties": {
        "name": {"type": "string",
                 "description": "The source the record came "
                                "from, for example a dataset or "
                                "an agency publication."},
        "locator": {"type": "string",
                    "description": "Where the source lives: a "
                                   "URL, or a dataset name plus "
                                   "a table or file reference."},
        "record_id": {"type": "string",
                      "description": "The id of this record "
                                     "inside the source, when "
                                     "the source has one."},
    },
    "required": ["name", "locator"],
}
_EXTRACT = {
    "type": "string",
    "description": "The source extract the record came from, "
                   "exactly as captured. It is hashed into the "
                   "capsule and never stored.",
}
_CAPSULE = {
    "type": "object",
    "description": "A provenance capsule, as returned by "
                   "attest_record.",
}
_TRUSTED = {
    "type": "string",
    "description": "Optional. The public key hex of the signer "
                   "you trust. When given, a capsule or a root "
                   "signed by any other key fails.",
}
_CHAIN_PATH = {
    "type": "string",
    "description": "Optional. Path to the chain file. Falls "
                   "back to the PROVENANCE_CHAIN environment "
                   "variable.",
}
_ROOTS_DIR = {
    "type": "string",
    "description": "Optional. Folder holding the daily root "
                   "artifacts. Falls back to the "
                   "PROVENANCE_ROOTS environment variable.",
}

TOOLS = [
    {
        "name": "attest_record",
        "description": (
            "Wrap one record in a signed provenance capsule: "
            "the payload, its source reference, the hashes of "
            "the source extracts it rests on, and the "
            "retrieval timestamp, sealed and signed with the "
            "configured Ed25519 key. The capsule is the "
            "version 2 unified envelope unless version 1 is "
            "asked for: it carries a record type (FACT, "
            "OBLIGATION, SOURCE, or EXPERIENCE) and a link to "
            "the author previous capsule. When a chain is "
            "configured, the capsule is also appended to the "
            "chain and carries its chain link, and the author "
            "link is read from the chain. Needs a signing key "
            "(the PROVENANCE_SIGNING_KEY environment "
            "variable)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "record": _RECORD,
                "payload": {
                    "type": "object",
                    "description": "The payload to attest, "
                                   "under the envelope name. "
                                   "Same argument as record; "
                                   "either name works.",
                },
                "record_type": {
                    "type": "string",
                    "enum": ["FACT", "OBLIGATION", "SOURCE",
                             "EXPERIENCE"],
                    "description": "The record type for a "
                                   "version 2 capsule. "
                                   "Defaults to FACT.",
                },
                "version": {
                    "type": "integer",
                    "enum": [1, 2],
                    "description": "The envelope version to "
                                   "seal. Defaults to 2, the "
                                   "unified envelope.",
                },
                "source": _SOURCE,
                "extract": _EXTRACT,
                "extracts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "For a version 2 capsule "
                                   "resting on more than one "
                                   "source extract: every "
                                   "extract, exactly as "
                                   "captured. Each is hashed "
                                   "into the capsule and never "
                                   "stored. When given, it "
                                   "replaces extract.",
                },
                "author_previous": {
                    "type": "string",
                    "description": "For an unchained version "
                                   "2 capsule: the capsule id "
                                   "of the author previous "
                                   "capsule, when this is not "
                                   "the author first. On a "
                                   "chain the link is read "
                                   "from the chain itself.",
                },
                "retrieved_at": {
                    "type": "string",
                    "description": "Optional. When the record "
                                   "was retrieved from its "
                                   "source, in UTC, for "
                                   "example 2026-12-01T06:00:"
                                   "00Z. Defaults to now.",
                },
                "chain_path": _CHAIN_PATH,
            },
            "required": ["source"],
        },
    },
    {
        "name": "verify_capsule",
        "description": (
            "Verify one capsule mechanically: recompute the "
            "record or payload hash, the extract hash or "
            "hashes (when you supply the extracts), and the "
            "capsule id, check the Ed25519 signature, check "
            "the signer against a trusted key when you supply "
            "one, and check the author link and the chain "
            "link when a chain is configured. The verdict "
            "names the capsule record type and version. "
            "Returns the verdict and the full evidence trail "
            "in one response."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capsule": _CAPSULE,
                "extract": {
                    "type": "string",
                    "description": "Optional. The source "
                                   "extract to check against "
                                   "the capsule. Without it, "
                                   "the extract check is "
                                   "reported as not checked.",
                },
                "extracts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional. For a version "
                                   "2 capsule: the source "
                                   "extracts to check against "
                                   "its sealed extract "
                                   "hashes. Every supplied "
                                   "extract must match one of "
                                   "them.",
                },
                "trusted_public_key": _TRUSTED,
                "chain_path": _CHAIN_PATH,
            },
            "required": ["capsule"],
        },
    },
    {
        "name": "export_author",
        "description": (
            "Export everything one author has written into "
            "one portable bundle: every capsule by that "
            "author key, in chain order, the author public "
            "key, and the daily root artifacts covering "
            "them. The bundle carries its capsule count and "
            "a fold over the capsule ids, so a dropped "
            "capsule is detectable. The bundle is the gate: "
            "it travels anywhere and verifies with the "
            "standalone verifier, with no server and no "
            "account. Read only; needs no signing key."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "author": {
                    "type": "string",
                    "description": "Optional. The author to "
                                   "export: a key id or a "
                                   "public key hex. Defaults "
                                   "to the author of the "
                                   "chain first capsule.",
                },
                "chain_path": _CHAIN_PATH,
                "roots_dir": _ROOTS_DIR,
            },
            "required": [],
        },
    },
    {
        "name": "verify_feed_sample",
        "description": (
            "Verify a batch of records from one feed against "
            "their capsules and extracts. Each item carries "
            "its record, its extract, and its capsule. Returns "
            "a verdict per record and a summary count, so a "
            "sample of a feed can be checked before the feed "
            "is trusted."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "description": "The sample: a list of "
                                   "objects with record, "
                                   "extract, and capsule.",
                    "items": {"type": "object"},
                },
                "trusted_public_key": _TRUSTED,
                "chain_path": _CHAIN_PATH,
            },
            "required": ["items"],
        },
    },
    {
        "name": "capsule_inspect",
        "description": (
            "Read a capsule in one pass: its record type, "
            "the payload fields it covers, its source "
            "reference, its hashes, its timestamps, its "
            "signer, its author link, and its chain link. "
            "Inspection reads the claims and verifies nothing; "
            "verify_capsule is the checked verdict."),
        "inputSchema": {
            "type": "object",
            "properties": {"capsule": _CAPSULE},
            "required": ["capsule"],
        },
    },
    {
        "name": "chain_status",
        "description": (
            "Report the state of the daily chain: how many "
            "entries, which dates they cover, the head entry, "
            "and the root artifacts on file."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain_path": _CHAIN_PATH,
                "roots_dir": _ROOTS_DIR,
            },
            "required": [],
        },
    },
    {
        "name": "chain_verify",
        "description": (
            "Verify the whole chain: every entry link, every "
            "capsule in it, and every daily root artifact in "
            "the roots folder. A removed entry, an altered "
            "entry, and a root whose date does not match its "
            "entries all fail here."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "chain_path": _CHAIN_PATH,
                "roots_dir": _ROOTS_DIR,
                "trusted_public_key": _TRUSTED,
            },
            "required": [],
        },
    },
    {
        "name": "chain_seal_day",
        "description": (
            "Fold one day of the chain into its daily root "
            "artifact and sign it. The artifact is self "
            "contained (date, root hash, entry count, sequence "
            "range, previous root, signer key) so a static "
            "page can carry it and a mirror can copy it byte "
            "for byte. Needs the signing key."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "date": {
                    "type": "string",
                    "description": "The day to seal, YYYY-MM-"
                                   "DD in UTC. Defaults to "
                                   "today.",
                },
                "chain_path": _CHAIN_PATH,
                "roots_dir": _ROOTS_DIR,
            },
            "required": [],
        },
    },
]

_SEED_TOOLS = ("attest_record", "chain_seal_day")


class Server:
    """Tool dispatch, separated from the transport so tests can
    call tools directly. The signing seed is loaded lazily, the
    first time a signing tool runs, from the environment or
    from a seed handed to the constructor in tests."""

    def __init__(self, seed=None):
        self._seed = seed

    def _get_seed(self):
        if self._seed is None:
            self._seed = load_seed()
        return self._seed

    def call(self, name, arguments):
        arguments = arguments or {}
        if name not in _DISPATCH:
            raise ProvenanceError("unknown tool: %s" % name)
        for tool in TOOLS:
            if tool["name"] == name:
                for required in tool["inputSchema"].get(
                        "required", []):
                    if arguments.get(required) is None:
                        raise ProvenanceError(
                            "argument '%s' is required" % required)
        try:
            if name in _SEED_TOOLS:
                return _DISPATCH[name](arguments, self._get_seed())
            return _DISPATCH[name](arguments)
        except ProvenanceError:
            raise
        except ValueError as exc:
            raise ProvenanceError(str(exc))


_DISPATCH = {
    "attest_record": lambda a, seed: tool_attest_record(a, seed),
    "verify_capsule": lambda a: tool_verify_capsule(a),
    "verify_feed_sample": lambda a: tool_verify_feed_sample(a),
    "capsule_inspect": lambda a: tool_capsule_inspect(a),
    "export_author": lambda a: tool_export_author(a),
    "chain_status": lambda a: tool_chain_status(a),
    "chain_verify": lambda a: tool_chain_verify(a),
    "chain_seal_day": lambda a, seed: tool_chain_seal_day(
        a, seed),
}


def _tool_result(payload, is_error=False):
    return {"content": [{"type": "text",
                          "text": json.dumps(payload, indent=2)}],
            "isError": is_error}


def handle_message(message, server=None):
    """One JSON-RPC message in, one response out (None for
    notifications)."""
    if server is None:
        server = Server()
    if not isinstance(message, dict):
        return {"jsonrpc": "2.0", "id": None,
                "error": {"code": -32600,
                          "message": "invalid request"}}
    method = message.get("method")
    msg_id = message.get("id")
    if method is None:
        return None
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "provenance",
                           "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
        name = params.get("name")
        arguments = params.get("arguments") or {}
        try:
            payload = server.call(name, arguments)
            result = _tool_result(payload)
        except ProvenanceError as exc:
            result = _tool_result({"error": exc.message},
                                  is_error=True)
        except Exception as exc:  # keep the transport alive
            result = _tool_result({"error": str(exc)},
                                  is_error=True)
    else:
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601,
                          "message": "method not found: %s" % method}}
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


# Short alias matching the naming used by our other kits.
handle = handle_message


def serve_stdio(in_stream=None, out_stream=None):
    in_stream = in_stream or sys.stdin
    out_stream = out_stream or sys.stdout
    server = Server()
    for line in in_stream:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        response = handle_message(message, server)
        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()
