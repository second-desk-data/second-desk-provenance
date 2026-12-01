"""The Provenance REST service: the same core as the MCP
server, over plain HTTP, standard library only.

Bound to localhost by default. The verify response is the
complete verdict object, evidence trail included, in one
response: it is the response a public verify page renders, so
nothing a page needs lives anywhere else.

Routes:
    GET  /health            service and version
    GET  /public-key        the signer public key document,
                            when a signing key is configured
    POST /attest            attest_record
    POST /verify            verify_capsule
    POST /verify-sample     verify_feed_sample
    POST /inspect           capsule_inspect
    POST /export            export_author
    GET  /capsule/<id>      capsule_inspect for a capsule held
                            in the configured chain
    GET  /chain/status      chain_status
    POST /chain/verify      chain_verify
    POST /chain/seal-day    chain_seal_day

Request and response bodies are JSON. The tool routes take the
same arguments as the MCP tools of the same job.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, \
    ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__
from .core import (load_seed, public_key_document, read_chain,
                   tool_attest_record, tool_capsule_inspect,
                   tool_chain_seal_day, tool_chain_status,
                   tool_chain_verify, tool_export_author,
                   tool_verify_capsule,
                   tool_verify_feed_sample)
from .errors import ProvenanceError

HOST_ENV = "PROVENANCE_REST_HOST"
PORT_ENV = "PROVENANCE_REST_PORT"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8791

_SEED_ROUTES = ("attest", "chain/seal-day")


class _State:
    """Per server state: the lazily loaded signing seed."""

    def __init__(self, seed=None):
        self._seed = seed

    def get_seed(self):
        if self._seed is None:
            self._seed = load_seed()
        return self._seed


def _run(route, arguments, state):
    if route == "attest":
        return tool_attest_record(arguments, state.get_seed())
    if route == "verify":
        return tool_verify_capsule(arguments)
    if route == "verify-sample":
        return tool_verify_feed_sample(arguments)
    if route == "inspect":
        return tool_capsule_inspect(arguments)
    if route == "export":
        return tool_export_author(arguments)
    if route == "chain/status":
        return tool_chain_status(arguments)
    if route == "chain/verify":
        return tool_chain_verify(arguments)
    if route == "chain/seal-day":
        return tool_chain_seal_day(arguments, state.get_seed())
    raise ProvenanceError("unknown route: %s" % route)


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep the service quiet
            pass

        def _send(self, status, payload):
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            length = int(self.headers.get("Content-Length")
                         or 0)
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ProvenanceError(
                    "request body is not valid JSON")
            if not isinstance(data, dict):
                raise ProvenanceError(
                    "request body must be a JSON object")
            return data

        def do_GET(self):
            try:
                path = urlparse(self.path).path.strip("/")
                if path == "health":
                    self._send(200, {
                        "service": "second-desk-provenance",
                        "version": __version__,
                        "status": "ok"})
                elif path == "public-key":
                    seed = state.get_seed()
                    from . import ed25519
                    public = ed25519.public_key_from_seed(seed)
                    self._send(200, public_key_document(public))
                elif path == "chain/status":
                    self._send(200, _run("chain/status", {},
                                         state))
                elif path.startswith("capsule/"):
                    capsule_id = path.split("/", 1)[1]
                    chain_path = os.environ.get(
                        "PROVENANCE_CHAIN")
                    if not chain_path:
                        raise ProvenanceError(
                            "No chain is configured on this "
                            "service, so capsules cannot be "
                            "looked up by id.")
                    found = None
                    for entry in read_chain(chain_path):
                        if entry.get("capsule_id") == capsule_id:
                            found = entry.get("capsule")
                            break
                    if found is None:
                        self._send(404, {
                            "error": "no capsule with that id "
                                     "in the chain"})
                    else:
                        self._send(200, tool_capsule_inspect(
                            {"capsule": found}))
                else:
                    self._send(404, {"error": "not found"})
            except ProvenanceError as exc:
                self._send(400, {"error": exc.message})
            except Exception as exc:  # keep the service alive
                self._send(500, {"error": str(exc)})

        def do_POST(self):
            try:
                path = urlparse(self.path).path.strip("/")
                if path not in ("attest", "verify",
                                "verify-sample", "inspect",
                                "export",
                                "chain/verify", "chain/seal-day"):
                    self._send(404, {"error": "not found"})
                    return
                self._send(200, _run(path, self._body(), state))
            except ProvenanceError as exc:
                self._send(400, {"error": exc.message})
            except Exception as exc:  # keep the service alive
                self._send(500, {"error": str(exc)})

    return Handler


def serve(host=None, port=None, seed=None):
    host = host or os.environ.get(HOST_ENV, DEFAULT_HOST)
    port = int(port or os.environ.get(PORT_ENV, DEFAULT_PORT))
    server = ThreadingHTTPServer((host, port),
                                 make_handler(_State(seed)))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def make_server(host, port, seed=None):
    """Build a server without starting it. Tests use this."""
    return ThreadingHTTPServer((host, port),
                               make_handler(_State(seed)))
