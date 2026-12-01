import http.client
import json
import threading
import unittest

from provenance import core
from provenance.rest_server import make_server
from tests.helpers import (ChainFixture, RECORD, extract_of,
                           source_of)


class RestFixture(unittest.TestCase):
    def setUp(self):
        self.seed, self.public = core.generate_keypair()
        self.server = make_server("127.0.0.1", 0, seed=self.seed)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} \
            if payload else {}
        conn.request(method, path, body=payload, headers=headers)
        response = conn.getresponse()
        data = json.loads(response.read().decode("utf-8"))
        conn.close()
        return response.status, data


class TestRest(RestFixture):
    def test_health(self):
        status, data = self.call("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")

    def test_public_key(self):
        status, data = self.call("GET", "/public-key")
        self.assertEqual(status, 200)
        self.assertEqual(data["public_key"], self.public.hex())
        self.assertEqual(data["key_id"],
                         core.ed25519.key_id(self.public))

    def test_attest_then_verify(self):
        status, out = self.call("POST", "/attest", {
            "record": RECORD, "source": source_of(RECORD),
            "extract": extract_of(RECORD),
            "retrieved_at": "2026-12-01T05:30:00Z"})
        self.assertEqual(status, 200)
        capsule = out["capsule"]
        status, verdict = self.call("POST", "/verify", {
            "capsule": capsule, "extract": extract_of(RECORD),
            "trusted_public_key": self.public.hex()})
        self.assertEqual(status, 200)
        # The verify response carries the verdict and the whole
        # evidence trail in one body: it is the response a
        # public verify page renders.
        self.assertEqual(verdict["verdict"], "VERIFIED")
        self.assertTrue(verdict["checks"])
        self.assertIn("notes", verdict)

    def test_verify_sample(self):
        _, out = self.call("POST", "/attest", {
            "record": RECORD, "source": source_of(RECORD),
            "extract": extract_of(RECORD)})
        status, result = self.call("POST", "/verify-sample", {
            "items": [{"record": RECORD,
                       "extract": extract_of(RECORD),
                       "capsule": out["capsule"]}],
            "trusted_public_key": self.public.hex()})
        self.assertEqual(status, 200)
        self.assertTrue(result["all_verified"])

    def test_unknown_route_is_404(self):
        status, _ = self.call("GET", "/nope")
        self.assertEqual(status, 404)

    def test_bad_body_is_400(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=10)
        conn.request("POST", "/verify", body="{not json",
                     headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        response.read()
        conn.close()
        self.assertEqual(response.status, 400)


class TestRestChain(RestFixture):
    def test_chain_status_and_lookup(self):
        fx = ChainFixture()
        self.addCleanup(fx.cleanup)
        import os
        os.environ["PROVENANCE_CHAIN"] = fx.chain_path
        self.addCleanup(
            lambda: os.environ.pop("PROVENANCE_CHAIN", None))
        status, data = self.call("GET", "/chain/status")
        self.assertEqual(status, 200)
        self.assertEqual(data["entries"], 3)
        capsule_id = fx.capsules[0]["capsule_id"]
        status, view = self.call("GET", "/capsule/" + capsule_id)
        self.assertEqual(status, 200)
        self.assertEqual(view["capsule_id"], capsule_id)
        status, _ = self.call("GET", "/capsule/" + "f" * 64)
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
