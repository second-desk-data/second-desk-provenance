import json
import unittest

from provenance import core
from provenance.errors import ProvenanceError
from provenance.mcp_server import Server, handle
from tests.helpers import RECORD, extract_of, source_of


class TestServerDispatch(unittest.TestCase):
    def setUp(self):
        self.seed, self.public = core.generate_keypair()
        self.server = Server(seed=self.seed)

    def _attest(self):
        return self.server.call("attest_record", {
            "record": RECORD, "source": source_of(RECORD),
            "extract": extract_of(RECORD),
            "retrieved_at": "2026-12-01T05:30:00Z"})

    def test_attest_and_verify_via_dispatch(self):
        out = self._attest()
        capsule = out["capsule"]
        verdict = self.server.call("verify_capsule", {
            "capsule": capsule, "extract": extract_of(RECORD),
            "trusted_public_key": self.public.hex()})
        self.assertEqual(verdict["verdict"], "VERIFIED")

    def test_inspect_via_dispatch(self):
        capsule = self._attest()["capsule"]
        view = self.server.call("capsule_inspect",
                                {"capsule": capsule})
        self.assertTrue(view["readable"])

    def test_unknown_tool(self):
        with self.assertRaises(ProvenanceError):
            self.server.call("nope", {})

    def test_missing_argument(self):
        with self.assertRaises(ProvenanceError):
            self.server.call("verify_capsule", {})

    def test_feed_sample_via_dispatch(self):
        capsule = self._attest()["capsule"]
        result = self.server.call("verify_feed_sample", {
            "items": [{"record": RECORD,
                       "extract": extract_of(RECORD),
                       "capsule": capsule}],
            "trusted_public_key": self.public.hex()})
        self.assertTrue(result["all_verified"])


class TestJsonRpc(unittest.TestCase):
    def test_initialize(self):
        out = handle({"jsonrpc": "2.0", "id": 1,
                      "method": "initialize", "params": {}})
        self.assertEqual(out["result"]["serverInfo"]["name"],
                         "provenance")

    def test_tools_list_has_eight(self):
        out = handle({"jsonrpc": "2.0", "id": 2,
                      "method": "tools/list"})
        names = [t["name"] for t in out["result"]["tools"]]
        self.assertEqual(len(names), 8)
        for expected in ("attest_record", "verify_capsule",
                         "verify_feed_sample", "capsule_inspect",
                         "export_author",
                         "chain_status", "chain_verify",
                         "chain_seal_day"):
            self.assertIn(expected, names)

    def test_tools_call_round_trip(self):
        seed, public = core.generate_keypair()
        server = Server(seed=seed)
        out = handle({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "attest_record",
                       "arguments": {
                           "record": RECORD,
                           "source": source_of(RECORD),
                           "extract": extract_of(RECORD)}}},
            server=server)
        payload = json.loads(out["result"]["content"][0]["text"])
        self.assertFalse(out["result"]["isError"])
        self.assertIn("capsule", payload)

    def test_notification_returns_none(self):
        out = handle({"jsonrpc": "2.0",
                      "method": "notifications/initialized"})
        self.assertIsNone(out)


if __name__ == "__main__":
    unittest.main()
