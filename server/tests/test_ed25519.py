import unittest

from provenance import ed25519

# RFC 8032 section 7.1, first test vector: empty message.
RFC_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac"
    "031cae7f60")
RFC_PUBLIC = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a"
    "68f707511a")
RFC_SIG_EMPTY = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e0"
    "65224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595"
    "bbe24655141438e7a100b")


class TestRfcVector(unittest.TestCase):
    def test_public_key_matches_rfc(self):
        self.assertEqual(
            ed25519.public_key_from_seed(RFC_SEED), RFC_PUBLIC)

    def test_signature_matches_rfc(self):
        self.assertEqual(ed25519.sign(RFC_SEED, b""),
                         RFC_SIG_EMPTY)

    def test_rfc_signature_verifies(self):
        self.assertTrue(
            ed25519.verify(RFC_PUBLIC, b"", RFC_SIG_EMPTY))


class TestRoundTrip(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))
        self.public = ed25519.public_key_from_seed(self.seed)

    def test_sign_and_verify(self):
        sig = ed25519.sign(self.seed, b"capsule id here")
        self.assertTrue(
            ed25519.verify(self.public, b"capsule id here", sig))

    def test_signing_is_deterministic(self):
        one = ed25519.sign(self.seed, b"same message")
        two = ed25519.sign(self.seed, b"same message")
        self.assertEqual(one, two)

    def test_wrong_message_fails(self):
        sig = ed25519.sign(self.seed, b"message one")
        self.assertFalse(
            ed25519.verify(self.public, b"message two", sig))

    def test_wrong_key_fails(self):
        other_seed = bytes(range(32, 64))
        other_public = ed25519.public_key_from_seed(other_seed)
        sig = ed25519.sign(self.seed, b"message")
        self.assertFalse(
            ed25519.verify(other_public, b"message", sig))

    def test_tampered_signature_fails(self):
        sig = bytearray(ed25519.sign(self.seed, b"message"))
        sig[10] ^= 1
        self.assertFalse(
            ed25519.verify(self.public, b"message", bytes(sig)))

    def test_malformed_inputs_fail_closed(self):
        self.assertFalse(ed25519.verify(b"short", b"m", b"s"))
        self.assertFalse(
            ed25519.verify(self.public, b"m", b"short"))
        self.assertFalse(
            ed25519.verify(b"\xff" * 32, b"m", b"\x00" * 64))

    def test_key_id_is_stable(self):
        self.assertEqual(ed25519.key_id(self.public),
                         ed25519.key_id(self.public))
        self.assertEqual(len(ed25519.key_id(self.public)), 16)
        self.assertEqual(
            len(ed25519.key_fingerprint(self.public)), 64)


if __name__ == "__main__":
    unittest.main()
