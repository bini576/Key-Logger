"""Unit tests for Key-Logger key formatting and AES-256-CBC round-trip helpers."""

import unittest

try:
    from Crypto.Cipher import AES  # noqa: F401
    HAS_PYCRYPTODOME = True
except ImportError:
    HAS_PYCRYPTODOME = False


@unittest.skipUnless(HAS_PYCRYPTODOME, "pycryptodome not installed in environment")
class CryptoUtilsTest(unittest.TestCase):
    def test_encrypt_decrypt_round_trip(self) -> None:
        from crypto_utils import decrypt_entry, encrypt_entry

        token = encrypt_entry("hello-world", "strong-lab-passphrase")
        self.assertNotIn("hello-world", token)
        self.assertEqual(decrypt_entry(token, "strong-lab-passphrase"), "hello-world")

    def test_wrong_passphrase_raises(self) -> None:
        from crypto_utils import decrypt_entry, encrypt_entry

        token = encrypt_entry("secret", "correct-pass")
        with self.assertRaises(Exception):
            decrypt_entry(token, "wrong-pass")


if __name__ == "__main__":
    unittest.main()
