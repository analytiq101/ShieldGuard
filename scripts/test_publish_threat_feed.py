import base64
import datetime as dt
import gzip
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.publish_threat_feed import (
    build_payload,
    canonicalize_url,
    hash_url,
    parse_phishtank,
    sign_envelope,
)


class PublishThreatFeedTests(unittest.TestCase):
    def test_canonicalizes_host_default_port_and_fragment(self):
        self.assertEqual(canonicalize_url("HTTPS://Example.COM:443/login#fragment"),
                         "https://example.com/login")
        self.assertEqual(hash_url("https://Example.COM:443/login#fragment"),
                         hash_url("https://example.com/login"))

    def test_rejects_userinfo_non_web_and_ipv6(self):
        self.assertIsNone(canonicalize_url("https://user@example.com/login"))
        self.assertIsNone(canonicalize_url("file:///etc/passwd"))
        self.assertIsNone(canonicalize_url("https://[::1]/"))

    def test_parses_only_verified_online_entries(self):
        rows = [
            {"verified": "yes", "online": "yes", "url": "https://evil.example/login"},
            {"verified": "no", "online": "yes", "url": "https://unverified.example/"},
            {"verified": "yes", "online": "no", "url": "https://offline.example/"},
        ]
        self.assertEqual([hash_url("https://evil.example/login")],
                         parse_phishtank(json.dumps(rows).encode()))

    def test_payload_is_gzip_and_contains_hashes_only(self):
        url_hash = "a" * 64
        payload = build_payload([url_hash], "2026-12-25T12:30:00Z")
        document = json.loads(gzip.decompress(payload))
        self.assertEqual([url_hash], document["urlHashes"])
        self.assertNotIn("evil.example", gzip.decompress(payload).decode())

    def test_signs_envelope_with_p256_key(self):
        with tempfile.TemporaryDirectory() as temp:
            key = Path(temp) / "key.pem"
            public = Path(temp) / "public.pem"
            signature = Path(temp) / "signature.der"
            statement = Path(temp) / "statement.txt"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], check=True)
            subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)], check=True)
            payload = b"test-payload"
            envelope = json.loads(sign_envelope(payload, 1, key))
            digest = hashlib.sha256(payload).hexdigest()
            statement.write_text(f"SHIELDGUARD-THREAT-FEED\n1\n1\n{digest}")
            signature.write_bytes(base64.b64decode(envelope["signature"]))
            subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(public),
                            "-signature", str(signature), str(statement)], check=True,
                           capture_output=True)
            self.assertEqual(digest, envelope["payloadSha256"])


if __name__ == "__main__":
    unittest.main()
