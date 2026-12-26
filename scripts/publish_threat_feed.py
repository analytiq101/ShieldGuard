#!/usr/bin/env python3
"""Build a compact signed ShieldGuard phishing feed from PhishTank verified-online data."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import io
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.json"
USER_AGENT = "ShieldGuard-ThreatFeed/0.1 (https://github.com/analytiq101/ShieldGuard)"
MAX_SOURCE_BYTES = 100 * 1024 * 1024
MAX_URL_HASHES = 50_000
MAX_CANONICAL_URL_LENGTH = 2048
MAX_COMPRESSED_FEED_BYTES = 5 * 1024 * 1024
MAX_UNCOMPRESSED_FEED_BYTES = 12 * 1024 * 1024
PINNED_PUBLIC_KEY_DER_BASE64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEicByL/D49LrFEEWQ/jSQx1Zjzn049JalFfFKPShP4k8Mfh9oCS++oJyhv7C5qrStbX9ecn2v6gC3zGnVifgZDA=="
)


def canonicalize_url(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > MAX_CANONICAL_URL_LENGTH:
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in value):
        return None
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or parsed.username is not None or parsed.password is not None:
            return None
        host = parsed.hostname
        if not host or ":" in host:
            return None
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
        if (not host or len(host) > 253 or
                not re.fullmatch(r"[a-z0-9.-]+", host) or
                any(not label or label.startswith("-") or label.endswith("-") for label in host.split("."))):
            return None
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            return None
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
        authority = host + (f":{port}" if port is not None else "")
        return urlunsplit((scheme, authority, parsed.path or "/", parsed.query, ""))
    except (UnicodeError, ValueError):
        return None


def hash_url(value: str) -> str | None:
    canonical = canonicalize_url(value)
    if canonical is None:
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_phishtank(raw: bytes) -> list[str]:
    if not raw or len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("PhishTank response is empty or exceeds the source size limit.")
    data = json.loads(raw)
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        rows = data.get("phish") or data.get("entries")
    else:
        rows = None
    if not isinstance(rows, list) or not rows:
        raise ValueError("PhishTank response does not contain the expected verified-URL array.")

    candidates: dict[str, float] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("verified") != "yes" or row.get("online") != "yes":
            continue
        url_hash = hash_url(row.get("url", ""))
        if not url_hash:
            continue
        timestamp = 0.0
        value = row.get("verification_time") or row.get("submission_time") or ""
        if isinstance(value, str):
            try:
                timestamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
            except ValueError:
                timestamp = 0.0
        candidates[url_hash] = max(timestamp, candidates.get(url_hash, 0.0))

    if not candidates:
        raise ValueError("PhishTank supplied no valid verified-online URL indicators.")
    newest = sorted(candidates.items(), key=lambda item: (item[1], item[0]), reverse=True)
    return sorted(url_hash for url_hash, _ in newest[:MAX_URL_HASHES])


def build_payload(url_hashes: list[str], generated_at: str) -> bytes:
    if not url_hashes or len(url_hashes) > MAX_URL_HASHES:
        raise ValueError("Refusing to publish an empty or oversized threat feed.")
    if len(set(url_hashes)) != len(url_hashes):
        raise ValueError("Threat feed contains duplicate URL hashes.")
    if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in url_hashes):
        raise ValueError("Threat feed contains an invalid URL hash.")
    dt.datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    document = {
        "schemaVersion": 1,
        "source": "PhishTank",
        "generatedAt": generated_at,
        "urlHashes": sorted(url_hashes),
    }
    raw = json.dumps(document, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(raw) > MAX_UNCOMPRESSED_FEED_BYTES:
        raise ValueError("Threat-feed payload exceeds the uncompressed size limit.")
    compressed = gzip.compress(raw, mtime=0)
    if len(compressed) > MAX_COMPRESSED_FEED_BYTES:
        raise ValueError("Threat-feed payload exceeds the compressed size limit.")
    return compressed


def _verify_signature(payload: bytes, digest: str, version: int, signature: bytes,
                      public_key_pem: Path, temp_dir: Path) -> None:
    statement_path = temp_dir / "statement.txt"
    signature_path = temp_dir / "signature.der"
    statement_path.write_bytes(
        f"SHIELDGUARD-THREAT-FEED\n1\n{version}\n{digest}".encode("utf-8")
    )
    signature_path.write_bytes(signature)
    subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", str(public_key_pem),
         "-signature", str(signature_path), str(statement_path)],
        check=True, capture_output=True,
    )


def reject_symlinked_path_components(path: Path) -> None:
    """Reject symlinks in the target path or any parent before reading or writing."""
    for component in (path, *path.parents):
        if component.is_symlink():
            raise ValueError(f"Refusing to follow a symlink in the threat-feed path: {component}")


def current_feed_state(path: Path, private_key: Path) -> tuple[int, set[str]]:
    """Trust existing feed state only after digest, signature and payload validation."""
    reject_symlinked_path_components(path)
    if not path.exists():
        return 0, set()
    if not path.is_file():
        raise ValueError("Existing threat-feed path is not a regular file.")
    if path.stat().st_size > MAX_COMPRESSED_FEED_BYTES * 2:
        raise ValueError("Existing threat-feed envelope exceeds the size limit.")
    envelope = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict) or envelope.get("schemaVersion") != 1:
        raise ValueError("Existing threat-feed envelope has an unsupported schema.")
    version = envelope.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version <= 0:
        raise ValueError("Existing threat-feed version is invalid.")
    try:
        compressed = base64.b64decode(envelope["payload"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError("Existing threat-feed encoding is invalid.") from exc
    digest = envelope.get("payloadSha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Existing threat-feed digest format is invalid.")
    if not compressed or len(compressed) > MAX_COMPRESSED_FEED_BYTES:
        raise ValueError("Existing threat-feed compressed payload exceeds the size limit.")
    if not 8 <= len(signature) <= 80:
        raise ValueError("Existing threat-feed signature size is invalid.")
    if hashlib.sha256(compressed).hexdigest() != digest:
        raise ValueError("Existing threat-feed digest is invalid.")

    with tempfile.TemporaryDirectory(prefix="shieldguard-feed-verify-") as temp:
        temp_dir = Path(temp)
        public_key = temp_dir / "public.pem"
        subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)],
            check=True, capture_output=True,
        )
        _verify_signature(compressed, digest, version, signature, public_key, temp_dir)

    try:
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as stream:
            raw = stream.read(MAX_UNCOMPRESSED_FEED_BYTES + 1)
    except (OSError, EOFError) as exc:
        raise ValueError("Existing threat-feed gzip payload is invalid.") from exc
    if not raw or len(raw) > MAX_UNCOMPRESSED_FEED_BYTES:
        raise ValueError("Existing threat-feed uncompressed payload exceeds the size limit.")
    document = json.loads(raw)
    if not isinstance(document, dict) or document.get("schemaVersion") != 1 or document.get("source") != "PhishTank":
        raise ValueError("Existing signed feed payload has an unsupported schema.")
    generated_at = document.get("generatedAt")
    try:
        if not isinstance(generated_at, str):
            raise ValueError
        dt.datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Existing signed feed timestamp is invalid.") from exc
    hashes = document.get("urlHashes")
    if (not isinstance(hashes, list) or len(hashes) > MAX_URL_HASHES or
            any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) for value in hashes) or
            len(set(hashes)) != len(hashes)):
        raise ValueError("Existing signed feed URL hash list is malformed.")
    return version, set(hashes)


def sign_envelope(payload: bytes, version: int, private_key: Path) -> bytes:
    key_info = subprocess.run(
        ["openssl", "pkey", "-in", str(private_key), "-text", "-noout"],
        check=True, capture_output=True, text=True,
    ).stdout
    if "ASN1 OID: prime256v1" not in key_info:
        raise ValueError("Threat-feed signing key must be a NIST P-256 EC private key.")
    digest = hashlib.sha256(payload).hexdigest()
    statement = f"SHIELDGUARD-THREAT-FEED\n1\n{version}\n{digest}".encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="shieldguard-feed-") as temp:
        statement_path = Path(temp) / "statement.txt"
        signature_path = Path(temp) / "signature.der"
        statement_path.write_bytes(statement)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(private_key),
             "-out", str(signature_path), str(statement_path)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        signature = signature_path.read_bytes()
    envelope = {
        "schemaVersion": 1,
        "version": version,
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadSha256": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return (json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8")


def assert_pinned_signing_key(private_key: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="shieldguard-feed-key-") as temp:
        public_der = Path(temp) / "public.der"
        subprocess.run(
            ["openssl", "pkey", "-in", str(private_key), "-pubout", "-outform", "DER", "-out", str(public_der)],
            check=True, capture_output=True,
        )
        actual = base64.b64encode(public_der.read_bytes()).decode("ascii")
    if actual != PINNED_PUBLIC_KEY_DER_BASE64:
        raise ValueError("Configured signing key does not match the public key pinned in the Android app.")


PHISHTANK_ALLOWED_HOSTS = {"data.phishtank.com", "www.phishtank.org", "phishtank.org"}


def is_allowed_phishtank_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "https"
            and parsed.hostname in PHISHTANK_ALLOWED_HOSTS
            and parsed.username is None
            and parsed.password is None
            and parsed.port in (None, 443)
        )
    except ValueError:
        return False


class PhishTankRedirectPolicy(HTTPRedirectHandler):
    """Reject unsafe destinations at every redirect hop, not only at the end."""

    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        if not is_allowed_phishtank_url(new_url):
            raise ValueError("PhishTank redirected to an unexpected destination.")
        return super().redirect_request(request, file_pointer, code, message, headers, new_url)


def atomic_write_feed(output: Path, content: bytes) -> None:
    """Replace the feed atomically without following a pre-existing output symlink."""
    import os

    reject_symlinked_path_components(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    reject_symlinked_path_components(output)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=output.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        reject_symlinked_path_components(output)
        os.replace(temporary, output)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def fetch_phishtank() -> bytes:
    request = Request(PHISHTANK_URL, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    opener = build_opener(PhishTankRedirectPolicy())
    with opener.open(request, timeout=60) as response:
        if not is_allowed_phishtank_url(response.geturl()):
            raise ValueError("PhishTank response came from an unexpected destination.")
        raw = response.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("PhishTank source exceeds the source size limit.")
    return raw


def publish(private_key: Path, output: Path) -> bool:
    assert_pinned_signing_key(private_key)
    hashes = parse_phishtank(fetch_phishtank())
    current_version, current_hashes = current_feed_state(output, private_key)
    if current_hashes and len(hashes) < max(100, len(current_hashes) // 10):
        raise ValueError("New feed is unexpectedly much smaller; preserving the last-known-good feed.")
    if set(hashes) == current_hashes:
        print(f"Threat feed unchanged; retaining version {current_version}.")
        return False
    generated_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    payload = build_payload(hashes, generated_at)
    envelope = sign_envelope(payload, current_version + 1, private_key)
    atomic_write_feed(output, envelope)
    print(f"Published signed PhishTank feed version {current_version + 1} with {len(hashes)} URL hashes.")
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--output", default=Path("threat-feed/latest.json"), type=Path)
    args = parser.parse_args()
    if not args.key.is_file():
        raise SystemExit("Signing key file is missing.")
    publish(args.key, args.output)


if __name__ == "__main__":
    main()
