#!/usr/bin/env python3
"""Build a compact signed ShieldGuard phishing feed from PhishTank verified-online data."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen

PHISHTANK_URL = "https://data.phishtank.com/data/online-valid.json"
USER_AGENT = "ShieldGuard-ThreatFeed/0.1 (https://github.com/analytiq101/ShieldGuard)"
MAX_SOURCE_BYTES = 100 * 1024 * 1024
MAX_URL_HASHES = 50_000
MAX_CANONICAL_URL_LENGTH = 2048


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
    return gzip.compress(raw, mtime=0)


def current_feed_state(path: Path) -> tuple[int, set[str]]:
    if not path.exists():
        return 0, set()
    envelope = json.loads(path.read_text(encoding="utf-8"))
    version = int(envelope["version"])
    compressed = base64.b64decode(envelope["payload"], validate=True)
    if hashlib.sha256(compressed).hexdigest() != envelope.get("payloadSha256"):
        raise ValueError("Existing threat-feed digest is invalid.")
    document = json.loads(gzip.decompress(compressed))
    if document.get("schemaVersion") != 1 or document.get("source") != "PhishTank":
        raise ValueError("Existing threat-feed payload has an unsupported schema.")
    hashes = document.get("urlHashes")
    if not isinstance(hashes, list) or any(not isinstance(value, str) for value in hashes):
        raise ValueError("Existing signed feed payload is malformed.")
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


def fetch_phishtank() -> bytes:
    request = Request(PHISHTANK_URL, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urlopen(request, timeout=60) as response:
        final = urlsplit(response.geturl())
        allowed_hosts = {"data.phishtank.com", "www.phishtank.org", "phishtank.org"}
        if final.scheme != "https" or final.hostname not in allowed_hosts:
            raise ValueError("PhishTank redirected to an unexpected destination.")
        raw = response.read(MAX_SOURCE_BYTES + 1)
    if len(raw) > MAX_SOURCE_BYTES:
        raise ValueError("PhishTank source exceeds the configured size limit.")
    return raw


def publish(private_key: Path, output: Path) -> bool:
    hashes = parse_phishtank(fetch_phishtank())
    current_version, current_hashes = current_feed_state(output)
    if current_hashes and len(hashes) < max(100, len(current_hashes) // 10):
        raise ValueError("New feed is unexpectedly much smaller; preserving the last-known-good feed.")
    if set(hashes) == current_hashes:
        print(f"Threat feed unchanged; retaining version {current_version}.")
        return False
    generated_at = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    payload = build_payload(hashes, generated_at)
    envelope = sign_envelope(payload, current_version + 1, private_key)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(output.suffix + ".tmp")
    temporary.write_bytes(envelope)
    temporary.replace(output)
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
