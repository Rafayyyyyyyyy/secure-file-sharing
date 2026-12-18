"""Talking to another teammate's laptop over the LAN.

Only two things ever cross the network:
  GET  /api/identity   -> the other device's name + PUBLIC key (never a private key)
  POST /api/inbox      -> an encrypted, signed .sfs.json package
"""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlparse

DEFAULT_PORT = 5000
TIMEOUT = 15


class PeerError(Exception):
    pass


def normalize_address(text: str) -> str:
    """'192.168.1.5' -> 'http://192.168.1.5:5000'; keeps scheme/port if given."""
    text = (text or "").strip().rstrip("/")
    if not text:
        raise PeerError("Enter the other laptop's address, e.g. 192.168.1.23")
    if "://" not in text:
        text = "http://" + text
    u = urlparse(text)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise PeerError(f"Not a valid address: {text}")
    if u.path not in ("", "/") or u.query:
        raise PeerError("Use just the address and port, like 192.168.1.23:5000")
    port = u.port or DEFAULT_PORT
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    return f"{u.scheme}://{host}:{port}"


def http_transport(method: str, url: str, body: bytes | None = None) -> tuple[int, bytes]:
    """Real network transport (urllib, no extra dependency)."""
    req = urllib.request.Request(url, data=body, method=method,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "SecureShare-peer/1"})
    ctx = None
    if url.startswith("https://"):
        # Peers use self-signed certificates. Trust comes from comparing key
        # fingerprints out loud, not from TLS certificates.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise PeerError(f"Could not reach {url.split('/api')[0]}: {reason}. Is the app running on that "
                        "laptop, on the same Wi-Fi, and allowed through its firewall?") from exc


def fetch_identity(transport, address: str) -> dict:
    status, body = transport("GET", f"{address}/api/identity", None)
    if status != 200:
        raise PeerError(f"{address} answered with HTTP {status}")
    try:
        data = json.loads(body)
        assert isinstance(data, dict) and data.get("app") == "SecureShare"
        return data
    except (ValueError, AssertionError) as exc:
        raise PeerError(f"{address} is not a SecureShare device") from exc


def deliver(transport, address: str, package_bytes: bytes) -> dict:
    status, body = transport("POST", f"{address}/api/inbox", package_bytes)
    try:
        data = json.loads(body)
    except ValueError:
        data = {"error": body[:200].decode("utf-8", "replace")}
    if status != 200:
        raise PeerError(data.get("error") or f"HTTP {status}")
    return data
