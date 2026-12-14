"""AES-256-GCM payload/artifact crypto and GitHub Actions log masking."""

from __future__ import annotations

import base64
import os
import json
import sys
import urllib.parse
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_MASKED: set[str] = set()
_SKIP = {
    "http", "https", "index", "book", "books", "file", "files", "download",
    "html", "epub", "pdf", "mobi", "work", "tmp", "temp", "home", "runner",
    "data", "search", "english", "persian", "arabic",
}


def mask_value(value: str | None) -> None:
    """Emit deduplicated ::add-mask:: directives for sensitive strings."""
    if not value:
        return
    for line in str(value).splitlines():
        s = line.strip()
        if len(s) < 4 or s.lower() in _SKIP or s in _MASKED:
            continue
        _MASKED.add(s)
        print(f"::add-mask::{s}", flush=True)


def mask_url(url: str | None) -> None:
    """Mask a URL, its decoded form, host, and path segments."""
    if not url:
        return
    raw = str(url).strip()
    if not raw:
        return
    mask_value(raw)
    try:
        dec = urllib.parse.unquote(raw)
        if dec != raw:
            mask_value(dec)
    except Exception:
        pass
    try:
        p = urllib.parse.urlparse(raw)
        if p.hostname and len(p.hostname) >= 5:
            mask_value(p.hostname)
        if p.path and len(p.path) >= 5:
            mask_value(p.path)
            dec_path = urllib.parse.unquote(p.path)
            if dec_path != p.path:
                mask_value(dec_path)
    except Exception:
        pass


def decrypt_payload(token: str, secret_b64: str) -> dict[str, Any]:
    """Decrypt base64url(iv[12] || ciphertext || tag[16]) using AES-256-GCM."""
    key = base64.b64decode(secret_b64.strip())
    if len(key) != 32:
        raise ValueError("Invalid secret length")
    s = token.strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    raw = base64.urlsafe_b64decode(s + pad)
    if len(raw) < 28:
        raise ValueError("Payload truncated")
    pt = AESGCM(key).decrypt(raw[:12], raw[12:], None)
    return json.loads(pt.decode("utf-8"))


def encrypt_bytes(data: bytes, secret_b64: str) -> bytes:
    """Encrypt arbitrary bytes as iv[12] || ciphertext || tag[16]."""
    key = base64.b64decode(secret_b64.strip())
    if len(key) != 32:
        raise ValueError("Invalid secret length")
    iv = os.urandom(12)
    return iv + AESGCM(key).encrypt(iv, data, None)


def log_error(msg: str) -> None:
    """Log concise error message to stderr (silent on normal operation)."""
    print(f"[error] {msg}", file=sys.stderr, flush=True)
