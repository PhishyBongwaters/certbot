"""API keys: generation, hashing, authentication.

Raw keys are `cbk_<32 random bytes, base64url, no padding>`.
Only SHA-256 hashes are stored. Raw keys are shown once at
creation and are never retrievable afterwards.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timezone

PREFIX = "cbk_"


def generate_raw_key() -> str:
    return PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


def hash_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def key_prefix(raw: str) -> str:
    return raw[:12]


def verify_key(raw: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_key(raw), stored_hash)


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_uuid() -> str:
    return str(uuid.uuid4())
