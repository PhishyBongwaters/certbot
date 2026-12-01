"""SQLite storage. Single file, WAL mode. No private key bytes, no
raw API keys, and no TXT challenge values after issuance completes
are stored here (TXT values live in `issuances` only while pending,
and are cleared on issue/failure).

Schema mirrors SPEC section 4, with the 2026-12-01 correction
from Rob (overrides the spec):
- Private key + certificate + chain + fullchain are stored as
  TEXT (PEM) columns in `certs` -- the DB is the owner and source
  of truth for key/cert material. There are NO loose key/cert
  files under data/certs/<id>/, and key_path/cert_path are gone.
  The DB file itself must be 0600 (see connect()).
- A cert's private key is generated ONCE at first issuance and
  REUSED on every renewal. Renewal regenerates the CSR from the
  SAME key + same SANs; only the certificate changes. Key rotation
  is admin-only and explicit, via `pending_private_key_pem`:
  rotate-key stores a new key there, a fresh issuance is started
  with it, and finalize swaps it into `private_key_pem`.
- `issuances.order_url`, `authz_urls`, `key_type`, `staging`,
  `is_renewal` (ACME order state must survive a restart).
- `certs.key_type` and `certs.staging` (so a renewal re-issues the
  same way the original was issued).
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    label TEXT NOT NULL,
    can_request INTEGER NOT NULL DEFAULT 0,
    can_subscribe INTEGER NOT NULL DEFAULT 1,
    is_admin INTEGER NOT NULL DEFAULT 0,
    allowed_domains TEXT NOT NULL DEFAULT '[]',
    allowed_cert_names TEXT NOT NULL DEFAULT '[]',
    expires_at TEXT,
    revoked_at TEXT,
    last_used_at TEXT,
    last_used_ip TEXT,
    created_at TEXT NOT NULL,
    created_by TEXT
);
CREATE TABLE IF NOT EXISTS certs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    primary_domain TEXT NOT NULL,
    sans TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending_dns',
    thumbprint_sha256 TEXT,
    not_before TEXT,
    not_after TEXT,
    serial TEXT,
    private_key_pem TEXT,
    pending_private_key_pem TEXT,
    certificate_pem TEXT,
    chain_pem TEXT,
    fullchain_pem TEXT,
    key_type TEXT NOT NULL DEFAULT 'ecdsa-p256',
    staging INTEGER NOT NULL DEFAULT 1,
    pfx_password TEXT,
    pfx_password_provided_at TEXT,
    acme_order_url TEXT,
    renew_after TEXT,
    last_renewal_attempt_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    api_key_id TEXT NOT NULL,
    cert_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_pulled_at TEXT,
    last_pulled_thumbprint TEXT,
    UNIQUE(api_key_id, cert_id)
);
CREATE TABLE IF NOT EXISTS issuances (
    id TEXT PRIMARY KEY,
    cert_id TEXT NOT NULL,
    api_key_id TEXT,
    status TEXT NOT NULL DEFAULT 'pending_dns',
    order_url TEXT,
    authz_urls TEXT,
    dns_challenges TEXT,
    key_type TEXT NOT NULL DEFAULT 'ecdsa-p256',
    staging INTEGER NOT NULL DEFAULT 1,
    is_renewal INTEGER NOT NULL DEFAULT 0,
    dns_verified_at TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    api_key_id TEXT,
    action TEXT NOT NULL,
    cert_id TEXT,
    detail_json TEXT,
    source_ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_certs_sans ON certs(sans);
CREATE INDEX IF NOT EXISTS idx_issuances_cert ON issuances(cert_id);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # check_same_thread=False: FastAPI serves requests from a
    # threadpool, so one connection is shared across threads. The
    # service is single-process and low-concurrency; SQLite's own
    # locking (WAL) serialises writes.
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(SCHEMA)
    # Migrations for DBs created before a column existed.
    _cols = {r[1] for r in conn.execute("PRAGMA table_info(certs)")}
    if "pfx_password" not in _cols:
        conn.execute("ALTER TABLE certs ADD COLUMN pfx_password TEXT")
    if "pfx_password_provided_at" not in _cols:
        conn.execute("ALTER TABLE certs ADD COLUMN pfx_password_provided_at TEXT")
    conn.commit()
    # The DB holds private keys: 0600, always. WAL/-shm siblings
    # inherit the directory's permissions; the file itself is the
    # key material, so treat a backup of it as a backup of keys.
    try:
        db_path.chmod(0o600)
    except OSError:
        pass
    return conn


def row_to_dict(row: sqlite3.Row | None) -> dict | None:
    return dict(row) if row is not None else None


def json_list(value: str | None) -> list:
    if not value:
        return []
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except (ValueError, TypeError):
        return []
