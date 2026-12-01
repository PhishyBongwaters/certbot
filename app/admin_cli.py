"""Bootstrap CLI. Creates the FIRST admin API key directly in the
DB (local only, one-time). All later keys are created through the
admin API with that key, so there is one auth path after bootstrap.

Usage (from the project root, with .env present):
    python -m app.admin_cli create-admin-key --label admin
    python -m app.admin_cli create-admin-key --label admin --data-dir data

The raw key is printed once. Save it in a password manager /
Secure Vault. It is never stored in the clear and cannot be
retrieved again; if lost, revoke it via the API and create another.
"""
from __future__ import annotations

import argparse
import sys

from .config import load_settings
from .db import connect
from .dns import ManualDnsProvider
from .keys import generate_raw_key, hash_key, key_prefix, new_uuid, utcnow_iso
from .service import CertService


class _NullAcme:
    def create_order(self, *a, **kw):
        raise RuntimeError("bootstrap CLI does not issue certs")

    def finalize_order(self, *a, **kw):
        raise RuntimeError("bootstrap CLI does not issue certs")

    def revoke_cert(self, *a, **kw):
        raise RuntimeError("bootstrap CLI does not issue certs")


def create_admin_key(label: str, settings) -> str:
    conn = connect(settings.db_file)
    # Reuse the service's audit/key helpers via a minimal service.
    svc = CertService(settings, conn, _NullAcme(), ManualDnsProvider())
    raw = generate_raw_key()
    conn.execute(
        "INSERT INTO api_keys (id, key_prefix, key_hash, label, can_request, can_subscribe, is_admin,"
        " allowed_domains, allowed_cert_names, created_at, created_by)"
        " VALUES (?, ?, ?, ?, 1, 1, 1, '[]', '[\"*\"]', ?, 'bootstrap-cli')",
        (new_uuid(), key_prefix(raw), hash_key(raw), label, utcnow_iso()),
    )
    conn.commit()
    svc._audit("key_created", None, None, {"label": label, "key_prefix": key_prefix(raw)}, "127.0.0.1")
    return raw


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="admin_cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-admin-key")
    c.add_argument("--label", default="admin")
    c.add_argument("--data-dir", default=None)
    args = p.parse_args(argv)
    settings = load_settings()
    if args.data_dir:
        from pathlib import Path

        settings.data_dir = Path(args.data_dir)
        settings.db_path = Path(args.data_dir) / "certbot.db"
    if args.cmd == "create-admin-key":
        raw = create_admin_key(args.label, settings)
        print("Admin API key (shown once -- save it now):")
        print(raw)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
