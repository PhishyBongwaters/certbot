"""Regression test for the live-staging bugs found 2026-12-01.

The mocked suite never touched RealAcmeClient's account-key path,
so two josepy 2.x incompatibilities shipped unnoticed:
  1. JWKEC.generate() does not exist.
  2. JWKEC.to_json() returns a dict (not str) and from_json() wants
     a dict (not str).
Both were found by a real staging issuance through the API and
fixed in app/acme_client.py. This test pins the round-trip:
create a key, reload it from disk, same key, file 0600.
No network, no Let's Encrypt.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.acme_client import RealAcmeClient


def test_account_key_round_trip(tmp_path):
    client = RealAcmeClient(
        tmp_path, "test@example.com",
        "https://acme-staging-v02.api.letsencrypt.org/directory",
        "https://acme-v02.api.letsencrypt.org/directory",
    )
    key1 = client._load_or_create_account_key(True)
    key_file = tmp_path / "acme-account" / "staging" / "private_key.json"
    assert key_file.exists()
    assert oct(key_file.stat().st_mode & 0o777) == "0o600"

    # A fresh client instance must load the same key back from disk.
    client2 = RealAcmeClient(
        tmp_path, "test@example.com",
        "https://acme-staging-v02.api.letsencrypt.org/directory",
        "https://acme-v02.api.letsencrypt.org/directory",
    )
    key2 = client2._load_or_create_account_key(True)
    assert key2.key.private_numbers().private_value == key1.key.private_numbers().private_value
    assert (
        key2.key.public_key().public_numbers().x
        == key1.key.public_key().public_numbers().x
    )
