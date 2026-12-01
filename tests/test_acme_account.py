"""Regression test for the live 1070-d renewal bug, 2026-12-01.

First issuance (fresh ACME account) worked, but the next order
in a new process failed: new_account raised ConflictError
(account already exists), and the fallback
cl.query_registration(messages.RegistrationResource()) crashed
with "'NoneType' object has no attribute 'update'" because
acme 4.x's _get_v2_account calls regr.body.update(...) and the
body was None. That error was stored as the cert's last_error
and the once-per-day renewal guard then blocked retries.

This test stubs acme.client.ClientV2 so no network is used:
new_account raises ConflictError, and the test asserts _client
returns a client without raising and that query_registration
was called with a resource whose body is a real Registration.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from acme import errors, messages

from app.acme_client import RealAcmeClient


class _StubNet:
    def __init__(self, key, alg=None):
        self.key = key
        self.account = None


class _StubClientV2:
    seen_query = None

    def __init__(self, directory, net):
        self.directory = directory
        self.net = net

    @staticmethod
    def get_directory(url, net):
        return {"newAccount": url + "/new-acct", "newOrder": url + "/new-order"}

    def new_account(self, reg):
        raise errors.ConflictError("already exists")

    def query_registration(self, regr):
        type(self).seen_query = regr
        return regr


def test_client_conflict_fallback_has_body(tmp_path, monkeypatch):
    import acme.client as acme_client_mod

    monkeypatch.setattr(acme_client_mod, "ClientV2", _StubClientV2)
    monkeypatch.setattr(acme_client_mod, "ClientNetwork", _StubNet)
    client = RealAcmeClient(
        tmp_path, "test@example.com",
        "https://acme-staging-v02.api.letsencrypt.org/directory",
        "https://acme-v02.api.letsencrypt.org/directory",
    )
    cl = client._client(True)
    assert isinstance(cl, _StubClientV2)
    assert _StubClientV2.seen_query is not None
    assert isinstance(_StubClientV2.seen_query.body, messages.Registration)
