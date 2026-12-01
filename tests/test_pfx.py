"""Tests for the server-side PFX endpoint. The app converts the
stored PEMs to PKCS#12 and generates the import password once;
the client never converts and never sets the password."""
from __future__ import annotations

import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi.testclient import TestClient

from tests.test_api import bootstrap_admin, issue_active, make_app, make_key


def _setup(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    return app, admin


def test_pfx_first_pull_provides_password_once(tmp_path):
    app, admin = _setup(tmp_path)
    with TestClient(app) as c:
        key = make_key(c, admin)
        issue_active(c, key["api_key"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r1 = c.get("/v1/certs/test-cert/pfx", headers=h)
        assert r1.status_code == 200, r1.text
        d1 = r1.json()
        assert d1["pfx_password"], "first PFX pull must provide the password"
        raw = base64.b64decode(d1["pfx_base64"])
        loaded_key, loaded_cert, chain = pkcs12.load_key_and_certificates(raw, d1["pfx_password"].encode())
        assert loaded_key is not None and loaded_cert is not None
        assert loaded_cert.subject.rfc4514_string().startswith("CN=example.org")
        # Second pull: no password, but the bundle still opens with
        # the first password (PKCS#12 bytes differ per call -- random
        # salts -- so compare the contents, not the bytes).
        r2 = c.get("/v1/certs/test-cert/pfx", headers=h)
        assert r2.status_code == 200, r2.text
        d2 = r2.json()
        assert d2["pfx_password"] is None, "password must be provided only once"
        raw2 = base64.b64decode(d2["pfx_base64"])
        k2, cert2, _ = pkcs12.load_key_and_certificates(raw2, d1["pfx_password"].encode())
        assert cert2.fingerprint(hashes.SHA256()) == loaded_cert.fingerprint(hashes.SHA256())


def test_pfx_wrong_password_rejected_and_unauthorised_404(tmp_path):
    app, admin = _setup(tmp_path)
    with TestClient(app) as c:
        key = make_key(c, admin)
        issue_active(c, key["api_key"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r = c.get("/v1/certs/test-cert/pfx", headers=h)
        assert r.status_code == 200
        raw = base64.b64decode(r.json()["pfx_base64"])
        try:
            pkcs12.load_key_and_certificates(raw, b"wrong-password")
            raise AssertionError("wrong password must not open the PFX")
        except ValueError:
            pass
        # A key that may not access this cert name gets 404, as with pull.
        other = make_key(c, admin, label="other", names=["other-cert"])
        r = c.get("/v1/certs/test-cert/pfx", headers={"Authorization": f"Bearer {other['api_key']}"})
        assert r.status_code == 404
        # A cert that does not exist is also 404, not 409.
        r = c.get("/v1/certs/nope-cert/pfx", headers=h)
        assert r.status_code == 404


def test_pfx_admin_reset_provides_new_password_once(tmp_path):
    app, admin = _setup(tmp_path)
    with TestClient(app) as c:
        key = make_key(c, admin)
        issue_active(c, key["api_key"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        ah = {"Authorization": f"Bearer {admin}"}
        first = c.get("/v1/certs/test-cert/pfx", headers=h).json()["pfx_password"]
        assert first
        assert c.get("/v1/certs/test-cert/pfx", headers=h).json()["pfx_password"] is None
        # Non-admin may not reset.
        r = c.post("/v1/admin/certs/test-cert/reset-pfx-password", headers=h)
        assert r.status_code == 403
        r = c.post("/v1/admin/certs/test-cert/reset-pfx-password", headers=ah)
        assert r.status_code == 200, r.text
        second = r.json()["pfx_password"]
        assert second and second != first
        # Next pull provides the new password once, then never again.
        assert c.get("/v1/certs/test-cert/pfx", headers=h).json()["pfx_password"] == second
        assert c.get("/v1/certs/test-cert/pfx", headers=h).json()["pfx_password"] is None
