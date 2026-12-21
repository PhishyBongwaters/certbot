"""Tests for the Certbot API. ACME is always mocked (FakeAcme);
no test hits Let's Encrypt, DuckDNS, or 1070-d."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.acme_client import IssuedCert, OrderState
from app.config import Settings
from app.db import connect
from app.dns import Challenge, DuckDnsProvider, ManualDnsProvider, get_dns_provider
from app.main import create_app
from app.service import CertService


class FakeAcme:
    """Returns a real, self-signed cert for the CSR's SANs. Each
    finalize uses a new serial, so thumbprints change per issuance
    while the key stays the same (the service reuses the key)."""

    def __init__(self):
        self.calls = []
        self.fail_finalize = False
        self._counter = 0
        self._ca_key = ec.generate_private_key(ec.SECP256R1())

    def create_order(self, domains, csr_der, staging):
        self.calls.append(("create_order", list(domains), staging))
        challenges = [
            Challenge(domain=d, txt_name=f"_acme-challenge.{d}", txt_value=f"fake-txt-{d}")
            for d in domains
        ]
        return OrderState(order_url=f"https://acme.test/order/{len(self.calls)}",
                          authz_urls=[], challenges=challenges)

    def finalize_order(self, order_url, csr_der, staging):
        if self.fail_finalize:
            raise RuntimeError("simulated LE validation failure")
        self._counter += 1
        csr = x509.load_der_x509_csr(csr_der)
        sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number() + self._counter)
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
            .sign(self._ca_key, hashes.SHA256())
        )
        pem = cert.public_bytes(serialization.Encoding.PEM)
        return IssuedCert(certificate_pem=pem, chain_pem=b"", fullchain_pem=pem)

    def revoke_cert(self, cert_pem, staging):
        self.calls.append(("revoke", staging))


class StubDuckDns(DuckDnsProvider):
    cleared: list = []

    def wait_for_txt(self, txt_name, txt_value, timeout_seconds=120):
        return True

    def clear(self, challenges):
        self.cleared.extend(challenges)


def make_app(tmp_path, dns_provider="manual", gate=False, suffixes=None, allow_prod=False, max_pulls=10):
    settings = Settings(
        data_dir=tmp_path / "data",
        acme_email="test@example.invalid",
        domain_gate_enabled=gate,
        domain_allowed_suffixes=suffixes or [],
        allow_prod=allow_prod,
        max_pulls_per_hour=max_pulls,
        renew_interval_seconds=3600,
    )
    conn = connect(settings.db_file)
    acme = FakeAcme()
    if dns_provider == "duckdns":
        dns = StubDuckDns("test-token", http_get=lambda url: "OK")
    else:
        dns = ManualDnsProvider()
    svc = CertService(settings, conn, acme, dns)
    app = create_app(settings, service=svc)
    return app, svc, acme


def bootstrap_admin(svc):
    # Direct DB insert, as the bootstrap CLI does.
    from app.keys import generate_raw_key, hash_key, key_prefix, new_uuid, utcnow_iso

    raw = generate_raw_key()
    svc.conn.execute(
        "INSERT INTO api_keys (id, key_prefix, key_hash, label, can_request, can_subscribe, is_admin,"
        " allowed_domains, allowed_cert_names, created_at, created_by)"
        " VALUES (?, ?, ?, 'admin', 1, 1, 1, '[]', '[\"*\"]', ?, 'test')",
        (new_uuid(), key_prefix(raw), hash_key(raw), utcnow_iso()),
    )
    svc.conn.commit()
    return raw


def make_key(client, admin_raw, label="client", can_request=True, domains=None, names=None):
    r = client.post("/v1/admin/keys", json={
        "label": label, "can_request": can_request,
        "allowed_domains": domains or ["*.example.org", "example.org"],
        "allowed_cert_names": names or ["test-cert"],
    }, headers={"Authorization": f"Bearer {admin_raw}"})
    assert r.status_code == 201, r.text
    return r.json()


def issue_active(client, raw, name="test-cert", domains=None):
    domains = domains or ["example.org"]
    r = client.post("/v1/certs", json={"name": name, "domains": domains, "staging": True},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 202, r.text
    r = client.post(f"/v1/certs/{name}/finalize", headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200, r.text
    return r.json()


# -- auth -----------------------------------------------------------------

def test_no_key_401(tmp_path):
    app, _, _ = make_app(tmp_path)
    with TestClient(app) as c:
        assert c.get("/v1/certs").status_code == 401
        assert c.get("/v1/health").status_code == 200


def test_wrong_key_401_and_revoked_401(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        assert c.get("/v1/certs", headers={"Authorization": "Bearer cbk_nope"}).status_code == 401
        key = make_key(c, admin, can_request=False)
        kid = key["id"]
        r = c.post(f"/v1/admin/keys/{kid}/revoke", headers={"Authorization": f"Bearer {admin}"})
        assert r.status_code == 200
        assert c.get("/v1/certs", headers={"Authorization": f"Bearer {key['api_key']}"}).status_code == 401


def test_subscribe_only_cannot_request(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, can_request=False)
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["example.org"]},
                   headers={"Authorization": f"Bearer {key['api_key']}"})
        assert r.status_code == 403


def test_unauthorised_name_is_404_even_when_cert_exists(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, names=["test-cert"])
        issue_active(c, key["api_key"])
        other = make_key(c, admin, label="other", names=["other-cert"])
        for url in ["/v1/certs/test-cert/check", "/v1/certs/test-cert", "/v1/certs/test-cert/status"]:
            method = c.post if url.endswith("/check") else c.get
            kwargs = {"json": {}} if url.endswith("/check") else {}
            r = method(url, headers={"Authorization": f"Bearer {other['api_key']}"}, **kwargs)
            assert r.status_code == 404, (url, r.text)


def test_admin_key_shown_once_and_not_in_list(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        assert key["api_key"].startswith("cbk_")
        keys = c.get("/v1/admin/keys", headers={"Authorization": f"Bearer {admin}"}).json()["keys"]
        assert all("api_key" not in k and "key_hash" not in k for k in keys)


# -- validation -----------------------------------------------------------

def test_request_validation(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.example.org", "example.org"], names=["a", "b", "c"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        assert c.post("/v1/certs", json={"name": "Bad Name", "domains": ["example.org"]}, headers=h).status_code == 422
        assert c.post("/v1/certs", json={"name": "a", "domains": [f"d{i}.example.org" for i in range(11)]}, headers=h).status_code == 422
        assert c.post("/v1/certs", json={"name": "a", "domains": ["not a domain"]}, headers=h).status_code == 422
        assert c.post("/v1/certs", json={"name": "a", "domains": ["192.168.1.1"]}, headers=h).status_code == 422
        # domain outside the key's allowed list
        assert c.post("/v1/certs", json={"name": "a", "domains": ["evil.com"]}, headers=h).status_code == 403
        # prod disabled by default
        assert c.post("/v1/certs", json={"name": "a", "domains": ["example.org"], "staging": False}, headers=h).status_code == 403


def test_duplicate_sans_and_name_conflict(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, names=["test-cert", "other-cert"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        issue_active(c, key["api_key"])
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["example.org"]}, headers=h)
        assert r.status_code == 200 and r.json()["status"] == "active"
        r = c.post("/v1/certs", json={"name": "other-cert", "domains": ["example.org"]}, headers=h)
        assert r.status_code == 409  # same SANs, different name
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["other.example.org"]}, headers=h)
        assert r.status_code == 409  # same name, different SANs


def test_domain_gate_off_and_on(tmp_path):
    # Gate off (default): any domain the key allows passes.
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.example.org"])
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["a.example.org"]},
                   headers={"Authorization": f"Bearer {key['api_key']}"})
        assert r.status_code == 202
    # Gate on: only the configured suffix passes.
    app2, svc2, _ = make_app(tmp_path / "gated", gate=True, suffixes=[".nbcc.ca"])
    admin2 = bootstrap_admin(svc2)
    with TestClient(app2) as c:
        key = make_key(c, admin2, domains=["*.nbcc.ca", "*.example.org"], names=["test-cert"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        assert c.post("/v1/certs", json={"name": "test-cert", "domains": ["a.example.org"]}, headers=h).status_code == 403
        assert c.post("/v1/certs", json={"name": "test-cert", "domains": ["a.nbcc.ca"]}, headers=h).status_code == 202


def test_duckdns_wildcard_plus_bare_rejected(tmp_path):
    app, svc, _ = make_app(tmp_path, dns_provider="duckdns")
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.phishy-net.duckdns.org", "phishy-net.duckdns.org"],
                       names=["test-cert"])
        r = c.post("/v1/certs", json={"name": "test-cert",
                                      "domains": ["*.phishy-net.duckdns.org", "phishy-net.duckdns.org"]},
                   headers={"Authorization": f"Bearer {key['api_key']}"})
        assert r.status_code == 422
        assert "DuckDNS" in r.json()["error"]["message"]


def test_duckdns_without_token_fails_fast():
    with pytest.raises(ValueError, match="DUCKDNS_TOKEN"):
        get_dns_provider("duckdns", "")


# -- full manual flow ------------------------------------------------------

def test_manual_flow_check_pull_304_and_txt_cleared(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["example.org"]}, headers=h)
        assert r.status_code == 202
        assert r.json()["dns_challenges"][0]["txt_name"] == "_acme-challenge.example.org"
        assert r.json()["dns_challenges"][0]["txt_value"].startswith("fake-txt-")
        assert r.json()["dns_provider"] == "manual"
        assert r.json()["dns_placed"] is False
        r = c.post("/v1/certs/test-cert/finalize", headers=h)
        assert r.status_code == 200 and r.json()["status"] == "active"
        thumb = r.json()["thumbprint_sha256"]
        # TXT values cleared from the DB after issuance.
        row = svc.conn.execute("SELECT dns_challenges FROM issuances").fetchone()
        assert row["dns_challenges"] == "[]"
        # Key + cert live in the DB, no loose files.
        cert_row = svc.conn.execute("SELECT private_key_pem, certificate_pem FROM certs").fetchone()
        assert cert_row["private_key_pem"].startswith("-----BEGIN PRIVATE KEY-----")
        assert cert_row["certificate_pem"].startswith("-----BEGIN CERTIFICATE-----")
        assert not (tmp_path / "data" / "certs").exists()
        # check: current / not current
        assert c.post("/v1/certs/test-cert/check", json={"thumbprint_sha256": thumb}, headers=h).json()["current"] is True
        assert c.post("/v1/certs/test-cert/check", json={"thumbprint_sha256": "00" * 32}, headers=h).json()["current"] is False
        # pull, then 304 with the same thumbprint
        pulled = c.get("/v1/certs/test-cert", headers=h)
        assert pulled.status_code == 200
        assert pulled.json()["private_key"] == cert_row["private_key_pem"]
        assert c.get(f"/v1/certs/test-cert?thumbprint={thumb}", headers=h).status_code == 304
        # audit log contains no TXT value and no private key
        audit = c.get("/v1/admin/audit", headers={"Authorization": f"Bearer {admin}"}).json()["audit"]
        assert not any("fake-txt-" in json.dumps(a) for a in audit)
        assert not any("PRIVATE KEY" in json.dumps(a) for a in audit)


def test_pull_rate_limit(tmp_path):
    app, svc, _ = make_app(tmp_path, max_pulls=2)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        h = {"Authorization": f"Bearer {key['api_key']}"}
        issue_active(c, key["api_key"])
        assert c.get("/v1/certs/test-cert", headers=h).status_code == 200
        assert c.get("/v1/certs/test-cert", headers=h).status_code == 200
        assert c.get("/v1/certs/test-cert", headers=h).status_code == 429


def test_renewal_reuses_key_and_changes_cert(tmp_path):
    app, svc, acme = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        h = {"Authorization": f"Bearer {key['api_key']}"}
        issue_active(c, key["api_key"])
        before = c.get("/v1/certs/test-cert", headers=h).json()
        # Force renewal due: set renew_after in the past.
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")
        svc.conn.execute("UPDATE certs SET renew_after=? WHERE name='test-cert'", (past,))
        svc.conn.commit()
        started = svc.check_renewals()
        assert len(started) == 1
        # Cert stays active and pullable during the pending renewal.
        assert c.get("/v1/certs/test-cert/status", headers=h).json()["status"] == "active"
        r = c.post("/v1/certs/test-cert/finalize", headers=h)
        assert r.status_code == 200
        after = c.get("/v1/certs/test-cert", headers=h).json()
        assert after["private_key"] == before["private_key"], "renewal must reuse the same key"
        assert after["thumbprint_sha256"] != before["thumbprint_sha256"]
        assert after["certificate"] != before["certificate"]


def test_failed_renewal_does_not_clobber_live_cert(tmp_path):
    app, svc, acme = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        h = {"Authorization": f"Bearer {key['api_key']}"}
        issue_active(c, key["api_key"])
        before = c.get("/v1/certs/test-cert", headers=h).json()
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")
        svc.conn.execute("UPDATE certs SET renew_after=? WHERE name='test-cert'", (past,))
        svc.conn.commit()
        assert len(svc.check_renewals()) == 1
        acme.fail_finalize = True
        r = c.post("/v1/certs/test-cert/finalize", headers=h)
        assert r.status_code == 502
        after = c.get("/v1/certs/test-cert", headers=h).json()
        assert after["thumbprint_sha256"] == before["thumbprint_sha256"]
        assert after["certificate"] == before["certificate"]
        assert after["private_key"] == before["private_key"]


def _issue_duckdns_active(client, raw):
    r = client.post("/v1/certs", json={"name": "test-cert", "domains": ["*.phishy-net.duckdns.org"]},
                    headers={"Authorization": f"Bearer {raw}"})
    assert r.status_code == 200 and r.json()["status"] == "active", r.text
    return r.json()


def test_auto_renewal_finalizes_without_any_client_call(tmp_path):
    """Regression: check_renewals() alone must complete the renewal in
    auto-DNS mode. It used to only start the order and place the TXT,
    leaving the cert pending until someone called finalize by hand."""
    app, svc, acme = make_app(tmp_path, dns_provider="duckdns")
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.phishy-net.duckdns.org"], names=["test-cert"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        _issue_duckdns_active(c, key["api_key"])
        before = c.get("/v1/certs/test-cert", headers=h).json()
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")
        svc.conn.execute("UPDATE certs SET renew_after=? WHERE name='test-cert'", (past,))
        svc.conn.commit()
        results = svc.check_renewals()  # no finalize call anywhere
        assert len(results) == 1 and results[0]["status"] == "active"
        after = c.get("/v1/certs/test-cert", headers=h).json()
        assert after["thumbprint_sha256"] != before["thumbprint_sha256"]
        assert after["private_key"] == before["private_key"], "renewal must reuse the same key"
        status = c.get("/v1/certs/test-cert/status", headers=h).json()
        assert status["renew_after"] > past and status["last_error"] is None
        iss = svc.conn.execute(
            "SELECT status, is_renewal FROM issuances ORDER BY created_at DESC LIMIT 1").fetchone()
        assert iss["status"] == "issued" and iss["is_renewal"] == 1
        # Idempotent: not due any more, a second pass does nothing.
        assert svc.check_renewals() == []


def test_auto_renewal_retries_pending_finalize_next_pass(tmp_path):
    """A renewal whose finalize fails stays pending with the live cert
    untouched, and the next check_renewals() pass retries finalize
    instead of skipping it forever."""
    app, svc, acme = make_app(tmp_path, dns_provider="duckdns")
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.phishy-net.duckdns.org"], names=["test-cert"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        _issue_duckdns_active(c, key["api_key"])
        before = c.get("/v1/certs/test-cert", headers=h).json()
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z")
        svc.conn.execute("UPDATE certs SET renew_after=? WHERE name='test-cert'", (past,))
        svc.conn.commit()
        acme.fail_finalize = True
        assert svc.check_renewals() == []  # failure contained, not raised
        mid = c.get("/v1/certs/test-cert", headers=h).json()
        assert mid["thumbprint_sha256"] == before["thumbprint_sha256"]
        assert c.get("/v1/certs/test-cert/status", headers=h).json()["last_error"]
        acme.fail_finalize = False
        results = svc.check_renewals()  # retries the pending renewal
        assert len(results) == 1 and results[0]["status"] == "active"
        after = c.get("/v1/certs/test-cert", headers=h).json()
        assert after["thumbprint_sha256"] != before["thumbprint_sha256"]
        assert after["private_key"] == before["private_key"]


def test_admin_key_rotation_changes_key_only_on_finalize(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        h = {"Authorization": f"Bearer {key['api_key']}"}
        issue_active(c, key["api_key"])
        before = c.get("/v1/certs/test-cert", headers=h).json()
        r = c.post("/v1/admin/certs/test-cert/rotate-key", headers={"Authorization": f"Bearer {admin}"})
        assert r.status_code == 202
        # Live cert still serves the old key until finalize.
        assert c.get("/v1/certs/test-cert", headers=h).json()["private_key"] == before["private_key"]
        assert c.post("/v1/certs/test-cert/finalize", headers=h).status_code == 200
        after = c.get("/v1/certs/test-cert", headers=h).json()
        assert after["private_key"] != before["private_key"]
        assert after["thumbprint_sha256"] != before["thumbprint_sha256"]


def test_duckdns_auto_mode_places_txt_and_finalizes(tmp_path):
    app, svc, _ = make_app(tmp_path, dns_provider="duckdns")
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.phishy-net.duckdns.org"], names=["test-cert"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["*.phishy-net.duckdns.org"]}, headers=h)
        # Auto mode: TXT placed, then auto-finalize runs in the request.
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "active"
        # TXT value is still in the response path (via the issuance
        # view on retry/pending), but cleared from the DB after issue.
        row = svc.conn.execute("SELECT dns_challenges FROM issuances").fetchone()
        assert row["dns_challenges"] == "[]"


def test_duckdns_auto_mode_clears_txt_after_issuance(tmp_path):
    # Live finding 2026-12-01: DuckDnsProvider.clear() existed but
    # was never called, so the challenge TXT lingered on DuckDNS
    # after issuance. Finalize must clear it (best-effort).
    app, svc, _ = make_app(tmp_path, dns_provider="duckdns")
    admin = bootstrap_admin(svc)
    svc.dns.cleared.clear()
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["*.phishy-net.duckdns.org"], names=["test-cert"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["*.phishy-net.duckdns.org"]}, headers=h)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "active"
        assert len(svc.dns.cleared) == 1
        # Note: the stubbed FakeAcme keeps the "*." in the challenge
        # domain, so the stub txt_name has it too. In the real ACME
        # flow LE's identifier is the base domain and the txt_name
        # is "_acme-challenge.phishy-net.duckdns.org" (seen live).
        assert svc.dns.cleared[0].txt_name == "_acme-challenge.*.phishy-net.duckdns.org"


def test_staging_and_prod_same_sans_coexist(tmp_path):
    # Staging and prod are different CAs: the same SAN set may exist
    # once as staging and once as prod, under different names.
    # Same SANs + same staging under another name is still a 409.
    app, svc, _ = make_app(tmp_path, allow_prod=True)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin, domains=["example.org"], names=["staging-cert", "prod-cert", "other"])
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r = c.post("/v1/certs", json={"name": "staging-cert", "domains": ["example.org"], "staging": True}, headers=h)
        assert r.status_code == 202, r.text
        assert c.post("/v1/certs/staging-cert/finalize", headers=h).status_code == 200
        r = c.post("/v1/certs", json={"name": "prod-cert", "domains": ["example.org"], "staging": False}, headers=h)
        assert r.status_code == 202, r.text
        assert c.post("/v1/certs/prod-cert/finalize", headers=h).status_code == 200
        # Same SANs, same staging, different name -> 409.
        r = c.post("/v1/certs", json={"name": "other", "domains": ["example.org"], "staging": True}, headers=h)
        assert r.status_code == 409, r.text
        # Same name, other staging -> 409.
        r = c.post("/v1/certs", json={"name": "staging-cert", "domains": ["example.org"], "staging": False}, headers=h)
        assert r.status_code == 409, r.text


def test_retry_issues_new_challenges(tmp_path):
    app, svc, _ = make_app(tmp_path)
    admin = bootstrap_admin(svc)
    with TestClient(app) as c:
        key = make_key(c, admin)
        h = {"Authorization": f"Bearer {key['api_key']}"}
        r = c.post("/v1/certs", json={"name": "test-cert", "domains": ["example.org"]}, headers=h)
        assert r.status_code == 202
        r2 = c.post("/v1/certs/test-cert/retry", headers=h)
        assert r2.status_code == 202
        assert c.post("/v1/certs/test-cert/finalize", headers=h).status_code == 200
