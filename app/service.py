"""Business logic. No HTTP here, so tests can call this directly
with a fake ACME client. The FastAPI layer (app/main.py) is a thin
wrapper over this class.

CORRECTION (Rob, 2026-12-01 -- overrides SPEC sections 4/5/8):
1. KEYS DO NOT CHANGE. A cert's private key is generated ONCE at
   first issuance and REUSED on every renewal. Renewal regenerates
   the CSR from the SAME key + same SANs; only the certificate
   changes. Clients pulling after a renewal get the SAME
   private_key as before, with a new certificate/fullchain and a
   new thumbprint. Check/pull compare the CERT thumbprint, not
   the key. Key rotation is admin-only and explicit
   (rotate_key()), never automatic, never on renewal.
2. KEYS AND CERTS LIVE IN THE DB. Private key + certificate +
   chain + fullchain are stored as TEXT (PEM) in the `certs`
   table. The DB is the owner and source of truth. No loose
   key/cert files are written to disk. The DB file is 0600.

Security invariants (SPEC section 9), enforced here:
- Keys are compared in constant time against SHA-256 hashes.
- A key that may not access a cert name gets 404 whether or not
  the cert exists. A key that may access it but may not request
  gets 403 on request endpoints.
- No private key bytes, raw API key, or TXT challenge value is
  ever written to the audit log or to an error message.
- TXT values are cleared from `issuances` when an issuance
  completes (issued or failed-after-retry).
"""
from __future__ import annotations

import base64
import json
import logging
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase

from cryptography.hazmat.primitives import serialization

from .acme_client import AcmeClient, IssuedCert
from .config import Settings
from .crypto import (
    build_csr,
    build_pfx,
    cert_info,
    days_remaining,
    generate_private_key,
    private_key_pem,
)
from .db import json_list, row_to_dict
from .dns import Challenge, DnsProvider, validate_domains_for_provider
from .keys import generate_raw_key, hash_key, key_prefix, new_uuid, utcnow_iso, verify_key

logger = logging.getLogger(__name__)

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DOMAIN_RE = re.compile(
    r"^(?:\*|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _load_key(pem_text: str):
    return serialization.load_pem_private_key(pem_text.encode(), password=None)


class CertService:
    def __init__(self, settings: Settings, conn: sqlite3.Connection, acme: AcmeClient, dns: DnsProvider):
        self.settings = settings
        self.conn = conn
        self.acme = acme
        self.dns = dns
        self.data_dir = settings.data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)

    # -- audit ------------------------------------------------------
    def _audit(self, action: str, api_key_id: str | None, cert_id: str | None, detail: dict, source_ip: str | None) -> None:
        # detail must never contain TXT values, keys, or key bytes.
        self.conn.execute(
            "INSERT INTO audit_log (id, at, api_key_id, action, cert_id, detail_json, source_ip)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (new_uuid(), utcnow_iso(), api_key_id, action, cert_id, json.dumps(detail), source_ip),
        )
        self.conn.commit()

    # -- auth -------------------------------------------------------
    def authenticate(self, raw_key: str | None, source_ip: str | None) -> dict:
        if source_ip is not None:
            since = (_now() - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
            failed = self.conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE action='auth_failed' AND source_ip=? AND at>=?",
                (source_ip, since)).fetchone()[0]
            if failed >= self.settings.max_failed_auth_per_ip:
                # Deliberately NO audit row here: writing one is what lets a
                # spammer grow the log without bound.
                raise ApiError(429, "rate_limited", "too many failed auth attempts; try again later")
        if not raw_key:
            self._audit("auth_failed", None, None, {"reason": "missing_key"}, source_ip)
            raise ApiError(401, "unauthorized", "missing or invalid API key")
        rows = self.conn.execute("SELECT * FROM api_keys").fetchall()
        match = None
        for row in rows:
            if verify_key(raw_key, row["key_hash"]):
                match = row
                break
        if match is None:
            self._audit("auth_failed", None, None, {"reason": "unknown_key"}, source_ip)
            raise ApiError(401, "unauthorized", "missing or invalid API key")
        if match["revoked_at"]:
            self._audit("auth_failed", match["id"], None, {"reason": "revoked"}, source_ip)
            raise ApiError(401, "unauthorized", "missing or invalid API key")
        exp = _parse_dt(match["expires_at"])
        if exp and exp < _now():
            self._audit("auth_failed", match["id"], None, {"reason": "expired"}, source_ip)
            raise ApiError(401, "unauthorized", "missing or invalid API key")
        self.conn.execute(
            "UPDATE api_keys SET last_used_at=?, last_used_ip=? WHERE id=?",
            (utcnow_iso(), source_ip, match["id"]),
        )
        self.conn.commit()
        return row_to_dict(match)

    @staticmethod
    def _key_allows_cert(key: dict, name: str) -> bool:
        if key["is_admin"]:
            return True
        allowed = json_list(key["allowed_cert_names"])
        return "*" in allowed or name in allowed

    @staticmethod
    def _key_allows_domain(key: dict, domain: str) -> bool:
        if key["is_admin"]:
            return True
        for pattern in json_list(key["allowed_domains"]):
            if fnmatchcase(domain, pattern):
                return True
        return False

    def _get_cert_for_key(self, key: dict, name: str) -> dict:
        """404 for unauthorised names whether or not the cert exists."""
        if not self._key_allows_cert(key, name):
            raise ApiError(404, "cert_not_found", "cert not found")
        row = self.conn.execute("SELECT * FROM certs WHERE name=?", (name,)).fetchone()
        if row is None:
            raise ApiError(404, "cert_not_found", "cert not found")
        return row_to_dict(row)

    def _get_cert_or_none(self, name: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM certs WHERE name=?", (name,)).fetchone()
        return row_to_dict(row) if row else None

    def _get_cert_or_none_by_id(self, cert_id: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM certs WHERE id=?", (cert_id,)).fetchone()
        return row_to_dict(row) if row else None

    # -- validation -------------------------------------------------
    def _validate_request(self, key: dict, name: str, domains: list[str], staging: bool) -> list[str]:
        if not NAME_RE.match(name or ""):
            raise ApiError(422, "invalid_name", "name must match ^[a-z0-9][a-z0-9-]{0,63}$")
        if not isinstance(domains, list) or not domains:
            raise ApiError(422, "invalid_domains", "domains must be a non-empty list")
        if len(domains) > self.settings.max_sans_per_cert:
            raise ApiError(422, "too_many_sans", f"at most {self.settings.max_sans_per_cert} SANs per cert")
        cleaned: list[str] = []
        for d in domains:
            d = str(d).strip().lower().rstrip(".")
            # Let's Encrypt never issues for IP literals.
            import ipaddress as _ipaddress

            try:
                _ipaddress.ip_address(d)
                raise ApiError(422, "invalid_domain", f"IP literals are not allowed: {d}")
            except ValueError:
                pass
            if not DOMAIN_RE.match(d) or d.count("*") > 1:
                raise ApiError(422, "invalid_domain", f"invalid domain: {d}")
            if "*" in d and not d.startswith("*."):
                raise ApiError(422, "invalid_domain", f"wildcard must be a full left label: {d}")
            cleaned.append(d)
        domains = sorted(set(cleaned))
        if not key["can_request"] and not key["is_admin"]:
            raise ApiError(403, "forbidden", "this key may not request certs")
        if not self._key_allows_cert(key, name):
            raise ApiError(404, "cert_not_found", "cert not found")
        for d in domains:
            if not self._key_allows_domain(key, d):
                self._audit("domain_rejected", key["id"], None, {"domain": d, "name": name}, None)
                raise ApiError(403, "domain_not_allowed", f"domain not allowed for this key: {d}")
        if self.settings.domain_gate_enabled:
            for d in domains:
                base = d[2:] if d.startswith("*.") else d
                ok = any(
                    base == s.lstrip(".") or base.endswith("." + s.lstrip("."))
                    for s in self.settings.domain_allowed_suffixes
                )
                if not ok:
                    self._audit("domain_rejected", key["id"], None, {"domain": d, "name": name}, None)
                    raise ApiError(403, "domain_not_allowed", f"domain rejected by the global gate: {d}")
        provider_error = validate_domains_for_provider(domains, self.dns.name)
        if provider_error:
            raise ApiError(422, "provider_domain_not_supported", provider_error)
        if staging is False and not self.settings.allow_prod:
            raise ApiError(403, "prod_disabled", "prod issuance is disabled (ALLOW_PROD=false)")
        return domains

    # -- request / finalize / retry ---------------------------------
    def request_cert(self, key: dict, name: str, domains: list[str], key_type: str = "ecdsa-p256",
                     staging: bool = True, source_ip: str | None = None, auto_finalize: bool | None = None) -> tuple[int, dict]:
        domains = self._validate_request(key, name, domains, staging)
        if key_type not in ("ecdsa-p256", "rsa-2048"):
            raise ApiError(422, "invalid_key_type", "key_type must be ecdsa-p256 or rsa-2048")
        # Staging and prod are different CAs, so the same SAN set may
        # exist once as staging and once as prod, under different
        # names. The duplicate check is scoped to (sans, staging):
        # same SANs + same staging is a duplicate; same SANs + the
        # other staging needs a different name. (Fixed 2026-12-01:
        # the old sans-only check made a prod cert for the same SAN
        # set impossible once a staging cert existed.)
        existing = self.conn.execute(
            "SELECT * FROM certs WHERE sans=? AND staging=?", (json.dumps(domains), int(staging))
        ).fetchone()
        if existing:
            cert = row_to_dict(existing)
            if cert["name"] != name:
                raise ApiError(409, "duplicate_sans", f"a cert with these SANs already exists as {cert['name']}")
            return 200, self._cert_public(cert)
        by_name = self._get_cert_or_none(name)
        if by_name and json_list(by_name["sans"]) != domains:
            raise ApiError(409, "name_conflict", "name exists with different SANs; use a new cert name")
        if by_name and bool(by_name["staging"]) != bool(staging):
            raise ApiError(
                409, "name_conflict",
                f"name {name} already exists as {'staging' if by_name['staging'] else 'prod'}; "
                "use a different name for the other staging",
            )
        if by_name and by_name["status"] == "pending_dns":
            iss = self._latest_issuance(by_name["id"])
            if iss:
                return 202, self._issuance_public(by_name, iss)
        since = (_now() - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        recent = self.conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='cert_requested' AND api_key_id=? AND at>=?",
            (key["id"], since)).fetchone()[0]
        if recent >= self.settings.max_cert_requests_per_hour:
            raise ApiError(429, "rate_limited", "too many cert requests for this key; try again later")
        cert_id = new_uuid()
        now = utcnow_iso()
        # Key generated ONCE, here, and stored in the DB. It is never
        # regenerated on renewal (see start_renewal / finalize_cert).
        priv = generate_private_key(key_type)
        priv_pem = private_key_pem(priv).decode()
        csr = build_csr(priv, domains)
        csr_der = csr.public_bytes(serialization.Encoding.DER)
        try:
            order = self.acme.create_order(domains, csr_der, staging)
        except Exception as exc:
            raise ApiError(502, "acme_error", f"ACME order failed: {exc}")
        self.conn.execute(
            "INSERT INTO certs (id, name, primary_domain, sans, status, private_key_pem,"
            " key_type, staging, acme_order_url, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, 'pending_dns', ?, ?, ?, ?, ?, ?)",
            (cert_id, name, domains[0], json.dumps(domains), priv_pem, key_type, int(staging), order.order_url, now, now),
        )
        iss_id = new_uuid()
        self.conn.execute(
            "INSERT INTO issuances (id, cert_id, api_key_id, status, order_url, authz_urls, dns_challenges,"
            " key_type, staging, is_renewal, created_at) VALUES (?, ?, ?, 'pending_dns', ?, ?, ?, ?, ?, 0, ?)",
            (iss_id, cert_id, key["id"], order.order_url, json.dumps(order.authz_urls),
             json.dumps([c.__dict__ for c in order.challenges]), key_type, int(staging), now),
        )
        self.conn.commit()
        self._audit("cert_requested", key["id"], cert_id, {"name": name, "sans_count": len(domains), "staging": staging}, source_ip)
        cert = self._get_cert_or_none(name)
        iss = self._latest_issuance(cert_id)
        placed = False
        if self.dns.name != "manual":
            placed = self._place_txt(iss)
        result = self._issuance_public(cert, iss, placed=placed)
        # Auto-finalize: only in auto DNS mode, and only if TXT is placed.
        # If it fails, the order stays pending_dns and the caller can
        # retry via finalize; nothing is lost.
        if placed and (auto_finalize is None or auto_finalize):
            try:
                status, final = self.finalize_cert(key, name, source_ip)
                if status == 200:
                    return 200, final
            except ApiError:
                pass
        return 202, result

    def _place_txt(self, iss: dict) -> bool:
        challenges = [Challenge(**c) for c in json.loads(iss["dns_challenges"] or "[]")]
        if not challenges:
            return False
        try:
            result = self.dns.place(challenges)
        except Exception as exc:
            raise ApiError(502, "dns_error", f"DNS provider failed to place TXT records: {exc}")
        if not result.get("placed"):
            return False
        for ch in challenges:
            if not self.dns.wait_for_txt(ch.txt_name, ch.txt_value, timeout_seconds=120):
                raise ApiError(502, "dns_error", f"TXT record did not appear for {ch.txt_name}")
        return True

    def _latest_issuance(self, cert_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM issuances WHERE cert_id=? ORDER BY created_at DESC LIMIT 1", (cert_id,)
        ).fetchone()
        return row_to_dict(row) if row else None

    def _cert_public(self, cert: dict) -> dict:
        return {
            "id": cert["id"],
            "name": cert["name"],
            "status": cert["status"],
            "sans": json_list(cert["sans"]),
            "thumbprint_sha256": cert.get("thumbprint_sha256"),
            "not_before": cert.get("not_before"),
            "not_after": cert.get("not_after"),
            "days_remaining": days_remaining(cert.get("not_after")),
            "staging": bool(cert.get("staging")),
        }

    def _issuance_public(self, cert: dict, iss: dict, placed: bool = False) -> dict:
        challenges = json.loads(iss["dns_challenges"] or "[]") if iss else []
        return {
            "id": cert["id"],
            "name": cert["name"],
            "status": cert["status"],
            "sans": json_list(cert["sans"]),
            "staging": bool(cert.get("staging")),
            "dns_placed": placed,
            "dns_provider": self.dns.name,
            "dns_challenges": challenges,
            "poll_url": f"/v1/certs/{cert['name']}/status",
            "issuance_id": iss["id"] if iss else None,
        }

    def _issuance_key_pem(self, cert: dict) -> str:
        """The private key an issuance must use: a pending rotated
        key if one is staged, otherwise the cert's (single, reused)
        key. Renewal uses the cert's key -- it never creates one."""
        return cert.get("pending_private_key_pem") or cert["private_key_pem"]

    def finalize_cert(self, key: dict, name: str, source_ip: str | None = None) -> tuple[int, dict]:
        cert = self._get_cert_for_key(key, name)
        return self._finalize(cert, key["id"], source_ip, subscribe_key=key)

    def _finalize(self, cert: dict, api_key_id: str | None,
                  source_ip: str | None = None,
                  subscribe_key: dict | None = None) -> tuple[int, dict]:
        """Finalize the pending issuance for a cert. api_key_id is None
        for server-side auto-renewal (no API key involved); the audit
        row records that, and no subscription is created."""
        name = cert["name"]
        iss = self._latest_issuance(cert["id"])
        if not iss or iss["status"] not in ("pending_dns", "validating"):
            if cert["status"] == "active":
                return 200, self._cert_public(cert)
            raise ApiError(409, "no_pending_order", "no pending ACME order for this cert")
        # In auto DNS mode the TXT may not have been placed yet (order
        # created before the provider was ready, or placement failed
        # earlier). Place it now; in manual mode this is a no-op.
        if self.dns.name != "manual":
            self._place_txt(iss)
        priv = _load_key(self._issuance_key_pem(cert))
        domains = json_list(cert["sans"])
        csr = build_csr(priv, domains)
        csr_der = csr.public_bytes(serialization.Encoding.DER)
        self.conn.execute("UPDATE issuances SET status='validating' WHERE id=?", (iss["id"],))
        self.conn.commit()
        try:
            issued: IssuedCert = self.acme.finalize_order(iss["order_url"], csr_der, bool(iss["staging"]))
        except Exception as exc:
            self.conn.execute(
                "UPDATE issuances SET status='pending_dns', error=? WHERE id=?", (str(exc), iss["id"])
            )
            self.conn.execute("UPDATE certs SET last_error=?, updated_at=? WHERE id=?", (str(exc), utcnow_iso(), cert["id"]))
            self.conn.commit()
            raise ApiError(502, "acme_error", f"ACME finalize failed: {exc}")
        # Success: only the certificate changes. The private key is
        # the same one the cert has always had (unless this issuance
        # was an explicit admin key rotation, in which case the
        # pending key becomes the cert's key).
        info = cert_info(issued.fullchain_pem)
        renew_after = None
        end = _parse_dt(info["not_after"])
        if end:
            renew_after = (end - timedelta(days=self.settings.renew_days_before)).isoformat().replace("+00:00", "Z")
        now = utcnow_iso()
        new_key_pem = cert.get("pending_private_key_pem")
        self.conn.execute(
            "UPDATE certs SET status='active', thumbprint_sha256=?, not_before=?, not_after=?, serial=?,"
            " certificate_pem=?, chain_pem=?, fullchain_pem=?,"
            " private_key_pem=COALESCE(?, private_key_pem), pending_private_key_pem=NULL,"
            " renew_after=?, last_error=NULL, updated_at=? WHERE id=?",
            (info["thumbprint_sha256"], info["not_before"], info["not_after"], info["serial"],
             issued.certificate_pem.decode(), issued.chain_pem.decode(), issued.fullchain_pem.decode(),
             new_key_pem, renew_after, now, cert["id"]),
        )
        # Clear TXT values from the DB now that issuance is complete.
        self.conn.execute(
            "UPDATE issuances SET status='issued', dns_challenges='[]', dns_verified_at=?, completed_at=?, error=NULL WHERE id=?",
            (now, now, iss["id"]),
        )
        self.conn.commit()
        # In auto DNS mode, clear the TXT record itself too. The
        # provider's clear() is best-effort: issuance already
        # succeeded, so a clear failure must never fail this call.
        # NOTE (verified live 2026-12-01): DuckDNS's update API
        # returns OK for an empty txt but does NOT actually clear
        # the record -- a probe value set then "cleared" was still
        # live on ns1.duckdns.org minutes later. So on DuckDNS the
        # challenge TXT lingers until the next placement overwrites
        # it. Harmless: the token alone cannot issue anything, LE
        # authorizations are reused for 30 days, and the next
        # renewal places a fresh value. The clear call stays for
        # providers that do honour it.
        if self.dns.name != "manual":
            try:
                self.dns.clear([Challenge(**c) for c in json.loads(iss["dns_challenges"] or "[]")])
            except Exception:
                pass
        self._audit("cert_issued", api_key_id, cert["id"],
                    {"name": name, "thumbprint": info["thumbprint_sha256"][:16],
                     "auto_renewal": api_key_id is None}, source_ip)
        if subscribe_key is not None:
            self._ensure_subscription(subscribe_key, cert["id"])
        return 200, self._cert_public(self._get_cert_or_none(name))

    def retry_cert(self, key: dict, name: str, source_ip: str | None = None) -> tuple[int, dict]:
        cert = self._get_cert_for_key(key, name)
        if cert["status"] == "active" and not self._latest_issuance(cert["id"]):
            return 200, self._cert_public(cert)
        if cert["status"] == "active":
            # An active cert with a pending (renewal) issuance: retry
            # the pending order, do not touch the live certificate.
            pass
        iss = self._latest_issuance(cert["id"])
        if iss:
            self.conn.execute(
                "UPDATE issuances SET status='failed', dns_challenges='[]', completed_at=? WHERE id=?",
                (utcnow_iso(), iss["id"]),
            )
            self.conn.commit()
        domains = json_list(cert["sans"])
        priv = _load_key(self._issuance_key_pem(cert))
        csr = build_csr(priv, domains)
        csr_der = csr.public_bytes(serialization.Encoding.DER)
        try:
            order = self.acme.create_order(domains, csr_der, bool(cert["staging"]))
        except Exception as exc:
            raise ApiError(502, "acme_error", f"ACME order failed: {exc}")
        iss_id = new_uuid()
        is_renewal = 1 if (iss and iss["is_renewal"]) else 0
        self.conn.execute(
            "INSERT INTO issuances (id, cert_id, api_key_id, status, order_url, authz_urls, dns_challenges,"
            " key_type, staging, is_renewal, created_at) VALUES (?, ?, ?, 'pending_dns', ?, ?, ?, ?, ?, ?, ?)",
            (iss_id, cert["id"], key["id"], order.order_url, json.dumps(order.authz_urls),
             json.dumps([c.__dict__ for c in order.challenges]), cert["key_type"], int(cert["staging"]), is_renewal, utcnow_iso()),
        )
        self.conn.execute("UPDATE certs SET acme_order_url=?, updated_at=? WHERE id=?", (order.order_url, utcnow_iso(), cert["id"]))
        self.conn.commit()
        new_iss = self._latest_issuance(cert["id"])
        placed = False
        if self.dns.name != "manual":
            placed = self._place_txt(new_iss)
        return 202, self._issuance_public(self._get_cert_or_none(name), new_iss, placed=placed)

    def rotate_key(self, admin: dict, name: str, source_ip: str | None = None) -> tuple[int, dict]:
        """Admin-only, explicit key rotation. Generates a NEW private
        key, stages it as pending, and starts a fresh issuance with
        it. The live cert (old key) keeps serving until that
        issuance finalizes, at which point the pending key becomes
        the cert's key. This is the ONLY way a key changes; renewal
        never rotates a key."""
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        cert = self._get_cert_for_key(admin, name)
        if cert["status"] != "active":
            raise ApiError(409, "cert_not_ready", f"cert is {cert['status']}, cannot rotate its key yet")
        domains = json_list(cert["sans"])
        priv = generate_private_key(cert["key_type"])
        pending_pem = private_key_pem(priv).decode()
        csr = build_csr(priv, domains)
        csr_der = csr.public_bytes(serialization.Encoding.DER)
        try:
            order = self.acme.create_order(domains, csr_der, bool(cert["staging"]))
        except Exception as exc:
            raise ApiError(502, "acme_error", f"ACME order failed: {exc}")
        self.conn.execute(
            "UPDATE certs SET pending_private_key_pem=?, acme_order_url=?, updated_at=? WHERE id=?",
            (pending_pem, order.order_url, utcnow_iso(), cert["id"]),
        )
        iss_id = new_uuid()
        self.conn.execute(
            "INSERT INTO issuances (id, cert_id, api_key_id, status, order_url, authz_urls, dns_challenges,"
            " key_type, staging, is_renewal, created_at) VALUES (?, ?, ?, 'pending_dns', ?, ?, ?, ?, ?, 0, ?)",
            (iss_id, cert["id"], admin["id"], order.order_url, json.dumps(order.authz_urls),
             json.dumps([c.__dict__ for c in order.challenges]), cert["key_type"], int(cert["staging"]), utcnow_iso()),
        )
        self.conn.commit()
        self._audit("key_rotated", admin["id"], cert["id"], {"name": name}, source_ip)
        iss = self._latest_issuance(cert["id"])
        placed = False
        if self.dns.name != "manual":
            placed = self._place_txt(iss)
        return 202, self._issuance_public(self._get_cert_or_none(name), iss, placed=placed)

    # -- check / pull / status / list --------------------------------
    def check_cert(self, key: dict, name: str, thumbprint: str | None, not_after: str | None) -> dict:
        cert = self._get_cert_for_key(key, name)
        if cert["status"] != "active":
            return {
                "name": name, "exists": True, "current": False,
                "thumbprint_sha256": cert.get("thumbprint_sha256"),
                "not_after": cert.get("not_after"), "days_remaining": days_remaining(cert.get("not_after")),
                "sans": json_list(cert["sans"]), "status": cert["status"],
            }
        current = bool(thumbprint) and thumbprint.lower() == (cert["thumbprint_sha256"] or "").lower()
        return {
            "name": name, "exists": True, "current": current,
            "thumbprint_sha256": cert["thumbprint_sha256"],
            "not_after": cert["not_after"], "days_remaining": days_remaining(cert["not_after"]),
            "sans": json_list(cert["sans"]), "status": cert["status"],
        }

    def pull_cert(self, key: dict, name: str, thumbprint: str | None, source_ip: str | None) -> tuple[int, dict | None]:
        cert = self._get_cert_for_key(key, name)
        if cert["status"] != "active":
            raise ApiError(409, "cert_not_ready", f"cert is {cert['status']}, not active")
        if thumbprint and thumbprint.lower() == (cert["thumbprint_sha256"] or "").lower():
            return 304, None
        since = (_now() - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        count = self.conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='cert_pulled' AND api_key_id=? AND cert_id=? AND at>=?",
            (key["id"], cert["id"], since),
        ).fetchone()[0]
        if count >= self.settings.max_pulls_per_hour:
            raise ApiError(429, "rate_limited", "too many pulls for this cert; use check first")
        # Key and cert both come from the DB. The private key is the
        # SAME on every pull, including after a renewal; only the
        # certificate/fullchain (and thumbprint) change.
        self._ensure_subscription(key, cert["id"], pulled=True)
        self._audit("cert_pulled", key["id"], cert["id"], {"name": name, "thumbprint": (cert["thumbprint_sha256"] or "")[:16]}, source_ip)
        return 200, {
            "name": name, "sans": json_list(cert["sans"]),
            "thumbprint_sha256": cert["thumbprint_sha256"],
            "not_before": cert["not_before"], "not_after": cert["not_after"],
            "certificate": cert["certificate_pem"], "chain": cert["chain_pem"],
            "fullchain": cert["fullchain_pem"], "private_key": cert["private_key_pem"],
        }

    def pull_pfx(self, key: dict, name: str, source_ip: str | None) -> dict:
        """Server-side PFX. The app converts the stored PEMs to
        PKCS#12; the client never converts anything and never sets
        the password. The import password is generated ONCE per
        cert, stored in the DB (same trust level as the private key
        already there), and provided ONCE -- the first PFX pull.
        Later pulls return the same bundle with no password. If the
        password is lost, an admin resets it (reset_pfx_password).
        """
        cert = self._get_cert_for_key(key, name)
        if cert["status"] != "active":
            raise ApiError(409, "cert_not_ready", f"cert is {cert['status']}, not active")
        since = (_now() - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        count = self.conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action='pfx_pulled' AND api_key_id=? AND cert_id=? AND at>=?",
            (key["id"], cert["id"], since),
        ).fetchone()[0]
        if count >= self.settings.max_pulls_per_hour:
            raise ApiError(429, "rate_limited", "too many pulls for this cert; use check first")
        password = cert.get("pfx_password")
        if not password:
            password = secrets.token_urlsafe(24)
            self.conn.execute(
                "UPDATE certs SET pfx_password=?, updated_at=? WHERE id=?",
                (password, utcnow_iso(), cert["id"]),
            )
        provide = not cert.get("pfx_password_provided_at")
        if provide:
            self.conn.execute(
                "UPDATE certs SET pfx_password_provided_at=?, updated_at=? WHERE id=?",
                (utcnow_iso(), utcnow_iso(), cert["id"]),
            )
        self.conn.commit()
        pfx = build_pfx(cert["certificate_pem"], cert["private_key_pem"], cert.get("chain_pem"), password)
        self._ensure_subscription(key, cert["id"], pulled=True)
        # Never the password: only the thumbprint prefix, as in cert_pulled.
        self._audit("pfx_pulled", key["id"], cert["id"], {"name": name, "thumbprint": (cert["thumbprint_sha256"] or "")[:16]}, source_ip)
        return {
            "name": name, "thumbprint_sha256": cert["thumbprint_sha256"], "not_after": cert["not_after"],
            "pfx_base64": base64.b64encode(pfx).decode(),
            "pfx_password": password if provide else None,
        }

    def reset_pfx_password(self, admin: dict, name: str, source_ip: str | None = None) -> dict:
        """Admin-only recovery when a client lost its one-time
        password. Generates a NEW password and clears the provided
        flag, so the next PFX pull provides it once. The PFX itself
        is rebuilt from the same key/cert on that pull.
        """
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        cert = self._get_cert_for_key(admin, name)
        password = secrets.token_urlsafe(24)
        self.conn.execute(
            "UPDATE certs SET pfx_password=?, pfx_password_provided_at=NULL, updated_at=? WHERE id=?",
            (password, utcnow_iso(), cert["id"]),
        )
        self.conn.commit()
        self._audit("pfx_password_reset", admin["id"], cert["id"], {"name": name}, source_ip)
        return {"name": name, "pfx_password": password}

    def _ensure_subscription(self, key: dict, cert_id: str, pulled: bool = False) -> None:
        now = utcnow_iso()
        row = self.conn.execute(
            "SELECT * FROM subscriptions WHERE api_key_id=? AND cert_id=?", (key["id"], cert_id)
        ).fetchone()
        if row is None:
            self.conn.execute(
                "INSERT INTO subscriptions (id, api_key_id, cert_id, created_at, last_pulled_at) VALUES (?, ?, ?, ?, ?)",
                (new_uuid(), key["id"], cert_id, now, now if pulled else None),
            )
        elif pulled:
            cert = self._get_cert_or_none_by_id(cert_id)
            self.conn.execute(
                "UPDATE subscriptions SET last_pulled_at=?, last_pulled_thumbprint=? WHERE id=?",
                (now, cert["thumbprint_sha256"] if cert else None, row["id"]),
            )
        self.conn.commit()

    def cert_status(self, key: dict, name: str) -> dict:
        cert = self._get_cert_for_key(key, name)
        return {
            "name": name, "status": cert["status"], "sans": json_list(cert["sans"]),
            "thumbprint_sha256": cert.get("thumbprint_sha256"),
            "not_after": cert.get("not_after"), "days_remaining": days_remaining(cert.get("not_after")),
            "renew_after": cert.get("renew_after"), "last_error": cert.get("last_error"),
            "staging": bool(cert.get("staging")),
        }

    def list_certs(self, key: dict) -> list[dict]:
        rows = self.conn.execute("SELECT * FROM certs ORDER BY name").fetchall()
        out = []
        for row in rows:
            cert = row_to_dict(row)
            if not self._key_allows_cert(key, cert["name"]):
                continue
            out.append(self._cert_public(cert))
        return out

    # -- admin --------------------------------------------------------
    def create_api_key(self, admin: dict, label: str, can_request: bool, can_subscribe: bool,
                       allowed_domains: list, allowed_cert_names: list, expires_at: str | None,
                       source_ip: str | None) -> tuple[dict, str]:
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        raw = generate_raw_key()
        now = utcnow_iso()
        key_id = new_uuid()
        self.conn.execute(
            "INSERT INTO api_keys (id, key_prefix, key_hash, label, can_request, can_subscribe, is_admin,"
            " allowed_domains, allowed_cert_names, expires_at, created_at, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
            (key_id, key_prefix(raw), hash_key(raw), label, int(can_request), int(can_subscribe),
             json.dumps(allowed_domains or []), json.dumps(allowed_cert_names or []), expires_at, now, admin["id"]),
        )
        self.conn.commit()
        self._audit("key_created", admin["id"], None, {"label": label, "key_prefix": key_prefix(raw)}, source_ip)
        row = self.conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
        return self._key_public(row_to_dict(row)), raw

    @staticmethod
    def _key_public(key: dict) -> dict:
        return {
            "id": key["id"], "key_prefix": key["key_prefix"], "label": key["label"],
            "can_request": bool(key["can_request"]), "can_subscribe": bool(key["can_subscribe"]),
            "is_admin": bool(key["is_admin"]), "allowed_domains": json_list(key["allowed_domains"]),
            "allowed_cert_names": json_list(key["allowed_cert_names"]),
            "expires_at": key.get("expires_at"), "revoked_at": key.get("revoked_at"),
            "last_used_at": key.get("last_used_at"), "created_at": key.get("created_at"),
        }

    def list_api_keys(self, admin: dict) -> list[dict]:
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        rows = self.conn.execute("SELECT * FROM api_keys ORDER BY created_at").fetchall()
        return [self._key_public(row_to_dict(r)) for r in rows]

    def revoke_api_key(self, admin: dict, key_id: str, source_ip: str | None) -> dict:
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        row = self.conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
        if row is None:
            raise ApiError(404, "key_not_found", "key not found")
        self.conn.execute("UPDATE api_keys SET revoked_at=? WHERE id=?", (utcnow_iso(), key_id))
        self.conn.commit()
        self._audit("key_revoked", admin["id"], None, {"key_id": key_id}, source_ip)
        return self._key_public(row_to_dict(self.conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()))

    def revoke_cert(self, admin: dict, name: str, source_ip: str | None) -> dict:
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        cert = self._get_cert_for_key(admin, name)
        if cert["status"] != "active":
            raise ApiError(409, "cert_not_ready", f"cert is {cert['status']}, nothing to revoke")
        try:
            self.acme.revoke_cert(cert["certificate_pem"].encode(), bool(cert["staging"]))
        except Exception as exc:
            raise ApiError(502, "acme_error", f"ACME revoke failed: {exc}")
        self.conn.execute("UPDATE certs SET status='revoked', updated_at=? WHERE id=?", (utcnow_iso(), cert["id"]))
        self.conn.commit()
        self._audit("cert_revoked", admin["id"], cert["id"], {"name": name}, source_ip)
        return self._cert_public(self._get_cert_or_none(name))

    def audit_log(self, admin: dict, limit: int = 100, since: str | None = None) -> list[dict]:
        if not admin["is_admin"]:
            raise ApiError(403, "forbidden", "admin key required")
        limit = max(1, min(limit, 500))
        if since:
            rows = self.conn.execute(
                "SELECT * FROM audit_log WHERE at>=? ORDER BY at DESC LIMIT ?", (since, limit)
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM audit_log ORDER BY at DESC LIMIT ?", (limit,)).fetchall()
        return [row_to_dict(r) for r in rows]

    # -- renewal ------------------------------------------------------
    def start_renewal(self, cert: dict, api_key_id: str | None = None) -> dict | None:
        """Start a renewal order for an active cert. The cert STAYS
        active (and pullable, with its current key/cert) while the
        renewal is pending; finalize swaps in the new certificate
        only. The CSR is regenerated from the SAME private key --
        no new key is generated here, ever."""
        if cert["status"] != "active":
            return None
        latest = self._latest_issuance(cert["id"])
        if latest and latest["status"] in ("pending_dns", "validating"):
            return None
        last = _parse_dt(cert.get("last_renewal_attempt_at"))
        if last and (_now() - last) < timedelta(days=1):
            return None
        domains = json_list(cert["sans"])
        priv = _load_key(self._issuance_key_pem(cert))
        csr = build_csr(priv, domains)
        csr_der = csr.public_bytes(serialization.Encoding.DER)
        try:
            order = self.acme.create_order(domains, csr_der, bool(cert["staging"]))
        except Exception as exc:
            self.conn.execute(
                "UPDATE certs SET last_error=?, last_renewal_attempt_at=?, updated_at=? WHERE id=?",
                (str(exc), utcnow_iso(), utcnow_iso(), cert["id"]),
            )
            self.conn.commit()
            return None
        iss_id = new_uuid()
        self.conn.execute(
            "INSERT INTO issuances (id, cert_id, api_key_id, status, order_url, authz_urls, dns_challenges,"
            " key_type, staging, is_renewal, created_at) VALUES (?, ?, ?, 'pending_dns', ?, ?, ?, ?, ?, 1, ?)",
            (iss_id, cert["id"], api_key_id, order.order_url, json.dumps(order.authz_urls),
             json.dumps([c.__dict__ for c in order.challenges]), cert["key_type"], int(cert["staging"]), utcnow_iso()),
        )
        self.conn.execute(
            "UPDATE certs SET acme_order_url=?, last_renewal_attempt_at=?, updated_at=? WHERE id=?",
            (order.order_url, utcnow_iso(), utcnow_iso(), cert["id"]),
        )
        self.conn.commit()
        iss = self._latest_issuance(cert["id"])
        placed = False
        if self.dns.name != "manual":
            try:
                placed = self._place_txt(iss)
            except ApiError:
                placed = False
        return self._issuance_public(self._get_cert_or_none(cert["name"]), iss, placed=placed)

    def check_renewals(self) -> list[dict]:
        """Renewer loop body. In auto-DNS mode this is the whole
        autorenew: start renewals for certs past renew_after AND
        finalize them server-side (no API key, no client call), and
        retry finalize for a renewal left pending by an earlier
        failure or a restart. In manual mode it only starts the
        order -- a human still places the TXT and calls finalize.
        A pending non-renewal issuance (key rotation) is never
        auto-finalized. One cert failing never blocks the others;
        the failure is logged and recorded in certs.last_error.
        Returns one result per renewal started/finalized."""
        results = []
        rows = self.conn.execute("SELECT * FROM certs WHERE status='active'").fetchall()
        for row in rows:
            cert = row_to_dict(row)
            try:
                latest = self._latest_issuance(cert["id"])
                if latest and latest["status"] in ("pending_dns", "validating"):
                    if latest["is_renewal"] and self.dns.name != "manual":
                        results.append(self._finalize(cert, None)[1])
                    continue
                renew_after = _parse_dt(cert.get("renew_after"))
                if renew_after and _now() >= renew_after:
                    started = self.start_renewal(cert)
                    if not started:
                        continue
                    if self.dns.name == "manual":
                        results.append(started)
                    else:
                        fresh = self._get_cert_or_none(cert["name"])
                        results.append(self._finalize(fresh, None)[1])
            except Exception as exc:
                logger.exception("auto-renewal failed for cert %s", cert["name"])
                try:
                    self.conn.execute(
                        "UPDATE certs SET last_error=?, updated_at=? WHERE id=?",
                        (str(exc)[:500], utcnow_iso(), cert["id"]),
                    )
                    self.conn.commit()
                except Exception:
                    logger.exception("could not record auto-renewal error for %s", cert["name"])
        return results

    def health(self) -> dict:
        active = self.conn.execute("SELECT COUNT(*) FROM certs WHERE status='active'").fetchone()[0]
        rows = self.conn.execute("SELECT not_after FROM certs WHERE status='active'").fetchall()
        expiring = sum(1 for r in rows if (d := days_remaining(r["not_after"])) is not None and d <= 30)
        expiring7 = sum(1 for r in rows if (d := days_remaining(r["not_after"])) is not None and d <= 7)
        return {"ok": True, "db": "ok", "certs_active": active, "certs_expiring_30d": expiring, "certs_expiring_7d": expiring7}
