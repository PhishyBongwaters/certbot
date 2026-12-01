"""ACME client behind a small interface, so tests can mock it and
the service never talks to Let's Encrypt directly.

Real client: Python `acme` + `josepy`, DNS-01 only. It registers
its OWN ACME account (staging first) on first run, stored under
DATA_DIR/acme-account/<staging|prod>/private_key.json (0600).
It never parses or reuses certbot CLI account files.

Order state (order URL, authz URLs, challenges) is returned to the
caller, which persists it in SQLite so an order survives a restart.
Re-fetching an order by URL after a restart is done with a
POST-as-GET to the order URL, rebuilding the OrderResource with
the CSR re-derived from the stored private key.

Verified against acme 4.0.0 in this repo's venv:
- ClientV2.new_order(csr_pem: bytes) -> OrderResource
- DNS01.validation(account_key) -> TXT value (str)
- answer_challenge(ChallengeBody, response)
- poll_authorizations(order, deadline) / finalize_order(order, deadline)
- account key is ClientNetwork.key; EC keys need alg ES256.
"""
from __future__ import annotations

import datetime
import json
from dataclasses import dataclass, field
from pathlib import Path

from .dns import Challenge


@dataclass
class OrderState:
    order_url: str
    authz_urls: list[str] = field(default_factory=list)
    challenges: list[Challenge] = field(default_factory=list)


@dataclass
class IssuedCert:
    certificate_pem: bytes
    chain_pem: bytes
    fullchain_pem: bytes


class AcmeClient:
    """Interface. RealAcmeClient implements it; tests use a fake."""

    def create_order(self, domains: list[str], csr_der: bytes, staging: bool) -> OrderState:
        raise NotImplementedError

    def finalize_order(self, order_url: str, csr_der: bytes, staging: bool) -> IssuedCert:
        raise NotImplementedError

    def revoke_cert(self, cert_pem: bytes, staging: bool) -> None:
        raise NotImplementedError


def _csr_pem_from_der(csr_der: bytes) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    csr = x509.load_der_x509_csr(csr_der)
    return csr.public_bytes(serialization.Encoding.PEM)


class RealAcmeClient(AcmeClient):
    def __init__(self, data_dir: Path, email: str, staging_url: str, prod_url: str):
        self.data_dir = Path(data_dir)
        self.email = email
        self.staging_url = staging_url
        self.prod_url = prod_url
        self._clients: dict[bool, object] = {}
        self._account_keys: dict[bool, object] = {}

    def _directory(self, staging: bool) -> str:
        return self.staging_url if staging else self.prod_url

    def _account_dir(self, staging: bool) -> Path:
        return self.data_dir / "acme-account" / ("staging" if staging else "prod")

    def _load_or_create_account_key(self, staging: bool):
        import josepy as jose

        if staging in self._account_keys:
            return self._account_keys[staging]
        d = self._account_dir(staging)
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
        key_file = d / "private_key.json"
        if key_file.exists():
            # josepy 2.x: from_json wants a dict, to_json returns a dict.
            key = jose.JWKEC.from_json(json.loads(key_file.read_text()))
        else:
            # josepy 2.x has no JWKEC.generate(); build the EC key
            # with cryptography and wrap it. Found by a live staging
            # test on 2026-12-01 (mocked tests never hit this path).
            from cryptography.hazmat.primitives.asymmetric import ec

            key = jose.JWKEC(key=ec.generate_private_key(ec.SECP256R1()))
            key_file.write_text(json.dumps(key.to_json()))
            key_file.chmod(0o600)
        self._account_keys[staging] = key
        return key

    def _client(self, staging: bool):
        from acme import client as acme_client
        from acme import errors, messages
        import josepy as jose

        if staging in self._clients:
            return self._clients[staging]
        if not self.email:
            raise ValueError("ACME_EMAIL is not configured; cannot register a Let's Encrypt account")
        key = self._load_or_create_account_key(staging)
        alg = jose.ES256 if isinstance(key, jose.JWKEC) else jose.RS256
        net = acme_client.ClientNetwork(key, alg=alg)
        directory = acme_client.ClientV2.get_directory(self._directory(staging), net)
        cl = acme_client.ClientV2(directory, net)
        try:
            cl.new_account(
                messages.NewRegistration.from_data(email=self.email, terms_of_service_agreed=True)
            )
        except errors.ConflictError:
            # Account already exists for this key; fetch it.
            # RegistrationResource() with no body is broken in
            # acme 4.x: _get_v2_account calls regr.body.update(...)
            # and body is None. Pass an empty Registration body.
            # Found live on 1070-d 2026-12-01: the first issuance
            # (fresh account) worked, but every later order in a
            # new process hit ConflictError -> "'NoneType' object
            # has no attribute 'update'", which blocked renewal.
            # If the fetch itself fails, ignore it: the account
            # exists server-side and later calls only need the key.
            try:
                cl.query_registration(
                    messages.RegistrationResource(body=messages.Registration())
                )
            except Exception:
                pass
        self._clients[staging] = cl
        return cl

    def create_order(self, domains: list[str], csr_der: bytes, staging: bool) -> OrderState:
        from acme import challenges

        cl = self._client(staging)
        order = cl.new_order(_csr_pem_from_der(csr_der))
        out: list[Challenge] = []
        authz_urls: list[str] = []
        for authz in order.authorizations:
            authz_urls.append(authz.uri)
            for chall in authz.body.challenges:
                if isinstance(chall.chall, challenges.DNS01):
                    txt_value = chall.chall.validation(cl.net.key)
                    domain = authz.body.identifier.value
                    out.append(
                        Challenge(
                            domain=domain,
                            txt_name=f"_acme-challenge.{domain}",
                            txt_value=str(txt_value),
                        )
                    )
        return OrderState(order_url=order.uri, authz_urls=authz_urls, challenges=out)

    def _fetch_order(self, cl, order_url: str, csr_der: bytes):
        from acme import messages

        resp = cl._post_as_get(order_url)
        body = messages.Order.from_json(resp.json())
        authzs = [cl._authzr_from_response(cl._post_as_get(url), uri=url) for url in body.authorizations]
        return messages.OrderResource(
            body=body, uri=order_url, authorizations=authzs, csr_pem=_csr_pem_from_der(csr_der)
        )

    def finalize_order(self, order_url: str, csr_der: bytes, staging: bool) -> IssuedCert:
        from acme import challenges

        cl = self._client(staging)
        order = self._fetch_order(cl, order_url, csr_der)
        for authz in order.authorizations:
            for chall in authz.body.challenges:
                if isinstance(chall.chall, challenges.DNS01):
                    cl.answer_challenge(chall, chall.chall.response(cl.net.key))
        deadline = datetime.datetime.now() + datetime.timedelta(seconds=300)
        order = cl.poll_authorizations(order, deadline)
        finalized = cl.finalize_order(order, deadline)
        fullchain = finalized.fullchain_pem.encode()
        leaf, sep, chain = fullchain.partition(b"-----END CERTIFICATE-----\n")
        cert_pem = leaf + sep
        return IssuedCert(certificate_pem=cert_pem, chain_pem=chain, fullchain_pem=fullchain)

    def revoke_cert(self, cert_pem: bytes, staging: bool) -> None:
        from cryptography import x509

        cl = self._client(staging)
        cert = x509.load_pem_x509_certificate(cert_pem)
        cl.revoke(cert, 0)
