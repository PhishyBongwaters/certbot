"""Key / CSR / certificate helpers. The service generates every
private key; clients never supply a CSR or a key (SPEC section 5).
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def generate_private_key(key_type: str = "ecdsa-p256"):
    if key_type == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    if key_type == "rsa-2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    raise ValueError(f"unsupported key_type: {key_type!r}")


def private_key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def build_csr(key, domains: list[str]):
    """CSR with the first domain as CN and all domains as SANs."""
    domains = sorted(set(domains))
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domains[0])]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]), critical=False)
    )
    return builder.sign(key, hashes.SHA256())


def write_private_key(path: Path, key) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_bytes(private_key_pem(key))
    path.chmod(0o600)


def load_private_key(path: Path):
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def parse_cert_pem(pem: bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem)


def thumbprint_sha256(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def cert_info(pem: bytes) -> dict:
    cert = parse_cert_pem(pem)
    sans = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = sorted(ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        sans = []
    return {
        "thumbprint_sha256": thumbprint_sha256(cert),
        "not_before": cert.not_valid_before_utc.isoformat().replace("+00:00", "Z"),
        "not_after": cert.not_valid_after_utc.isoformat().replace("+00:00", "Z"),
        "serial": format(cert.serial_number, "x"),
        "sans": sans,
    }


def days_remaining(not_after: str | None, now: datetime | None = None) -> int | None:
    if not not_after:
        return None
    now = now or datetime.now(timezone.utc)
    try:
        end = datetime.fromisoformat(not_after.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (end - now).days


def build_pfx(cert_pem: str, key_pem: str, chain_pem: str | None, password: str) -> bytes:
    """PKCS#12 bundle: leaf + key + chain, protected by `password`.

    Built server-side from the DB-stored PEMs; the client never
    converts anything. An empty chain (self-signed test certs) is
    fine -- the bundle is just leaf + key then.
    """
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    key = serialization.load_pem_private_key(key_pem.encode(), password=None)
    chain = []
    if chain_pem:
        for m in re.finditer(
            r"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\r\n]+?)-----END CERTIFICATE-----", chain_pem
        ):
            block = f"-----BEGIN CERTIFICATE-----{m.group(1)}-----END CERTIFICATE-----"
            chain.append(x509.load_pem_x509_certificate(block.encode()))
    try:
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except IndexError:
        cn = None
    return pkcs12.serialize_key_and_certificates(
        cn.encode() if cn else None,
        key,
        cert,
        chain or None,
        serialization.BestAvailableEncryption(password.encode()),
    )
