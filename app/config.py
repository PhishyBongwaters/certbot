"""Configuration. Every deployment-specific value comes from the
environment (loaded from .env when present). Nothing here names a
domain, a DNS provider, or an ACME account email: those are inputs.

NBCC portability: to move this service to NBCC, change only
.env / config values (see .env.example, commented NBCC block):
ACME_EMAIL, DOMAIN_GATE_ENABLED + DOMAIN_ALLOWED_SUFFIXES,
DNS_PROVIDER (+ that provider's credentials), ALLOW_PROD,
and the domain(s) requested through the API. No code change.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except ValueError:
        return default


def _list(name: str) -> list[str]:
    raw = os.environ.get(name, "")
    return [s.strip().lower() for s in raw.split(",") if s.strip()]


@dataclass
class Settings:
    # ACME. Directory URLs are the public Let's Encrypt endpoints;
    # they are overridable and carry no deployment-specific domain.
    acme_email: str = ""
    acme_staging_url: str = "https://acme-staging-v02.api.letsencrypt.org/directory"
    acme_prod_url: str = "https://acme-v02.api.letsencrypt.org/directory"
    allow_prod: bool = False
    # Storage.
    data_dir: Path = Path("data")
    db_path: Path | None = None
    # Renewal.
    renew_days_before: int = 30
    renew_interval_seconds: int = 6 * 3600
    # Domain gate (global). Off by default for the home-lab POC.
    # When on, every requested domain must end with one of the suffixes.
    domain_gate_enabled: bool = False
    domain_allowed_suffixes: list[str] = field(default_factory=list)
    max_sans_per_cert: int = 10
    # DNS provider selection. "manual" is the default: the API returns
    # TXT values and the caller places them. Other providers are
    # selected by name only; their credentials come from their own
    # env vars (see app/dns.py) and are never handled by the core.
    dns_provider: str = "manual"
    # DuckDNS token. Only read when DNS_PROVIDER=duckdns. Supplied
    # by the operator in .env (0600) on the host; never logged,
    # never returned in any API response. Token provisioning is
    # out of scope for this service.
    duckdns_token: str = ""
    # D-Zone (CIRA) credentials. Only read when DNS_PROVIDER=dzone.
    # UNVERIFIED (2026-12-01): no public API reference exists; the
    # endpoint shape in app/dns_dzone.py is assumed until corrected
    # from the D-Zone portal docs. DZONE_API_BASE has no default on
    # purpose -- the operator must set it from those docs.
    dzone_token: str = ""
    dzone_zone: str = ""
    dzone_api_base: str = ""
    # API server.
    host: str = "127.0.0.1"
    port: int = 8443
    # Pull rate limit: max pulls per cert per key per hour.
    max_pulls_per_hour: int = 10
    # Failed-auth rate limit: max failed auth attempts per IP per 10 min.
    max_failed_auth_per_ip: int = 10
    # Cert-request rate limit: max new cert requests per key per hour.
    max_cert_requests_per_hour: int = 10

    def __post_init__(self) -> None:
        if self.db_path is None:
            self.db_path = self.data_dir / "certbot.db"

    @property
    def db_file(self) -> Path:
        return self.db_path  # type: ignore[return-value]


def load_settings(env_file: str | None = None) -> Settings:
    """Load .env (if present) into os.environ, then build Settings.

    Only keys already documented in .env.example are read; unknown
    keys are ignored.
    """
    candidates = []
    if env_file:
        candidates.append(Path(env_file))
    candidates.append(Path(".env"))
    for path in candidates:
        if path.is_file():
            for line in path.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
            break
    return Settings(
        acme_email=os.environ.get("ACME_EMAIL", ""),
        acme_staging_url=os.environ.get(
            "ACME_STAGING_URL", "https://acme-staging-v02.api.letsencrypt.org/directory"
        ),
        acme_prod_url=os.environ.get(
            "ACME_PROD_URL", "https://acme-v02.api.letsencrypt.org/directory"
        ),
        allow_prod=_bool("ALLOW_PROD", False),
        data_dir=Path(os.environ.get("DATA_DIR", "data")),
        db_path=Path(os.environ["DB_PATH"]) if os.environ.get("DB_PATH") else None,
        renew_days_before=_int("RENEW_DAYS_BEFORE", 30),
        renew_interval_seconds=_int("RENEW_INTERVAL_SECONDS", 6 * 3600),
        domain_gate_enabled=_bool("DOMAIN_GATE_ENABLED", False),
        domain_allowed_suffixes=_list("DOMAIN_ALLOWED_SUFFIXES"),
        max_sans_per_cert=_int("MAX_SANS_PER_CERT", 10),
        dns_provider=os.environ.get("DNS_PROVIDER", "manual").strip().lower(),
        duckdns_token=os.environ.get("DUCKDNS_TOKEN", ""),
        dzone_token=os.environ.get("DZONE_API_TOKEN", ""),
        dzone_zone=os.environ.get("DZONE_ZONE", ""),
        dzone_api_base=os.environ.get("DZONE_API_BASE", ""),
        host=os.environ.get("HOST", "127.0.0.1"),
        port=_int("PORT", 8443),
        max_pulls_per_hour=_int("MAX_PULLS_PER_HOUR", 10),
        max_failed_auth_per_ip=_int("MAX_FAILED_AUTH_PER_IP", 10),
        max_cert_requests_per_hour=_int("MAX_CERT_REQUESTS_PER_HOUR", 10),
    )
