"""DNS provider interface.

Phase 1 has two modes, selected by config DNS_PROVIDER:
- "manual" (default): the provider places nothing. The API always
  returns the TXT record(s) (txt_name + txt_value) in its response
  and the caller places them by hand, then calls finalize.
- "duckdns": the provider sets the TXT record itself via the
  DuckDNS update API, waits for it to appear on DuckDNS
  authoritative DNS, and the service can then finalize. TXT values
  are still returned in API responses (for audit/debugging) but are
  never logged and are cleared from the DB after issuance.

The core ACME/service code only ever talks to the DnsProvider
interface below. It never handles a provider token itself: the
DuckDNS provider reads its own token from DUCKDNS_TOKEN. The
DuckDNS implementation is only imported when selected (lazy
import in get_dns_provider), so "manual" deployments never load
any DuckDNS code.

Adding a provider in Phase 2: implement DnsProvider (name,
place, wait_for_txt, clear), register it in PROVIDERS, and set
DNS_PROVIDER to its name. No core code change. Do not guess a
provider for NBCC: none is implemented here beyond manual and
DuckDNS, and NBCC's provider is unknown.

DuckDNS limits, enforced here and in request validation:
- One TXT record per subdomain. A wildcard and its bare domain
  share one _acme-challenge name and need two TXT values at once,
  which DuckDNS cannot hold. Requests containing both
  *.x.duckdns.org and x.duckdns.org are rejected with 422 when
  the provider is duckdns. Wildcard-only works.
"""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

DUCKDNS_UPDATE_URL = "https://www.duckdns.org/update"
DUCKDNS_DOH_URL = "https://dns.google/resolve"


@dataclass
class Challenge:
    domain: str
    txt_name: str
    txt_value: str


class DnsProvider:
    name: str = "manual"

    def place(self, challenges: list[Challenge]) -> dict:
        """Place TXT records. Returns {"placed": bool, "detail": str}."""
        raise NotImplementedError

    def wait_for_txt(self, txt_name: str, txt_value: str, timeout_seconds: int = 120) -> bool:
        raise NotImplementedError

    def clear(self, challenges: list[Challenge]) -> None:
        return None


class ManualDnsProvider(DnsProvider):
    """Phase 1 default. Places nothing; the caller places TXT by hand."""

    name = "manual"

    def place(self, challenges: list[Challenge]) -> dict:
        return {"placed": False, "detail": "manual: place TXT records by hand, then call finalize"}

    def wait_for_txt(self, txt_name: str, txt_value: str, timeout_seconds: int = 120) -> bool:
        return False


def _duckdns_subdomain(domain: str) -> str:
    """*.example.duckdns.org -> example ; example.duckdns.org -> example."""
    d = domain.lower()
    if d.startswith("*."):
        d = d[2:]
    if d.endswith(".duckdns.org"):
        d = d[: -len(".duckdns.org")]
    return d


class DuckDnsProvider(DnsProvider):
    """DuckDNS via its update API. Token is supplied by the caller
    (from DUCKDNS_TOKEN env) and is never logged or returned."""

    name = "duckdns"

    def __init__(self, token: str, http_get=None):
        if not token:
            raise ValueError("DUCKDNS_TOKEN is not configured; cannot use DNS_PROVIDER=duckdns")
        self._token = token
        self._http_get = http_get or self._default_http_get

    def _default_http_get(self, url: str) -> str:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode().strip()

    def place(self, challenges: list[Challenge]) -> dict:
        # One TXT per subdomain: duplicate txt_names with different
        # values cannot both be placed.
        seen: dict[str, str] = {}
        for ch in challenges:
            if ch.txt_name in seen and seen[ch.txt_name] != ch.txt_value:
                raise ValueError(
                    f"DuckDNS holds one TXT record per subdomain; cannot place two "
                    f"different values for {ch.txt_name} (wildcard+bare is not supported)"
                )
            seen[ch.txt_name] = ch.txt_value
        for ch in challenges:
            subdomain = _duckdns_subdomain(ch.domain)
            if not subdomain or "." in subdomain:
                raise ValueError(f"domain {ch.domain!r} is not a DuckDNS subdomain")
            url = (
                f"{DUCKDNS_UPDATE_URL}?domains={urllib.parse.quote(subdomain)}"
                f"&token={urllib.parse.quote(self._token)}"
                f"&txt={urllib.parse.quote(ch.txt_value)}"
            )
            answer = self._http_get(url)
            if answer != "OK":
                raise RuntimeError(f"DuckDNS update for {subdomain} returned {answer!r}")
        return {"placed": True, "detail": "TXT placed via DuckDNS"}

    def wait_for_txt(self, txt_name: str, txt_value: str, timeout_seconds: int = 120) -> bool:
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            url = (
                f"{DUCKDNS_DOH_URL}?name={urllib.parse.quote(txt_name)}&type=TXT"
            )
            try:
                body = self._http_get(url)
                data = json.loads(body)
                for ans in data.get("Answer", []):
                    if txt_value in ans.get("data", ""):
                        return True
            except Exception:
                pass
            time.sleep(5)
        return False

    def clear(self, challenges: list[Challenge]) -> None:
        for ch in challenges:
            subdomain = _duckdns_subdomain(ch.domain)
            url = (
                f"{DUCKDNS_UPDATE_URL}?domains={urllib.parse.quote(subdomain)}"
                f"&token={urllib.parse.quote(self._token)}&txt="
            )
            try:
                self._http_get(url)
            except Exception:
                pass


def get_dns_provider(name: str, duckdns_token: str = "", http_get=None,
                     dzone_token: str = "", dzone_zone: str = "",
                     dzone_api_base: str = "", dzone_http_request=None) -> DnsProvider:
    """Build the selected provider. DuckDNS/D-Zone code is only
    imported / constructed when selected; manual is the default.

    Fail fast when a provider is selected without its credentials:
    do not silently fall back to manual.
    """
    name = (name or "manual").strip().lower()
    if name == "manual":
        return ManualDnsProvider()
    if name == "duckdns":
        if not duckdns_token:
            raise ValueError(
                "DNS_PROVIDER=duckdns but DUCKDNS_TOKEN is not configured. "
                "Set DUCKDNS_TOKEN in .env (0600) or set DNS_PROVIDER=manual."
            )
        return DuckDnsProvider(duckdns_token, http_get=http_get)
    if name == "dzone":
        # Lazy import: dzone is unverified scaffolding (see
        # app/dns_dzone.py); manual/duckdns never load it.
        from .dns_dzone import DZoneProvider

        return DZoneProvider(dzone_token, dzone_zone, dzone_api_base,
                             http_request=dzone_http_request)
    raise ValueError(f"unknown DNS_PROVIDER: {name!r} (supported: manual, duckdns, dzone)")


def validate_domains_for_provider(domains: list[str], provider_name: str) -> str | None:
    """Return an error message, or None if the domains are OK for
    this provider. DuckDNS: wildcard+bare for the same base is a 422."""
    if provider_name == "duckdns":
        bases = set()
        wildcards = set()
        for d in domains:
            if d.startswith("*."):
                wildcards.add(d[2:])
            else:
                bases.add(d)
        clash = wildcards & bases
        if clash:
            return (
                "DuckDNS holds one TXT record per subdomain, so a request "
                f"cannot contain both a wildcard and its bare domain: {sorted(clash)[0]}. "
                "Request the wildcard only."
            )
    return None
