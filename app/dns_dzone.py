"""D-Zone (CIRA) DNS provider -- STARTING POINT, UNVERIFIED.

Status (2026-12-01): CIRA confirms D-Zone has a REST API for zone and
record management, but NO public API reference could be found -- the
docs live in the D-Zone customer portal (CIRA Hub). The base URL, auth
scheme and record endpoints in the API block below are ASSUMED from
the standard REST+JSON shape DNS APIs use. They are WRONG until
corrected from the portal docs. Do NOT deploy DNS_PROVIDER=dzone
until the API block has been verified and scripts/dzone-probe.py
passes against the real API.

What IS real here (provider-independent, same patterns as DuckDNS):
- the DnsProvider interface (place / wait_for_txt / clear)
- zone derivation from the TXT name + DZONE_ZONE
- record-id tracking, so clear() deletes exactly what place() created
- wait_for_txt via public DoH (dns.google)
- the probe script exercises the same calls this provider makes

To finish this provider once you have portal access:
1. Put the token in DZONE_API_TOKEN and the base URL in
   DZONE_API_BASE (both from the portal docs; there is intentionally
   no default base URL, so a missing value fails fast).
2. Run: scripts/dzone-probe.py zones
3. Correct the API block below to match the real docs.
4. Run the probe's set-txt / clear-txt against a test name.
5. Run pytest tests/test_dzone.py, then a staging issuance.

D-Zone, unlike DuckDNS, holds multiple TXT values on one name, so a
wildcard and its bare domain in one cert is fine here.
"""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .dns import Challenge, DnsProvider

DOH_URL = "https://dns.google/resolve"

# --- API SURFACE (UNVERIFIED -- correct from the D-Zone portal docs) ---
# Auth: Bearer token in the Authorization header (assumed).
# Record calls (assumed REST+JSON):
#   list zones  GET    {base}/zones
#   list recs   GET    {base}/zones/{zone}/records?type=TXT&name={relative}
#   create      POST   {base}/zones/{zone}/records
#                      {"name": <relative>, "type": "TXT", "content": <value>, "ttl": 60}
#   delete      DELETE {base}/zones/{zone}/records/{id}
# The create response is assumed to carry the new record's id
# (under "id"); list responses are assumed to be a JSON list, or an
# object with a "records"/"data"/"items" list. Fix all of this first.


@dataclass
class _Record:
    record_id: str
    name: str
    value: str


class DZoneProvider(DnsProvider):
    """D-Zone via its REST API. Token, zone and base URL are supplied
    by the caller (from DZONE_API_TOKEN / DZONE_ZONE / DZONE_API_BASE
    env) and are never logged or returned."""

    name = "dzone"

    def __init__(self, token: str, zone: str, api_base: str,
                 http_request=None, doh_get=None):
        if not token:
            raise ValueError("DZONE_API_TOKEN is not configured; cannot use DNS_PROVIDER=dzone")
        if not zone:
            raise ValueError("DZONE_ZONE is not configured (e.g. nbcc.ca); cannot use DNS_PROVIDER=dzone")
        if not api_base:
            raise ValueError(
                "DZONE_API_BASE is not configured; cannot use DNS_PROVIDER=dzone. "
                "There is no default -- take the base URL from the D-Zone portal docs."
            )
        self._token = token
        self._zone = zone.strip().lower().rstrip(".")
        self._base = api_base.strip().rstrip("/")
        self._http_request = http_request or self._default_http_request
        self._doh_get = doh_get or self._default_doh_get
        self._placed: dict[str, _Record] = {}

    # -- HTTP ----------------------------------------------------------
    def _default_http_request(self, method: str, url: str, body: dict | None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self._token}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise RuntimeError(f"D-Zone API {method} {url} -> HTTP {exc.code}: {detail}")

    def _default_doh_get(self, url: str) -> str:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode()

    # -- helpers -------------------------------------------------------
    def _relative(self, txt_name: str) -> str:
        name = txt_name.strip().lower().rstrip(".")
        suffix = "." + self._zone
        if name == self._zone or not name.endswith(suffix):
            raise ValueError(f"TXT name {txt_name!r} is not under zone {self._zone!r}")
        return name[: -len(suffix)]

    def _records_payload(self, payload) -> list:
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict):
            for key in ("records", "data", "items", "results"):
                if isinstance(payload.get(key), list):
                    return payload[key]
        return []

    def _record_id(self, rec: dict) -> str:
        for key in ("id", "record_id", "recordId"):
            if rec.get(key) is not None:
                return str(rec[key])
        raise RuntimeError(f"D-Zone create response carried no record id: {str(rec)[:200]}")

    # -- probe helpers (also used by scripts/dzone-probe.py) -----------
    def list_zones(self):
        _, payload = self._http_request("GET", f"{self._base}/zones", None)
        return payload

    def list_txt(self, txt_name: str) -> list[_Record]:
        rel = self._relative(txt_name)
        _, payload = self._http_request(
            "GET",
            f"{self._base}/zones/{urllib.parse.quote(self._zone)}/records"
            f"?type=TXT&name={urllib.parse.quote(rel)}",
            None,
        )
        out = []
        for rec in self._records_payload(payload):
            content = str(rec.get("content") or rec.get("value") or rec.get("data") or "")
            out.append(_Record(record_id=self._record_id(rec),
                               name=str(rec.get("name") or rel), value=content))
        return out

    # -- DnsProvider interface -----------------------------------------
    def place(self, challenges: list[Challenge]) -> dict:
        for ch in challenges:
            rel = self._relative(ch.txt_name)
            _, payload = self._http_request(
                "POST",
                f"{self._base}/zones/{urllib.parse.quote(self._zone)}/records",
                {"name": rel, "type": "TXT", "content": ch.txt_value, "ttl": 60},
            )
            recs = self._records_payload(payload)
            rec = recs[0] if recs else (payload if isinstance(payload, dict) else {})
            self._placed[ch.txt_name] = _Record(
                record_id=self._record_id(rec), name=rel, value=ch.txt_value
            )
        return {"placed": True, "detail": f"{len(challenges)} TXT record(s) placed via D-Zone"}

    def wait_for_txt(self, txt_name: str, txt_value: str, timeout_seconds: int = 120) -> bool:
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            url = f"{DOH_URL}?name={urllib.parse.quote(txt_name)}&type=TXT"
            try:
                data = json.loads(self._doh_get(url))
                for ans in data.get("Answer", []):
                    if txt_value in ans.get("data", ""):
                        return True
            except Exception:
                pass
            time.sleep(5)
        return False

    def clear(self, challenges: list[Challenge]) -> None:
        for ch in challenges:
            rec = self._placed.pop(ch.txt_name, None)
            if rec is not None:
                try:
                    self._http_request(
                        "DELETE",
                        f"{self._base}/zones/{urllib.parse.quote(self._zone)}/records/{urllib.parse.quote(rec.record_id)}",
                        None,
                    )
                except Exception:
                    pass
                continue
            # No recorded id (e.g. after a restart): list and delete
            # TXT records matching this value, best-effort.
            try:
                for found in self.list_txt(ch.txt_name):
                    if found.value.strip('"') == ch.txt_value:
                        self._http_request(
                            "DELETE",
                            f"{self._base}/zones/{urllib.parse.quote(self._zone)}/records/{urllib.parse.quote(found.record_id)}",
                            None,
                        )
            except Exception:
                pass
