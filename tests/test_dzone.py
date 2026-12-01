"""Tests for the D-Zone provider skeleton. The HTTP layer is mocked,
so these test the FLOW (place / wait / clear, zone derivation, fail
fast) against the ASSUMED API contract in app/dns_dzone.py -- they do
not prove the real D-Zone API looks like that. When the portal docs
arrive and the API block changes, update the fake here to match.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.dns import Challenge, get_dns_provider  # noqa: E402
from app.dns_dzone import DZoneProvider  # noqa: E402


class FakeDZoneHttp:
    """In-memory D-Zone: records keyed by id, in the assumed shape."""

    def __init__(self):
        self.calls = []
        self.records = {}
        self._next = 1

    def __call__(self, method, url, body):
        self.calls.append((method, url, body))
        if method == "GET" and url.endswith("/zones"):
            return 200, [{"name": "nbcc.ca"}]
        if method == "GET" and "/records" in url:
            recs = [dict(r) for r in self.records.values()
                    if r["type"] == "TXT" and r["name"] in url]
            return 200, {"records": recs}
        if method == "POST" and url.endswith("/records"):
            rid = str(self._next)
            self._next += 1
            rec = {"id": rid, "name": body["name"], "type": "TXT",
                   "content": body["content"], "ttl": body.get("ttl", 60)}
            self.records[rid] = rec
            return 201, {"id": rid}
        if method == "DELETE":
            rid = url.rsplit("/", 1)[-1]
            self.records.pop(rid, None)
            return 204, {}
        raise AssertionError(f"unexpected call: {method} {url}")


def _doh_with(value):
    def _doh(url):
        return json.dumps({"Answer": [{"data": f'"{value}"'}]})
    return _doh


def _provider(http=None):
    return DZoneProvider("tok", "nbcc.ca", "https://api.example.invalid",
                         http_request=http or FakeDZoneHttp(),
                         doh_get=_doh_with("fake-txt"))


def _ch(domain="example.nbcc.ca", value="fake-txt"):
    return Challenge(domain=domain, txt_name=f"_acme-challenge.{domain}",
                     txt_value=value)


def test_place_wait_clear_round_trip():
    http = FakeDZoneHttp()
    prov = _provider(http)
    assert prov.place([_ch()])["placed"] is True
    assert len(http.records) == 1
    assert prov.wait_for_txt("_acme-challenge.example.nbcc.ca", "fake-txt")
    prov.clear([_ch()])
    assert http.records == {}
    # Multi-value: wildcard + bare share one TXT name and D-Zone
    # holds both (unlike DuckDNS).
    prov.place([_ch("example.nbcc.ca", "v1"), _ch("*.example.nbcc.ca", "v2")])
    assert len(http.records) == 2


def test_fail_fast_without_token_zone_or_base():
    with pytest.raises(ValueError, match="DZONE_API_TOKEN"):
        DZoneProvider("", "nbcc.ca", "https://api.example.invalid")
    with pytest.raises(ValueError, match="DZONE_ZONE"):
        DZoneProvider("tok", "", "https://api.example.invalid")
    with pytest.raises(ValueError, match="DZONE_API_BASE"):
        DZoneProvider("tok", "nbcc.ca", "")
    with pytest.raises(ValueError, match="DZONE_API_TOKEN"):
        get_dns_provider("dzone")


def test_txt_name_outside_zone_rejected():
    prov = _provider()
    with pytest.raises(ValueError, match="not under zone"):
        prov.place([_ch("example.other.ca")])


def test_clear_without_recorded_id_lists_and_deletes():
    http = FakeDZoneHttp()
    prov = _provider(http)
    # Place via a second provider instance (as if after a restart),
    # then clear with a fresh instance that has no recorded ids.
    prov.place([_ch()])
    fresh = _provider(http)
    fresh.clear([_ch()])
    assert http.records == {}
