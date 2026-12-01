#!/usr/bin/env python3
"""Probe the D-Zone (CIRA) API. Run this FIRST once you have portal
access, before ever setting DNS_PROVIDER=dzone: it exercises the same
calls app/dns_dzone.py makes, so fixing the probe fixes the provider.

    DZONE_API_TOKEN=<token> DZONE_ZONE=nbcc.ca DZONE_API_BASE=<url> \\
        python3 scripts/dzone-probe.py zones
    python3 scripts/dzone-probe.py set-txt _acme-challenge.test.nbcc.ca <value>
    python3 scripts/dzone-probe.py get-txt _acme-challenge.test.nbcc.ca
    python3 scripts/dzone-probe.py clear-txt _acme-challenge.test.nbcc.ca

The token comes from the environment only -- never a command-line
argument, never a file, never printed. The API surface in
app/dns_dzone.py is UNVERIFIED (no public reference exists); the
first failure here tells you exactly which call to correct.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.dns_dzone import DZoneProvider  # noqa: E402


def _provider() -> DZoneProvider:
    token = os.environ.get("DZONE_API_TOKEN", "")
    zone = os.environ.get("DZONE_ZONE", "")
    base = os.environ.get("DZONE_API_BASE", "")
    missing = [n for n, v in (("DZONE_API_TOKEN", token), ("DZONE_ZONE", zone),
                              ("DZONE_API_BASE", base)) if not v]
    if missing:
        print(f"missing env: {', '.join(missing)} (token from the D-Zone portal; "
              "base URL from the portal docs -- there is no default)", file=sys.stderr)
        raise SystemExit(2)
    return DZoneProvider(token, zone, base)


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("zones", "get-txt", "set-txt", "clear-txt"):
        print(__doc__.split("\n\n")[0], file=sys.stderr)
        print("usage: zones | get-txt <fqdn> | set-txt <fqdn> <value> | clear-txt <fqdn>",
              file=sys.stderr)
        return 2
    prov = _provider()
    cmd = argv[0]
    try:
        if cmd == "zones":
            print(prov.list_zones())
            return 0
        if cmd == "get-txt":
            for rec in prov.list_txt(argv[1]):
                print(f"{rec.name} TXT {rec.value!r} (id={rec.record_id})")
            return 0
        if cmd == "set-txt":
            from app.dns import Challenge

            ch = Challenge(domain=argv[1].removeprefix("_acme-challenge."),
                           txt_name=argv[1], txt_value=argv[2])
            print(prov.place([ch]))
            print("waiting for TXT on public DNS (DoH)...")
            print("visible:" if prov.wait_for_txt(argv[1], argv[2], timeout_seconds=120) else "NOT visible after 120s")
            return 0
        if cmd == "clear-txt":
            from app.dns import Challenge

            recs = prov.list_txt(argv[1])
            if not recs:
                print("no TXT records found for", argv[1])
                return 0
            for rec in recs:
                ch = Challenge(domain=argv[1].removeprefix("_acme-challenge."),
                               txt_name=argv[1], txt_value=rec.value.strip('"'))
                prov.clear([ch])
                print(f"deleted id={rec.record_id} value={rec.value!r}")
            return 0
    except Exception as exc:  # probe: print the failure plainly
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
