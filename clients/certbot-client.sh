#!/bin/bash
# certbot-client.sh -- pull / renew / request certs from a certbot-api
# server. The server owns the private keys; this script only ever
# downloads the current bundle and installs it locally.
#
# Config (environment, or a config file -- see below):
#   CERTBOT_API        e.g. https://1070-d.tail8977ff.ts.net:8443
#   CERTBOT_API_KEY    raw API key (or CERTBOT_API_KEY_FILE, 0600)
#   CERT_NAME          e.g. phishy-net-prod
#   CERT_DIR           where cert.pem / chain.pem / fullchain.pem /
#                      privkey.pem are written (default ./certs/<name>)
#   RELOAD_CMD         run after a changed pull, e.g. "systemctl reload nginx"
#
# Config file: $CERTBOT_CLIENT_CONF or ~/.config/certbot-client/config
#   (shell assignments, same names as above; key file preferred over
#   putting the raw key in the config).
#
# Usage:
#   certbot-client.sh check                  # is the local bundle current?
#   certbot-client.sh pull                   # download current bundle if changed
#   certbot-client.sh renew                  # check, pull + reload if changed
#   certbot-client.sh request <dom...> [--staging|--prod]
#                                            # new cert, then pull it
#   certbot-client.sh status                 # server-side status for the cert
#
# Renewal happens on the SERVER (auto, 30 days before expiry). A
# client's "renew" is just check + pull: it picks up the new cert
# when the server has issued it. Run `renew` from cron (daily is
# plenty); the API key only needs can_subscribe for check/pull.
# `request` needs can_request, and the key must allow the cert name
# and domains. The server never changes a cert's private key on
# renewal -- a pull after renewal gives the SAME privkey.pem with a
# new cert.pem / fullchain.pem.
set -euo pipefail

CONF="${CERTBOT_CLIENT_CONF:-$HOME/.config/certbot-client/config}"
[ -f "$CONF" ] && . "$CONF"

API="${CERTBOT_API:-}"
NAME="${CERT_NAME:-}"
DIR="${CERT_DIR:-./certs/${NAME}}"
KEY="${CERTBOT_API_KEY:-}"
KEY_FILE="${CERTBOT_API_KEY_FILE:-$HOME/.config/certbot-client/api-key}"
RELOAD_CMD="${RELOAD_CMD:-}"

usage() { sed -n '2,40p' "$0"; exit "${1:-0}"; }

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing dependency: $1"; }
need curl; need python3; need openssl

[ -n "$API" ] || die "CERTBOT_API not set"
[ -n "$NAME" ] || die "CERT_NAME not set"
# API keys and cert bundles must not travel over plain HTTP.
# Local test servers are the only exception, and only with the
# flag set explicitly.
case "$API" in
    http://*)
        [ "${CERTBOT_ALLOW_HTTP:-}" = "1" ] \
            || die "refusing plain http API URL: use https, or set CERTBOT_ALLOW_HTTP=1 for a local test server"
        ;;
esac
if [ -z "$KEY" ]; then
    [ -f "$KEY_FILE" ] || die "no API key: set CERTBOT_API_KEY or put it in $KEY_FILE (0600)"
    KEY=$(cat "$KEY_FILE")
fi

# api METHOD PATH [BODY] -> prints response body; sets HTTP_CODE.
api() {
    local method="$1" path="$2" body="${3:-}"
    local out code
    if [ -n "$body" ]; then
        out=$(curl -sS -w "\n%{http_code}" -X "$method" "$API$path" \
            -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -d "$body")
    else
        out=$(curl -sS -w "\n%{http_code}" -X "$method" "$API$path" \
            -H "Authorization: Bearer $KEY")
    fi
    code="${out##*$'\n'}"; out="${out%$'\n'*}"
    HTTP_CODE="$code"; API_BODY="$out"
    if [ "$code" -ge 400 ]; then
        # Error body is {"error": {"code": ..., "message": ...}}.
        BODY="$out" python3 -c "
import os, sys, json
try:
    d = json.loads(os.environ['BODY'])
    e = d.get('error') or {}
    print('server error:', e.get('code', d.get('detail', 'error')), '-', e.get('message', ''), file=sys.stderr)
except Exception:
    print('server error: HTTP', os.environ.get('HTTP_CODE', '?'), os.environ['BODY'], file=sys.stderr)
" || echo "$out" >&2
        return 1
    fi
}

# Local thumbprint (empty if no local cert yet).
local_thumbprint() {
    [ -f "$DIR/cert.pem" ] || { echo ""; return; }
    openssl x509 -in "$DIR/cert.pem" -noout -fingerprint -sha256 2>/dev/null \
        | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}

cmd_check() {
    local tp body
    tp=$(local_thumbprint)
    api POST "/v1/certs/$NAME/check" "{\"thumbprint_sha256\": \"$tp\"}" || exit 1
    echo "$API_BODY" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print('cert:', d['name'], '| status:', d['status'], '| current:', d['current'])
print('server thumbprint:', (d.get('thumbprint_sha256') or '')[:16], '| not_after:', d.get('not_after'), '| days left:', d.get('days_remaining'))
"
    [ "$(echo "$API_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin)['current'])")" = "True" ]
}

cmd_pull() {
    local tp code
    tp=$(local_thumbprint)
    mkdir -p "$DIR"
    # Pass the local thumbprint: server answers 304 when nothing changed.
    local out
    out=$(curl -sS -w "\n%{http_code}" "$API/v1/certs/$NAME?thumbprint=$tp" -H "Authorization: Bearer $KEY")
    code="${out##*$'\n'}"; out="${out%$'\n'*}"
    if [ "$code" = "304" ]; then echo "unchanged: local bundle is current"; return 0; fi
    [ "$code" = "200" ] || { echo "$out" >&2; die "pull failed (HTTP $code)"; }
    echo "$out" | DIR="$DIR" python3 -c "
import sys, json, os
d = json.load(sys.stdin)
dout = os.environ['DIR']
for field, fname, mode in [('private_key','privkey.pem',0o600),('certificate','cert.pem',0o644),('chain','chain.pem',0o644),('fullchain','fullchain.pem',0o644)]:
    p = os.path.join(dout, fname + '.tmp')
    with open(p, 'w') as f: f.write(d[field])
    os.chmod(p, mode)
    os.replace(p, os.path.join(dout, fname))
print('pulled', d['name'], 'thumbprint', d['thumbprint_sha256'][:16], 'not_after', d['not_after'])
"
    if [ -n "$RELOAD_CMD" ]; then echo "running reload: $RELOAD_CMD"; eval "$RELOAD_CMD"; fi
}

cmd_renew() {
    if cmd_check >/dev/null 2>&1; then echo "up to date: $NAME"; exit 0; fi
    echo "new cert available, pulling..."
    cmd_pull
}

cmd_status() {
    api GET "/v1/certs/$NAME/status" || exit 1
    echo "$API_BODY" | python3 -m json.tool
}

# Wait for the cert to become active, polling status.
wait_active() {
    local i st
    for i in $(seq 1 40); do
        sleep 15
        api GET "/v1/certs/$NAME/status" || return 1
        st=$(echo "$API_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin)['status'])" 2>/dev/null || echo "?")
        echo "status: $st"
        [ "$st" = "active" ] && return 0
        [ "$st" = "failed" ] && die "issuance failed -- check server status"
    done
    die "timed out waiting for the cert to become active"
}

cmd_request() {
    local staging=true domains_json=""
    local domains=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --staging) staging=true; shift ;;
            --prod) staging=false; shift ;;
            *) domains+=("$1"); shift ;;
        esac
    done
    [ "${#domains[@]}" -ge 1 ] || die "usage: $0 request <domain...> [--staging|--prod]"
    domains_json=$(python3 -c "import sys,json; print(json.dumps(sys.argv[1:]))" "${domains[@]}")
    api POST "/v1/certs" "{\"name\": \"$NAME\", \"domains\": $domains_json, \"staging\": $staging}" || exit 1
    local code="$HTTP_CODE"
    if [ "$code" = "200" ]; then echo "cert already exists (same SANs)"; cmd_pull; return; fi
    # 202: new order. Auto DNS? dns_placed tells us.
    local placed
    placed=$(echo "$API_BODY" | python3 -c "import sys,json; print(json.load(sys.stdin).get('dns_placed', False))")
    if [ "$placed" = "True" ]; then
        echo "DNS TXT placed automatically by the server; waiting for issuance..."
        wait_active
    else
        echo "Place these TXT records, then press Enter:"
        echo "$API_BODY" | python3 -c "
import sys, json
for c in json.load(sys.stdin).get('dns_challenges', []):
    print(' ', c['txt_name'], 'TXT', c['txt_value'])
"
        read -r -p "TXT records placed -- press Enter to finalize: " _
        api POST "/v1/certs/$NAME/finalize" "{}" || exit 1
        wait_active
    fi
    cmd_pull
}

cmd="${1:-}"; shift || true
case "$cmd" in
    check)   cmd_check ;;
    pull)    cmd_pull ;;
    renew)   cmd_renew ;;
    request) cmd_request "$@" ;;
    status)  cmd_status ;;
    *) usage 1 ;;
esac
