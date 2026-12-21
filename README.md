# Certbot API

A small Let's Encrypt certificate service. It is the only place
that creates and holds private keys for its certs. Clients hold
an API key, ask whether they need a new cert, and pull the
current bundle when they do. No UI, API only, SQLite backend.
DNS-01 only.

Key facts:

- A cert's private key is generated **once**, at first issuance,
  and reused on every renewal. Renewal regenerates the CSR from
  the same key; only the certificate changes. Key rotation is
  admin-only and explicit, never automatic.
- Keys and certs live **in the DB** (PEM text columns). There are
  no loose key/cert files. The DB file is 0600, WAL mode. A DB
  backup is a backup of every private key -- treat it as key
  material.
- Let's Encrypt only issues server certs: DNS SANs, `serverAuth`
  EKU. It will not issue client certs, IP SANs, custom OIDs, or
  subject fields. If you need those, you need a different CA,
  not this service.
- Staging is the default everywhere. Prod requires
  `ALLOW_PROD=true` **and** `"staging": false` on the request.

## Run the server

```bash
cp .env.example .env        # fill in ACME_EMAIL at minimum; chmod 600 .env
docker compose up --build -d
curl https://certs.phishy-net.duckdns.org:8443/v1/health
```

Or without Docker (local testing only -- see Reverse proxy):

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.main        # listens on 127.0.0.1:8443
```

Data lives in `data/` (override with `DATA_DIR`); on a host
with a cramped root disk, point it at a bigger volume.

## Reverse proxy

nginx is the only front door. The API container has no host
port mapping, so nothing reaches it except through nginx, over
TLS. nginx binds all interfaces (`PROXY_BIND_IP`, default
`0.0.0.0`) on `PROXY_PORT` (8443 on 1070-d, where the watcher
owns 443; 443 on a plain deployment), serving
`https://certs.phishy-net.duckdns.org:8443` with the service's
own prod wildcard cert. There is no Tailscale in this design:
the hostname is just DNS plus the cert, so the same setup works
on any network with a public IP and a DNS name. On 1070-d the
name happens to resolve to the Tailscale IP, because that is how
the host is reached from outside the LAN -- transport, not a
dependency.

The proxy's cert comes from the service itself:
`scripts/proxy-renew.sh` pulls it (cert name `phishy-net-prod`)
into the proxy-certs volume and reloads nginx when it changes.
Run it daily from cron; the first run also does the initial
pull. Before the first deploy, the cert must exist -- request
it through the API like any other cert, then pull it into the
proxy-certs directory before starting nginx, or nginx will not
start.

API keys and cert bundles never travel over plain HTTP. The
client scripts refuse `http://` API URLs unless
`CERTBOT_ALLOW_HTTP=1` is set explicitly, for a local test
server only.

## First admin key

```bash
.venv/bin/python -m app.admin_cli create-admin-key --label admin
# prints the raw key ONCE -- save it in a password manager /
# Secure Vault. It is never stored in the clear and cannot be
# retrieved again.
```

## Create a client key

```bash
curl -X POST https://certs.phishy-net.duckdns.org:8443/v1/admin/keys \
  -H "Authorization: Bearer <admin-key>" \
  -H 'Content-Type: application/json' -d '{
    "label": "web-01",
    "can_request": true,
    "can_subscribe": true,
    "allowed_domains": ["*.example.org"],
    "allowed_cert_names": ["web"]
  }'
# response includes "api_key" once -- save it the same way
```

Keys are `cbk_<random>`, SHA-256 hashed at rest. A key needs
`can_subscribe` for check/pull and `can_request` for creating
certs, and it must allow the cert name and every domain. The
server answers 404 for cert names a key is not allowed to see,
whether or not the cert exists -- so a wrong key looks like a
missing cert.

## Issue a cert

```bash
API=https://certs.phishy-net.duckdns.org:8443
KEY=<client-key>

# 1. Request. 202 returns the DNS challenges; 200 means a cert
#    with the same SANs already exists.
curl -X POST $API/v1/certs -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -d '{
    "name": "web", "domains": ["*.example.org"], "staging": true
  }'

# 2a. Manual DNS (default): place the returned TXT records
#     (_acme-challenge.<domain> TXT <value>), then:
curl -X POST $API/v1/certs/web/finalize -H "Authorization: Bearer $KEY" -d '{}'

# 2b. DuckDNS auto (DNS_PROVIDER=duckdns): the service places
#     the TXT itself and finalizes automatically. There is
#     nothing to do after the request.

# 3. Check status / pull the bundle.
curl $API/v1/certs/web/status -H "Authorization: Bearer $KEY"
curl $API/v1/certs/web -H "Authorization: Bearer $KEY"
```

The pull response is JSON with `certificate`, `chain`,
`fullchain`, `private_key`, `thumbprint_sha256`, `not_after`.
Pass `?thumbprint=<current>` to get a 304 when nothing
changed, instead of the bundle.

Same SANs + same staging under a different name is a 409, and
the same name in the other staging is also a 409. Staging and
prod are different CAs, so one SAN set can exist as a staging
cert and as a prod cert, under different names.

## API

All endpoints except `GET /v1/health` need
`Authorization: Bearer <key>`.

| Endpoint | What it does |
| --- | --- |
| `GET /v1/health` | `{"ok": true, ...}` plus cert counts. No auth. |
| `POST /v1/certs/{name}/check` | `{"thumbprint_sha256": ...}` in, `{"current": true/false, ...}` out. |
| `GET /v1/certs/{name}` | Pull the bundle. `?thumbprint=` for 304 support. |
| `GET /v1/certs/{name}/pfx` | Pull the PKCS#12 bundle (base64). Import password included only on the first pull. |
| `POST /v1/certs` | Request a cert. 202 + challenges, or 200 if it exists. Max 10 SANs. |
| `POST /v1/certs/{name}/finalize` | Finalize a pending order (manual DNS). No-op if already active. |
| `POST /v1/certs/{name}/retry` | New challenges for a stuck order. |
| `GET /v1/certs/{name}/status` | Status, thumbprint, expiry. |
| `GET /v1/certs` | Certs visible to the key. |
| `POST /v1/admin/keys` | Create a key (admin). |
| `GET /v1/admin/keys` | List keys (admin, no raw values). |
| `POST /v1/admin/keys/{id}/revoke` | Revoke a key (admin). |
| `POST /v1/admin/certs/{name}/rotate-key` | Stage a new private key; used on next renewal (admin). |
| `POST /v1/admin/certs/{name}/renew` | Force a renewal now (admin). |
| `POST /v1/admin/certs/{name}/revoke` | Revoke the cert at Let's Encrypt (admin). |
| `POST /v1/admin/certs/{name}/reset-pfx-password` | New PFX import password; next PFX pull provides it once (admin). |
| `GET /v1/admin/audit` | Audit log (admin). |

## Clients

`clients/certbot-client.sh` (Linux: curl + python3 + openssl)
and `clients/certbot-client.ps1` (Windows: native
`Invoke-RestMethod`) wrap the same four operations: `check`
(is the local bundle current?), `pull` (download if changed,
privkey 0600, atomic replace), `renew` (check, pull + reload
only if changed), `request` (new cert, then pull it).
`request` prints the TXT records and waits for Enter in manual
mode; in DuckDNS auto mode it just waits for issuance.

Config by environment or a config file
(`~/.config/certbot-client/config`, same variable names). The
API key lives in a file (`~/.config/certbot-client/api-key` on
Linux, `$env:USERPROFILE\.config\certbot-client\api-key` on
Windows), never on the command line. `RELOAD_CMD` runs after a
changed pull.

Linux:

```bash
export CERTBOT_API=https://certs.phishy-net.duckdns.org:8443
export CERT_NAME=web
export CERT_DIR=/etc/certbot-client/web
export RELOAD_CMD="systemctl reload nginx"
./certbot-client.sh renew        # daily cron
./certbot-client.sh request '*.example.org' --prod
```

Windows:

```powershell
$env:CERTBOT_API = 'https://certs.phishy-net.duckdns.org:8443'
$env:CERT_NAME   = 'web'
$env:CERT_DIR    = 'C:\certs\web'
$env:RELOAD_CMD  = 'Restart-Service nginx'
.\certbot-client.ps1 renew                  # daily Task Scheduler
.\certbot-client.ps1 request '*.example.org' -Prod
```

The PowerShell client was tested live on a Windows host: check +
pull of a prod cert through the proxy, thumbprint verified.

### PFX export (Windows only)

`pull -Pfx` and `renew -Pfx` also pull `<name>.pfx`. The
**server** converts the stored cert to PKCS#12 and generates the
import password once per cert; the client never converts anything
and never sets the password. On the first PFX pull the API returns
the password and the client saves it to
`<name>.pfx-password` next to the certs; later pulls return the
bundle without the password. If that file is lost, an admin resets
it (`POST /v1/admin/certs/<name>/reset-pfx-password`) and the next
pull provides the new password once. Import the file with that
password wherever the cert is used (IIS, the certificate store,
another machine).

## Renewal

A loop runs every 6 hours (and on startup). A cert renews when
`now >= not_after - RENEW_DAYS_BEFORE` (default 30). Renewal
is a new ACME order for the same SANs with the **same private
key**. The cert stays active and pullable while a renewal is
pending; finalize swaps in only the new certificate. In auto-DNS
mode the loop finalizes the renewal itself -- no client call is
needed -- and retries a pending renewal on later passes. A failed
renewal leaves the old cert in place, is logged, and is recorded
in the cert's `last_error`. In manual mode a renewal goes to
`pending_dns` until
someone places the new TXT and calls finalize; in DuckDNS auto
mode the service places it.

## DNS modes

**Manual (default, `DNS_PROVIDER=manual`).** The API always
returns the TXT records in the request response, for the
operator to copy. Nothing is placed automatically.

**DuckDNS auto (`DNS_PROVIDER=duckdns`).** The service also
sets the TXT itself via the DuckDNS update API, waits for it
to appear on DuckDNS DNS, then finalizes automatically. If
`DNS_PROVIDER=duckdns` is set without a token, the service
fails fast at startup -- it never silently falls back to
manual. One TXT record per DuckDNS subdomain: a request with
both `*.x.duckdns.org` and `x.duckdns.org` is rejected with
422. Request the wildcard only.

**D-Zone (CIRA) (`DNS_PROVIDER=dzone`) -- starting point, UNVERIFIED.**
`app/dns_dzone.py` implements the same interface, but no public
D-Zone API reference exists: the base URL, auth and record
endpoints there are assumed until corrected from the D-Zone
portal docs. Do not deploy it until `scripts/dzone-probe.py`
passes against the real API. Unlike DuckDNS, D-Zone holds
multiple TXT values on one name, so wildcard + bare in one
cert is fine.

Adding a provider means implementing `place` / `wait_for_txt`
/ `clear` behind `app/dns.py` and setting `DNS_PROVIDER` to
its name -- no core code change.

## Backup & restore

`scripts/backup-db.sh` makes an encrypted backup of the DB:

```bash
30 3 * * * /home/phishy/certbot-api/scripts/backup-db.sh >> /mnt/hdd/certbot-api/backup/backup.log 2>&1
```

It takes an online SQLite backup (no downtime), encrypts it
with AES-256-CBC using a passphrase file (0600, generated on
first run -- back that file up somewhere safe, without it the
backups are unreadable), verifies every backup by decrypting
it and running `integrity_check`, and keeps the last 7. The
backups live on the same host: they protect against deletion
or corruption, not disk loss.

Restore (stop the service first):

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -in certbot-<ts>.db.enc \
  -out certbot.db -pass file:/home/phishy/certbot-api/.backup-passphrase
python3 -c "import sqlite3; print(sqlite3.connect('certbot.db').execute('PRAGMA integrity_check').fetchone())"
# replace data/certbot.db (keep 0600), start the service
```

## Configuration

All config is `.env` (or environment). Nothing is hardcoded
to a domain, a DNS provider, or an email.

| Variable | Default | What it does |
| --- | --- | --- |
| `ACME_EMAIL` | (required) | Let's Encrypt account email. |
| `ACME_STAGING_URL` / `ACME_PROD_URL` | LE defaults | ACME directory URLs. |
| `ALLOW_PROD` | `false` | Prod issuance needs this **and** `"staging": false`. |
| `DATA_DIR` | `data` | Where the DB lives. |
| `DB_PATH` | `$DATA_DIR/certbot.db` | DB file path. |
| `RENEW_DAYS_BEFORE` | `30` | Renew when this many days are left. |
| `DOMAIN_GATE_ENABLED` | `false` | Global domain allowlist. Off means per-key lists are the only restriction -- turn it on with a real suffix before production use. |
| `DOMAIN_ALLOWED_SUFFIXES` | | Comma-separated suffixes for the gate, e.g. `.nbcc.ca`. |
| `DNS_PROVIDER` | `manual` | `manual`, `duckdns`, or `dzone` (dzone is an unverified start -- see DNS modes). |
| `DUCKDNS_TOKEN` | | DuckDNS token. Authorises every subdomain on that DuckDNS account. |
| `DZONE_API_TOKEN` / `DZONE_ZONE` / `DZONE_API_BASE` | | D-Zone API token, zone (e.g. `nbcc.ca`), and API base URL from the portal docs. No default base URL -- it must be set explicitly. |
| `HOST` / `PORT` | `127.0.0.1` / `8443` | Listen address inside the container. The API has no host port mapping -- nginx is the front door. |
| `PROXY_BIND_IP` | `0.0.0.0` | Host IP nginx binds. |
| `PROXY_PORT` | `8443` | Host port nginx listens on (443 on a plain deployment). |
| `MAX_PULLS_PER_HOUR` | `60` | Per-key pull rate limit. |

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
```

Tests use a fake ACME client that returns real self-signed
certs for the requested SANs. No test hits Let's Encrypt,
DuckDNS, or a live host.
