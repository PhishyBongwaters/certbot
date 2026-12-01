# Certbot API

A small Let's Encrypt certificate service. It is the only place
that creates and holds private keys for its certs. Clients hold
an API key, ask whether they need a new cert, and pull the
current bundle when they do. No UI, API only, SQLite backend.
DNS-01 only, manual by default, DuckDNS auto as an opt-in.

## CORRECTION (Rob, 2026-12-01 -- overrides the original spec)

1. **Keys do not change.** A cert's private key is generated
   once at first issuance and reused on every renewal. Renewal
   regenerates the CSR from the same key + same SANs; only the
   certificate changes. Clients pulling after a renewal get the
   **same** `private_key` as before, with a new certificate /
   fullchain and a new thumbprint. Check/pull compare the
   **cert** thumbprint, not the key. Key rotation is admin-only
   and explicit (`POST /v1/admin/certs/{name}/rotate-key`), never
   automatic, never on renewal.
2. **Keys and certs live in the DB.** Private key + certificate
   + chain + fullchain are stored as TEXT (PEM) columns in the
   `certs` table. The DB is the owner and source of truth. No
   loose key/cert files are written to disk. The DB file is
   0600, WAL mode.

## Backup -- read this first

The DB file (`data/certbot.db`) **contains private keys**. A
backup of it is a backup of every private key the service holds.
Treat it as key material: encrypted/offline backup, or no
off-host backup at all. If the DB is lost with no backup, the
keys are lost too -- certs can be reissued (cheap, 90 days),
but the **key** would be lost with the DB, so the backup
decision matters more than it did when keys were files. Do not
put an unencrypted DB backup anywhere shared.

`scripts/backup-db.sh` is the shipped answer: online SQLite
backup (WAL-consistent, no downtime), AES-256-CBC encrypted
with a passphrase file (0600, generated on first run -- back
that file up somewhere safe, without it the backups are
unreadable), verified by decrypting and running
`integrity_check` on every run, last 7 kept, on-host only
(protects against deletion/corruption, NOT disk loss). Daily
via cron on the host:

```bash
30 3 * * * /home/phishy/certbot-api/backup-db.sh >> /mnt/hdd/certbot-api/backup/backup.log 2>&1
```

Restore: decrypt, check, swap in while the service is stopped:

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -in certbot-<ts>.db.enc \
  -out certbot.db -pass file:/home/phishy/certbot-api/.backup-passphrase
python3 -c "import sqlite3; print(sqlite3.connect('certbot.db').execute('PRAGMA integrity_check').fetchone())"
# stop the service, replace data/certbot.db (keep 0600), start it
```

## Clients

`clients/certbot-client.sh` (Linux, needs curl + python3 +
openssl) and `clients/certbot-client.ps1` (Windows, native
`Invoke-RestMethod`, no extra deps) do the same four things:
`check` (is the local bundle current?), `pull` (download the
current bundle if changed, privkey 0600, atomic replace),
`renew` (check, pull + reload only if changed), `request`
(new cert, then pull it). Renewal itself happens on the
server, 30 days before expiry -- a client's `renew` is just
check + pull, and it is safe to run daily from cron / Task
Scheduler. Config by environment or a config file
(`~/.config/certbot-client/config`, same variable names);
the API key lives in a 0600 file, never on the command line.

```bash
export CERTBOT_API=https://1070-d.tail8977ff.ts.net:8443
export CERT_NAME=phishy-net-prod
export CERT_DIR=/etc/certbot-client/phishy-net-prod
export RELOAD_CMD="systemctl reload nginx"
./certbot-client.sh renew        # daily cron
./certbot-client.sh request '*.phishy-net.duckdns.org' --prod
```

The bash client was tested live end-to-end against a local
staging server (manual DNS, real LE staging): request ->
TXT -> finalize -> active -> pull, then check current, pull
304 unchanged, renew up-to-date. The PowerShell client is
the same flow, syntax-reviewed but not executed (no Windows
host here) -- test it on a real client before relying on it.

## Run locally

```bash
cp .env.example .env        # fill in ACME_EMAIL at minimum; chmod 600 .env
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.main
# listens on 127.0.0.1:8443 by default
```

Or with Docker (data volume on 1070-d should be
`/mnt/hdd/certbot-api/data`, not the root disk):

```bash
docker compose up --build -d
```

## First admin key

The bootstrap CLI creates the first admin key directly in the
DB (local only, one-time). All later keys go through the admin
API with that key.

```bash
.venv/bin/python -m app.admin_cli create-admin-key --label admin
# prints the raw key ONCE -- save it in a password manager /
# Secure Vault. It cannot be retrieved again.
```

Then create a client key:

```bash
curl -X POST http://127.0.0.1:8443/v1/admin/keys \
  -H "Authorization: Bearer <ADMIN_KEY>" \
  -H 'Content-Type: application/json' \
  -d '{"label":"client1","can_request":true,
       "allowed_domains":["*.phishy-net.duckdns.org"],
       "allowed_cert_names":["phishy-net"]}'
# response includes "api_key" once -- save it the same way
```

## API (all except /v1/health need `Authorization: Bearer cbk_...`)

| Endpoint | What it does |
|---|---|
| `GET /v1/health` | No auth. Counts of active / expiring certs. |
| `POST /v1/certs/{name}/check` | `{thumbprint_sha256}` -> `{exists, current, thumbprint_sha256, not_after, days_remaining, sans}`. `current:true` means do nothing. Unauthorised names get 404 whether or not they exist. |
| `GET /v1/certs/{name}` | Pull the bundle (`certificate`, `chain`, `fullchain`, `private_key` as PEM). `?thumbprint=<current>` returns 304. Max 10 pulls/cert/key/hour; use `check` to poll. |
| `POST /v1/certs` | Request a cert: `{"name","domains","key_type":"ecdsa-p256","staging":true}`. Returns 202 + `dns_challenges` (`txt_name` + `txt_value` per domain). Duplicate SAN set returns the existing cert (200); same name + different SANs is 409. |
| `POST /v1/certs/{name}/finalize` | Tell LE to validate (after TXT is placed) and issue. Returns the active cert. |
| `POST /v1/certs/{name}/retry` | New ACME order / new TXT values for a pending cert. |
| `GET /v1/certs/{name}/status` | Status, thumbprint, expiry, renew date. No key material. |
| `GET /v1/certs` | Certs this key may access (no keys). |
| `POST /v1/admin/keys` | Create a key (raw key in the response, once). |
| `GET /v1/admin/keys` | List keys (prefixes only, never hashes or raw keys). |
| `POST /v1/admin/keys/{id}/revoke` | Instant revoke. |
| `POST /v1/admin/certs/{name}/revoke` | Revoke at LE + mark revoked. |
| `POST /v1/admin/certs/{name}/renew` | Force a renewal attempt (still once/day per cert). |
| `POST /v1/admin/certs/{name}/rotate-key` | Admin-only, explicit key rotation. Stages a new key, starts a fresh issuance; the live cert keeps serving the old key until finalize swaps it in. |
| `GET /v1/admin/audit` | Audit log (never contains TXT values, keys, or key bytes). |

## DNS modes

### Manual (default, `DNS_PROVIDER=manual`)

1. `POST /v1/certs` returns `dns_challenges`.
2. Place each TXT record by hand (`txt_name` / `txt_value`).
3. `POST /v1/certs/{name}/finalize`.

TXT values are always returned in request/finalize responses,
even in auto mode. They are never logged, and are cleared from
the DB when issuance completes.

### Auto -- DuckDNS (`DNS_PROVIDER=duckdns`)

1. Put the DuckDNS token in `.env` as `DUCKDNS_TOKEN=...`
   (file must be 0600). Token provisioning is the operator's
   job: create the subdomain at duckdns.org, copy the token
   from the top of the account page, put it in `.env`, restart.
   The token authorises **every** subdomain on that DuckDNS
   account.
2. The service sets the TXT itself via
   `GET https://www.duckdns.org/update?domains=<subdomain>&token=<token>&txt=<value>`
   (answer `OK`/`KO`), waits for it to appear on DuckDNS DNS,
   then finalizes automatically in the request (or on a later
   `finalize` call if the order was created earlier).
3. If `DNS_PROVIDER=duckdns` is set without a token, the service
   **fails fast at startup** with a clear error. It never
   silently falls back to manual.

DuckDNS limits, enforced in code: one TXT record per subdomain.
A request containing both `*.x.duckdns.org` and `x.duckdns.org`
is rejected with 422 when the provider is duckdns. Request the
wildcard only.

The DNS code lives behind `app/dns.py` (`DnsProvider` with
`place` / `wait_for_txt` / `clear`). Manual and DuckDNS are
implementations of it; DuckDNS code is only imported when
selected. Adding a provider in Phase 2 means implementing that
interface and setting `DNS_PROVIDER` to its name -- no core
code change.

## Renewal

A loop in the service runs every 6 hours (and on startup).
A cert renews when `now >= not_after - RENEW_DAYS_BEFORE`
(default 30). Renewal is a new ACME order for the same SANs,
**same private key**, DNS-01 again. The cert stays active and
pullable while renewal is pending; finalize swaps in only the
new certificate. A failed renewal leaves the old cert in place
and retries at most once a day. In manual mode a renewal goes
to `pending_dns` until someone places the new TXT and calls
finalize; in DuckDNS auto mode the TXT is placed by the service.

## Portability to NBCC -- what changes

Nothing in the code is hardcoded to a domain, a DNS provider,
or an email. To move this service to NBCC, change only `.env`
(and restart). See the commented NBCC block in `.env.example`
(`nbcc.ca` there is a placeholder suffix only, not a claim
about NBCC DNS):

- `ACME_EMAIL` -- the NBCC contact email
- `DOMAIN_GATE_ENABLED=true` + `DOMAIN_ALLOWED_SUFFIXES=.nbcc.ca`
- `DNS_PROVIDER` -- whatever NBCC uses. Only `manual` and
  `duckdns` are implemented. NBCC's provider is unknown; do
  **not** assume Azure DNS / Cloudflare / Namecheap. If NBCC
  uses another provider, implement it behind `app/dns.py`
  first (Phase 2), then set the name + its credential in `.env`.
- `ALLOW_PROD=true` -- only after a staging issuance succeeds
  for the same SAN set
- `DATA_DIR` -- where the DB lives on the NBCC host

Staging is the default everywhere. Prod requires
`ALLOW_PROD=true` **and** `"staging": false` on the request.

## Tests

```bash
.venv/bin/python -m pytest tests/ -q
```

Tests use a fake ACME client that returns real self-signed
certs for the requested SANs. No test hits Let's Encrypt,
DuckDNS, or 1070-d.

## What was NOT tested live

- Real staging issuance through this API (the parent runs
  this on 1070-d after the build is verified).
- Real renewal through this API.
- Real DuckDNS placement against a live token (the provider
  code is tested with a stubbed HTTP layer; the live token
  flow was verified separately by the parent with the
  DuckDNS connector, not through this service).
- Docker build/run (Dockerfile + compose are provided but
  were not built in this environment).
