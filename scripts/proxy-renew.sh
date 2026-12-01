#!/bin/bash
# Daily renewal for the reverse proxy's own cert.
# Pulls the proxy cert (phishy-net-prod wildcard) via the client script; on a
# changed pull the client runs RELOAD_CMD, which reloads nginx.
# Run from cron (daily is plenty -- renewal happens server-side):
#
#   15 3 * * * /home/phishy/certbot-api/scripts/proxy-renew.sh >> /mnt/hdd/certbot-api/backup/proxy-renew.log 2>&1
#
# All paths are overridable by environment for other deployments.
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-/home/phishy/certbot-api/docker-compose.yml}"
CLIENT="${CLIENT:-/home/phishy/certbot-api/clients/certbot-client.sh}"

export CERTBOT_API="${CERTBOT_API:-https://certs.phishy-net.duckdns.org:8443}"
export CERT_NAME="${CERT_NAME:-phishy-net-prod}"
export CERT_DIR="${CERT_DIR:-/mnt/hdd/certbot-api/proxy-certs}"
export CERTBOT_API_KEY_FILE="${CERTBOT_API_KEY_FILE:-/home/phishy/certbot-api/.prod-client-key}"
export RELOAD_CMD="docker compose -f $COMPOSE_FILE exec -T nginx nginx -s reload || true"

exec "$CLIENT" renew
