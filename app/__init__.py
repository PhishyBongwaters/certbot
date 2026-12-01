"""Certbot API: a small Let's Encrypt certificate service.

No domain, DNS provider, ACME email, or allowed suffix is hardcoded
anywhere in this package. Everything deployment-specific comes from
environment / config file (see .env.example, including the commented
NBCC example). See README.md for the NBCC portability notes.
"""
