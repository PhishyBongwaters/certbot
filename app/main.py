"""FastAPI entrypoint. Thin HTTP wrapper over app.service.CertService.

Startup fail-fast: if DNS_PROVIDER=duckdns is selected without a
DUCKDNS_TOKEN, the app refuses to start with a clear error -- it
never silently falls back to manual.
"""
from __future__ import annotations

import asyncio
import logging
import sqlite3
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, Request, Response
from fastapi.responses import JSONResponse

from .acme_client import RealAcmeClient
from .config import Settings, load_settings
from .db import connect
from .dns import get_dns_provider
from .service import ApiError, CertService

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None, service: CertService | None = None) -> FastAPI:
    settings = settings or load_settings()
    if service is None:
        # Fail fast on a misconfigured DNS provider (duckdns, no token).
        dns = get_dns_provider(
            settings.dns_provider, settings.duckdns_token,
            dzone_token=settings.dzone_token, dzone_zone=settings.dzone_zone,
            dzone_api_base=settings.dzone_api_base,
        )
        conn = connect(settings.db_file)
        acme = RealAcmeClient(settings.data_dir, settings.acme_email, settings.acme_staging_url, settings.acme_prod_url)
        service = CertService(settings, conn, acme, dns)
    else:
        conn = service.conn

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(_renewer_loop(service))
        yield
        task.cancel()

    app = FastAPI(title="certbot-api", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.service = service

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status, content={"error": {"code": exc.code, "message": exc.message}})

    def _svc() -> CertService:
        return app.state.service

    def _auth(authorization: str | None = Header(default=None), request: Request = None) -> dict:
        raw = None
        if authorization and authorization.lower().startswith("bearer "):
            raw = authorization[7:].strip()
        ip = _ip(request)
        return _svc().authenticate(raw, ip)

    def _ip(request: Request) -> str | None:
        # nginx sets X-Real-IP to the real client; request.client.host is
        # always the Docker gateway (172.22.0.1). Only X-Real-IP is trusted:
        # nginx overwrites it from $remote_addr, so it cannot be spoofed
        # through the proxy. X-Forwarded-For is NOT used (client values
        # survive in it).
        real = request.headers.get("x-real-ip")
        if real:
            return real.strip()
        return request.client.host if request.client else None

    @app.get("/v1/health")
    def health():
        return _svc().health()

    @app.post("/v1/certs/{name}/check")
    def check(name: str, body: dict, request: Request, key: dict = Depends(_auth)):
        return _svc().check_cert(key, name, body.get("thumbprint_sha256"), body.get("not_after"))

    @app.get("/v1/certs/{name}")
    def pull(name: str, request: Request, thumbprint: str | None = None, key: dict = Depends(_auth)):
        status, data = _svc().pull_cert(key, name, thumbprint, _ip(request))
        if status == 304:
            return Response(status_code=304)
        return data

    @app.get("/v1/certs/{name}/pfx")
    def pull_pfx(name: str, request: Request, key: dict = Depends(_auth)):
        return _svc().pull_pfx(key, name, _ip(request))

    @app.post("/v1/certs")
    def request_cert(body: dict, request: Request, key: dict = Depends(_auth)):
        status, data = _svc().request_cert(
            key, body.get("name", ""), body.get("domains") or [],
            key_type=body.get("key_type", "ecdsa-p256"),
            staging=body.get("staging", True),
            source_ip=_ip(request),
            auto_finalize=body.get("auto_finalize"),
        )
        return JSONResponse(status_code=status, content=data)

    @app.post("/v1/certs/{name}/finalize")
    def finalize(name: str, request: Request, key: dict = Depends(_auth)):
        status, data = _svc().finalize_cert(key, name, _ip(request))
        return JSONResponse(status_code=status, content=data)

    @app.post("/v1/certs/{name}/retry")
    def retry(name: str, request: Request, key: dict = Depends(_auth)):
        status, data = _svc().retry_cert(key, name, _ip(request))
        return JSONResponse(status_code=status, content=data)

    @app.get("/v1/certs/{name}/status")
    def status(name: str, key: dict = Depends(_auth)):
        return _svc().cert_status(key, name)

    @app.get("/v1/certs")
    def list_certs(key: dict = Depends(_auth)):
        return {"certs": _svc().list_certs(key)}

    @app.post("/v1/admin/keys")
    def create_key(body: dict, request: Request, key: dict = Depends(_auth)):
        pub, raw = _svc().create_api_key(
            key, body.get("label", ""), bool(body.get("can_request", False)),
            bool(body.get("can_subscribe", True)), body.get("allowed_domains") or [],
            body.get("allowed_cert_names") or [], body.get("expires_at"), _ip(request),
        )
        return JSONResponse(status_code=201, content={**pub, "api_key": raw})

    @app.get("/v1/admin/keys")
    def list_keys(key: dict = Depends(_auth)):
        return {"keys": _svc().list_api_keys(key)}

    @app.post("/v1/admin/keys/{key_id}/revoke")
    def revoke_key(key_id: str, request: Request, key: dict = Depends(_auth)):
        return _svc().revoke_api_key(key, key_id, _ip(request))

    @app.post("/v1/admin/certs/{name}/revoke")
    def revoke_cert(name: str, request: Request, key: dict = Depends(_auth)):
        return _svc().revoke_cert(key, name, _ip(request))

    @app.post("/v1/admin/certs/{name}/renew")
    def renew_cert(name: str, request: Request, key: dict = Depends(_auth)):
        cert = _svc()._get_cert_for_key(key, name)
        result = _svc().start_renewal(cert)
        if result is None:
            return JSONResponse(status_code=409, content={"error": {"code": "renewal_not_started", "message": "renewal already pending or attempted in the last day"}})
        return JSONResponse(status_code=202, content=result)

    @app.post("/v1/admin/certs/{name}/rotate-key")
    def rotate_key(name: str, request: Request, key: dict = Depends(_auth)):
        status, data = _svc().rotate_key(key, name, _ip(request))
        return JSONResponse(status_code=status, content=data)

    @app.post("/v1/admin/certs/{name}/reset-pfx-password")
    def reset_pfx_password(name: str, request: Request, key: dict = Depends(_auth)):
        return _svc().reset_pfx_password(key, name, _ip(request))

    @app.get("/v1/admin/audit")
    def audit(limit: int = 100, since: str | None = None, key: dict = Depends(_auth)):
        return {"audit": _svc().audit_log(key, limit=limit, since=since)}

    return app


async def _renewer_loop(service: CertService) -> None:
    while True:
        try:
            service.check_renewals()
        except Exception:
            logger.exception("renewer loop iteration failed")
        await asyncio.sleep(service.settings.renew_interval_seconds)


def main() -> None:
    import uvicorn

    settings = load_settings()
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
