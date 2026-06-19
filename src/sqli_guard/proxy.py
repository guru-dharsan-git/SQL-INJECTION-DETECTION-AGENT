from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import AsyncIterator
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from .audit import AuditLogger
from .config import GuardConfig
from .detector import SQLiDetector
from .middleware import SQLiMiddleware

HOP_BY_HOP_HEADERS = {
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
}


def create_proxy_app(
    upstream_url: str | None = None,
    config: GuardConfig | None = None,
    timeout_seconds: float | None = None,
) -> FastAPI:
    config = config or GuardConfig.from_env()
    upstream = (upstream_url or os.getenv("UPSTREAM_URL", "")).rstrip("/")
    if not upstream:
        raise RuntimeError("UPSTREAM_URL is required")
    parsed_upstream = urlsplit(upstream)
    if parsed_upstream.scheme not in {"http", "https"} or not parsed_upstream.netloc:
        raise ValueError("UPSTREAM_URL must be an absolute http(s) URL")

    timeout = timeout_seconds or float(os.getenv("PROXY_TIMEOUT_SECONDS", "30"))
    detector = SQLiDetector(config)
    audit_logger = AuditLogger(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.proxy_client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
        )
        yield
        await app.state.proxy_client.aclose()

    app = FastAPI(
        title="SQLi Guard Proxy",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(
        SQLiMiddleware,
        config=config,
        detector=detector,
        audit_logger=audit_logger,
    )

    @app.get("/_sqli_guard/health")
    async def health() -> dict[str, object]:
        return {
            "status": "ok",
            "mode": config.mode,
            "upstream": upstream,
            "corpus": {
                "files": detector.corpus.stats.files,
                "signatures": detector.corpus.stats.signatures,
                "commit": detector.corpus.stats.source_commit,
            },
        }

    @app.api_route(
        "/{proxy_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
    )
    async def proxy(
        request: Request, proxy_path: str
    ) -> Response:
        raw_path = request.scope.get("raw_path", request.url.path.encode("ascii"))
        encoded_path = raw_path.decode("ascii", errors="surrogateescape")
        target = f"{upstream}{encoded_path}"
        if request.url.query:
            target = f"{target}?{request.url.query}"

        outgoing_headers = [
            (name, value)
            for name, value in request.headers.raw
            if name.lower() not in HOP_BY_HOP_HEADERS
            and name.lower() not in {b"host", b"content-length"}
        ]
        client_ip = request.client.host if request.client else ""
        if client_ip:
            existing = request.headers.get("x-forwarded-for")
            forwarded_for = f"{existing}, {client_ip}" if existing else client_ip
            outgoing_headers.append((b"x-forwarded-for", forwarded_for.encode("latin-1")))
        outgoing_headers.append(
            (b"x-forwarded-proto", request.url.scheme.encode("ascii"))
        )

        body = await request.body()
        proxy_request = request.app.state.proxy_client.build_request(
            request.method,
            target,
            headers=outgoing_headers,
            content=body,
        )
        try:
            upstream_response = await request.app.state.proxy_client.send(
                proxy_request, stream=True
            )
        except httpx.RequestError:
            return JSONResponse(
                {"detail": "Upstream backend is unavailable."},
                status_code=502,
                headers={"cache-control": "no-store"},
            )
        response = StreamingResponse(
            upstream_response.aiter_raw(),
            status_code=upstream_response.status_code,
            background=BackgroundTask(upstream_response.aclose),
        )
        response.raw_headers = [
            (name, value)
            for name, value in upstream_response.headers.raw
            if name.lower() not in HOP_BY_HOP_HEADERS
        ]
        return response

    return app
