"""QuantumShield Security Intelligence FastAPI entrypoint."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import init_db
from app.routers import auth, domains, partners, scans

_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Enterprise Post-Quantum Cryptography (PQC) TLS Inspection & Readiness API "
            "powering QuantumShield Browser Guard."
        ),
        lifespan=lifespan,
    )

    # Allow Chrome extensions (chrome-extension://*) and local dev origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ],
        allow_origin_regex=r"^chrome-extension://[a-z]{32}$",
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Admin-Key"],
    )

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        if request.url.path.startswith("/api/v1/scans/tls") and request.method == "POST":
            client_ip = request.client.host if request.client else "unknown"
            now = time.monotonic()
            bucket = _rate_buckets[client_ip]
            while bucket and now - bucket[0] > 60.0:
                bucket.popleft()
            if len(bucket) >= settings.rate_limit_per_minute:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded. Please wait before scanning again."},
                )
            bucket.append(now)

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/health", tags=["Health"])
    def health() -> dict:
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.app_version,
            "pqc_probe_groups": [
                "X25519MLKEM768 (0x11EC)",
                "SecP256r1MLKEM768 (0x11EB)",
                "X25519Kyber768Draft00 (0x6399)",
            ],
        }

    app.include_router(auth.router)
    app.include_router(domains.router)
    app.include_router(scans.router)
    app.include_router(partners.router)
    app.include_router(partners.admin_ui_router)
    return app


app = create_app()
