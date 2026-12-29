"""QuantumShield Security Intelligence FastAPI entrypoint."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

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

    @app.api_route("/privacy", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
    def privacy_policy() -> str:
        return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>QuantumShield Browser Guard — Privacy Policy</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0b132b; color: #f1f5f9; margin: 0; padding: 36px 20px; line-height: 1.65; }
    .box { max-width: 780px; margin: 0 auto; background: #111c3a; border: 1px solid #243665; border-radius: 14px; padding: 28px 32px; }
    h1 { margin-top: 0; color: #38bdf8; font-size: 24px; }
    h2 { color: #e2e8f0; font-size: 16px; margin-top: 22px; }
    p, li { color: #cbd5e1; font-size: 14px; }
    code { background: #18264d; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }
  </style>
</head>
<body>
  <div class="box">
    <h1>QuantumShield Browser Guard — Privacy Policy</h1>
    <p><strong>Effective Date:</strong> December 2026</p>

    <h2>1. No Browsing History or Page Content Collection</h2>
    <p>QuantumShield Browser Guard does <strong>not</strong> collect, track, sell, or transmit your browsing history, page contents, cookies, or form inputs. Inspection of a website only occurs when you explicitly click the inspection button inside the extension popup.</p>

    <h2>2. What Data Is Sent When You Trigger a Scan</h2>
    <p>When you manually click <em>Run TLS &amp; PQC Inspection</em>, only the target hostname (e.g., <code>example.com</code>) is sent to the QuantumShield TLS inspection API to perform a live TLS 1.3 / Post-Quantum Cryptography (X25519MLKEM768) handshake and X.509 certificate check. Full URLs, query parameters, cookies, and page DOM contents are never transmitted.</p>

    <h2>3. Opt-In Local Security Header Observation</h2>
    <p>Optional observation of HTTP security headers (such as <code>Strict-Transport-Security</code> and <code>Content-Security-Policy</code>) is disabled by default and requires explicit user consent in Settings. When enabled, header summaries are stored strictly locally in your browser via <code>chrome.storage.local</code> and deleted automatically when the tab closes.</p>

    <h2>4. Bring Your Own AI API Key (BYOK)</h2>
    <p>If you configure an AI provider (Google Gemini, OpenAI, Anthropic, or a custom OpenAI-compatible endpoint) in Settings, your API key is stored locally in <code>chrome.storage.local</code> only. It is never transmitted to QuantumShield servers. AI requests are sent directly from your browser to your selected AI provider containing only the technical TLS/PQC scan summary of the site you chose to analyze.</p>

    <h2>5. Optional Organization Accounts &amp; Partner Applications</h2>
    <p>Creating an organization account or submitting a cybersecurity partner application is entirely optional. Data submitted via those forms (such as work email, organization name, authorized domains, or partner contact details) is used solely to provide the requested service and is never sold to third parties.</p>

    <h2>6. Data Deletion &amp; Contact</h2>
    <p>You can clear all locally stored scan history, settings, and API keys at any time from the extension or by uninstalling the extension. For privacy inquiries or account data deletion requests, please contact the QuantumShield administrator via the official repository at <a href="https://github.com/ibrahimbalta/QuantumShield" style="color:#38bdf8;">github.com/ibrahimbalta/QuantumShield</a>.</p>
  </div>
</body>
</html>"""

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
