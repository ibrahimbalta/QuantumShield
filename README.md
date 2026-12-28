# QuantumShield Browser Guard & TLS/PQC Inspection Engine

Enterprise Post-Quantum Cryptography (PQC) readiness & TLS security inspection Chrome extension (Manifest V3) backed by a real FastAPI + RFC 8446 TLS 1.3 PQC inspection engine.

## Architecture

```
+--------------------------------------------+       HTTPS / REST (JWT)       +--------------------------------------------+
|   QuantumShield Browser Guard (Chrome MV3) | -----------------------------> |   QuantumShield Backend API (FastAPI)      |
|   - React + TypeScript + Tailwind CSS      |                                |   - Auth & Multi-tenant Org Isolation      |
|   - TR / EN / DE (default: Turkish)        | <----------------------------- |   - SSRF & DNS-Rebinding Guard             |
|   - Dark Navy & White Themes               |   Verified TLS/PQC JSON Report |   - RFC 8446 TLS 1.3 PQC Key-Share Probe   |
|   - Provenance Badges:                     |                                |     (X25519MLKEM768, SecP256r1MLKEM768,    |
|     Observed / Backend Verified /          |                                |      X25519Kyber768Draft00, x25519, ...)   |
|     Inferred / Unknown                     |                                |   - X.509 Certificate & Signature Analysis |
|   - Privacy-first explicit consent         |                                |   - 0-100 Transparent Readiness Scoring    |
+--------------------------------------------+                                |   - Authorized Domains & Domain Alerts     |
                                                                              +--------------------------------------------+
```

## Quick Start

### 1. Start the Backend TLS & PQC Inspection Service

```powershell
cd c:\Users\A\Desktop\KOLAYWEBCİ\QuantumShield
.\start-backend.ps1
```

Or manually:

```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```

API docs (Swagger UI): `http://127.0.0.1:8000/docs`
Health check: `http://127.0.0.1:8000/health`

### 2. Load the Chrome Extension in Google Chrome

The production extension bundle is already compiled in `extension/dist/`.

1. Open Google Chrome and navigate to `chrome://extensions/`
2. Enable **Developer mode** (Geliştirici modu) in the top-right corner
3. Click **Load unpacked** (Paketlenmemiş öğe yükle)
4. Select the folder:
   `c:\Users\A\Desktop\KOLAYWEBCİ\QuantumShield\extension\dist`
5. Pin **QuantumShield Browser Guard** to your toolbar and click its icon on any HTTPS website (e.g. `https://cloudflare.com` to see live `X25519MLKEM768` hybrid PQC detection).

### 3. Rebuild Extension After Changes

```powershell
cd extension
npm run build
```

## Running Automated Tests

Backend (25 tests — SSRF guard, RFC 8446 PQC probe, readiness scoring, auth & tenant isolation):

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

Extension (Vitest + TypeScript check):

```powershell
cd extension
npm test
npm run typecheck
```

## Security, Privacy & Technical Limitations

- **No Fabricated Data**: Chrome extension APIs cannot read raw TLS handshake `key_share` groups. All TLS/PQC handshake details are measured live by the backend service and tagged with explicit provenance (`Observed`, `Backend Verified`, `Inferred`, `Unknown`).
- **KEX vs. Authentication**: Hybrid PQC key establishment (`X25519MLKEM768`, NIST FIPS 203) is explicitly distinguished from quantum-resistant certificate digital signatures (NIST FIPS 204 `ML-DSA` / FIPS 205 `SLH-DSA`).
- **Privacy First**: The extension never collects browsing history or page contents without explicit user consent. HTTP security header observation (`HSTS`, `CSP`) is opt-in via Settings, and backend scans only execute when explicitly triggered by the user.
- **SSRF Protection**: The backend blocks private IP ranges, loopback, link-local, `.local`/`.internal`, and cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`).
- **Readiness Score Disclaimer**: The 0–100 score reflects externally observable TLS/PQC posture only and is not a certified security guarantee or formal compliance attestation.
