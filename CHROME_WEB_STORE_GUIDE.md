# Chrome Web Store Submission Guide — QuantumShield Browser Guard v1.2.0

Use the ready-to-paste fields below when submitting to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).

---

## 1. Package & Assets

- **Upload ZIP:** `c:\Users\A\Desktop\KOLAYWEBCİ\QuantumShield\QuantumShield-Browser-Guard-v1.2.0-ChromeWebStore.zip`
- **Store Icon (128x128):** `c:\Users\A\Desktop\KOLAYWEBCİ\QuantumShield\extension\public\icons\icon128.png`
- **Screenshots:** Upload 2–5 screenshots (`1280x800` or `640x400`) showing:
  1. Dark Navy popup inspecting an HTTPS site with PQC (`X25519MLKEM768`) & Readiness Score
  2. Soft Light Gray theme with Score Band Explanation
  3. AI Security Advisor tab (BYOK)
  4. Full-screen Batch TLS & PQC Scanner (`options.html`)

---

## 2. Store Listing Details

- **Name:** `QuantumShield Browser Guard`
- **Category:** `Developer Tools` (or `Privacy & Security` / `Productivity`)
- **Language:** `Turkish` (primary) + `English`, `German`
- **Short Summary (max 132 chars — EN):**
  `Inspect HTTPS websites for TLS 1.3, Post-Quantum Cryptography (X25519MLKEM768), X.509 certificates, and CBOM readiness.`
- **Short Summary (TR):**
  `Web sitelerinin TLS 1.3, Kuantum Sonrası Kriptografi (X25519MLKEM768), X.509 sertifika ve CBOM hazırlığını denetleyin.`

- **Detailed Description (EN):**
```text
QuantumShield Browser Guard is an enterprise-grade Post-Quantum Cryptography (PQC) and TLS security inspector built for security engineers, IT teams, and privacy-conscious users.

KEY FEATURES:
• Live TLS 1.3 & Hybrid PQC Detection: Verifies whether a website supports NIST FIPS 203 hybrid post-quantum key establishment (X25519MLKEM768, SecP256r1MLKEM768, X25519Kyber768Draft00) via a dedicated RFC 8446 TLS 1.3 inspection engine.
• Clear Key Exchange vs. Authentication Distinction: Transparently separates hybrid PQC key establishment from classical X.509 certificate digital signatures (RSA/ECDSA).
• X.509 Certificate, Legacy TLS & DNS CAA Checks: Inspects certificate issuer, expiration countdown, key size, signature algorithm, deprecated TLS 1.0/1.1 acceptance, and DNS CAA records.
• Transparent 0–100 Quantum Readiness Score: Plain-language score band explanations, confidence level, Harvest Now Decrypt Later (HNDL) context, and explicit data provenance badges (Observed, Backend Verified, Inferred, Unknown).
• One-Click Reports: Export printable PDF/HTML executive reports, raw JSON, CycloneDX 1.6 CBOM (.cdx.json), and batch CSV comparisons.
• AI Security Advisor (Bring Your Own Key): Optionally connect your own Google Gemini, OpenAI, Anthropic Claude, or custom OpenAI-compatible API key (stored locally in your browser only) for evidence-grounded PQC remediation guidance.
• Multilingual & Themed: Supports Turkish, English, and German with Dark Navy and Soft Light Gray themes.
• Privacy First: Never collects browsing history or page contents. Scans run only when you explicitly trigger them.
```

---

## 3. Privacy Practices Tab (CRITICAL — Copy-Paste Exactly)

- **Privacy Policy URL:**
  `https://quantumshield-api-yghs.onrender.com/privacy`

- **Single Purpose Description:**
  `Inspects the TLS 1.3, Post-Quantum Cryptography (ML-KEM/X25519MLKEM768), X.509 certificate, and security header posture of user-selected websites.`

- **Permission Justifications:**
  - **`activeTab`:**
    `Used only when the user clicks the extension icon to read the active tab's domain and protocol (HTTP/HTTPS) so the user can initiate a TLS/PQC security inspection.`
  - **`storage`:**
    `Stores user preferences (language, theme, opt-in consent), local scan history, cached scan results, and optional user-provided AI API keys strictly inside local browser storage (chrome.storage.local).`
  - **`webRequest`:**
    `Used strictly for passive, opt-in local inspection of main-frame HTTP security response headers (Strict-Transport-Security, Content-Security-Policy, X-Content-Type-Options) and displaying an insecure HTTP badge. Never modifies traffic or transmits browsing history.`
  - **`host_permissions` (`https://*/*`, `http://*/*`):**
    `Required for passive opt-in HTTP security header observation on user-visited sites, connecting to the QuantumShield TLS inspection API, and optionally sending user-triggered prompts directly to the user's chosen AI provider API (Gemini/OpenAI/Anthropic).`
  - **Remote Code:** Select **"No, I am not using Remote code"**.

- **Data Usage Disclosures:**
  - Check **Website content / Network data**: Only if needed for optional user-triggered hostname inspection, OR declare **None / User-initiated hostname only** (the extension does NOT collect browsing history, personally identifiable info automatically, financial info, or page content).
  - Certify all 3 limited-use checkboxes (do not sell data, do not use for ads/creditworthiness, only use for core single purpose).
