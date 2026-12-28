$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "backend")
Write-Host "Starting QuantumShield TLS/PQC Backend API on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
& ".\.venv\Scripts\uvicorn.exe" app.main:app --host 127.0.0.1 --port 8000 --reload
