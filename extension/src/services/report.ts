import type { BatchScanItemResult, TlsScanResponse } from '../types';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function exportScanAsJson(scan: TlsScanResponse): void {
  const blob = new Blob([JSON.stringify(scan, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `quantumshield-${scan.domain}-${scan.scan_id.slice(0, 8)}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export function buildPrintableReportHtml(scan: TlsScanResponse): string {
  const findingsRows = scan.readiness.findings
    .map(
      (f) => `
      <tr>
        <td><strong>${escapeHtml(f.severity.toUpperCase())}</strong></td>
        <td>${escapeHtml(f.title)}<br/><small>${escapeHtml(f.description)}</small></td>
        <td><code>${escapeHtml(f.evidence)}</code></td>
        <td>${escapeHtml(f.recommendation)}</td>
      </tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>QuantumShield Security Report — ${escapeHtml(scan.domain)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
    h1 { color: #0b132b; margin-bottom: 4px; }
    .meta { color: #475569; font-size: 13px; margin-bottom: 24px; }
    .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 20px; }
    .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .label { font-size: 11px; text-transform: uppercase; color: #64748b; }
    .val { font-size: 16px; font-weight: 700; margin-top: 4px; }
    .note { border-left: 4px solid #0284c7; background: #f0f9ff; padding: 12px; margin: 16px 0; font-size: 13px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }
    th { background: #0b132b; color: #fff; }
    code { font-size: 11px; background: #e2e8f0; padding: 2px 4px; border-radius: 4px; }
    .footer { margin-top: 28px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 12px; }
    @media print { .no-print { display: none; } }
  </style>
</head>
<body>
  <div class="no-print" style="margin-bottom:16px;">
    <button onclick="window.print()" style="padding:8px 16px;background:#0284c7;color:#fff;border:none;border-radius:6px;cursor:pointer;font-weight:600;">Print / Save as PDF</button>
  </div>
  <h1>QuantumShield TLS & Post-Quantum Readiness Report</h1>
  <div class="meta">
    Target: <strong>${escapeHtml(scan.domain)}:${scan.port}</strong> (${escapeHtml(scan.resolved_ip ?? 'unknown')}) ·
    Date: ${escapeHtml(new Date(scan.scanned_at).toLocaleString())} ·
    Scan ID: <code>${escapeHtml(scan.scan_id)}</code>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Quantum Readiness Score</div><div class="val">${scan.readiness.overall_score} / 100 (${escapeHtml(scan.readiness.confidence)})</div></div>
    <div class="card"><div class="label">TLS Version</div><div class="val">${escapeHtml(String(scan.tls_version.value ?? 'Unknown'))}</div></div>
    <div class="card"><div class="label">Key Exchange Group</div><div class="val">${escapeHtml(String(scan.key_exchange_group.value ?? 'Unknown'))}</div></div>
    <div class="card"><div class="label">PQC Key Establishment</div><div class="val">${escapeHtml(scan.pqc_key_establishment)}</div></div>
    <div class="card"><div class="label">PQC Digital Signature</div><div class="val">${escapeHtml(scan.pqc_digital_signature)}</div></div>
    <div class="card"><div class="label">Certificate Signature</div><div class="val">${escapeHtml(scan.certificate.signature_algorithm ?? 'Unknown')}</div></div>
  </div>

  <div class="note">
    <strong>Hybrid Key Establishment vs. Authentication:</strong> ${escapeHtml(scan.pqc_auth_vs_kex_note)}<br/><br/>
    <strong>HNDL Risk Context:</strong> ${escapeHtml(scan.readiness.hndl_risk_note)}
  </div>

  <h2>Findings & Recommendations</h2>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr></thead>
    <tbody>${findingsRows || '<tr><td colspan="4">No findings recorded.</td></tr>'}</tbody>
  </table>

  <div class="footer">
    <strong>Methodology:</strong> ${escapeHtml(scan.readiness.methodology)}<br/>
    <strong>Disclaimer:</strong> ${escapeHtml(scan.readiness.disclaimer)}
  </div>
</body>
</html>`;
}

export function openPrintablePdfReport(scan: TlsScanResponse): void {
  const html = buildPrintableReportHtml(scan);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  window.open(url, '_blank', 'noopener');
}

function csvCell(val: unknown): string {
  const str = String(val ?? '');
  return `"${str.replace(/"/g, '""')}"`;
}

export function buildBatchCsv(items: BatchScanItemResult[]): string {
  const header = [
    'Domain',
    'Status',
    'Readiness Score',
    'Confidence',
    'TLS Version',
    'Key Exchange Group',
    'PQC Key Establishment',
    'PQC Digital Signature',
    'Cert Signature Algorithm',
    'Cert Days Left',
    'Legacy TLS',
    'DNS CAA',
    'Error',
  ];

  const rows = items.map((item) => {
    const r = item.result;
    return [
      item.domain,
      item.status,
      r?.readiness.overall_score ?? '',
      r?.readiness.confidence ?? '',
      r?.tls_version.value ?? '',
      r?.key_exchange_group.value ?? '',
      r?.pqc_key_establishment ?? '',
      r?.pqc_digital_signature ?? '',
      r?.certificate.signature_algorithm ?? '',
      r?.certificate.days_until_expiry ?? '',
      (r?.legacy_tls_versions ?? []).join('|') || 'none',
      r?.dns_caa?.present ? 'present' : r?.dns_caa?.provenance === 'backend_verified' ? 'missing' : 'unknown',
      item.error ?? '',
    ]
      .map(csvCell)
      .join(',');
  });

  return [header.map(csvCell).join(','), ...rows].join('\n');
}

export function exportBatchAsCsv(items: BatchScanItemResult[]): void {
  const csv = buildBatchCsv(items);
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `quantumshield-batch-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}
