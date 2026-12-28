import type { TlsScanResponse } from '../types';

/**
 * Build a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document
 * from a verified QuantumShield TLS/PQC scan result.
 */
export function buildCycloneDxCbom(scan: TlsScanResponse): Record<string, unknown> {
  const components: Array<Record<string, unknown>> = [];

  if (scan.tls_version.value) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `tls-protocol-${scan.domain}`,
      name: scan.tls_version.value,
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'tls',
          version: scan.tls_version.value.replace(/^TLSv/i, ''),
          cipherSuites: scan.cipher_suite.value ? [{ name: scan.cipher_suite.value }] : [],
        },
      },
      properties: [
        { name: 'quantumshield:provenance', value: scan.tls_version.provenance },
        {
          name: 'quantumshield:supported_versions',
          value: scan.supported_tls_versions.join(', ') || 'unknown',
        },
        {
          name: 'quantumshield:legacy_tls_enabled',
          value: (scan.legacy_tls_versions ?? []).join(', ') || 'none',
        },
      ],
    });
  }

  if (scan.key_exchange_group.value) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `kex-${scan.domain}`,
      name: scan.key_exchange_group.value,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: scan.pqc_key_establishment === 'detected' ? 'kem' : 'key-agree',
          nistQuantumSecurityLevel: scan.pqc_key_establishment === 'detected' ? 3 : 0,
        },
      },
      properties: [
        { name: 'quantumshield:provenance', value: scan.key_exchange_group.provenance },
        { name: 'quantumshield:pqc_key_establishment', value: scan.pqc_key_establishment },
      ],
    });
  }

  if (scan.certificate.subject_cn || scan.certificate.signature_algorithm) {
    components.push({
      type: 'cryptographic-asset',
      'bom-ref': `cert-${scan.domain}`,
      name: scan.certificate.subject_cn ?? scan.domain,
      cryptoProperties: {
        assetType: 'certificate',
        certificateProperties: {
          subjectName: scan.certificate.subject_cn ?? undefined,
          issuerName: scan.certificate.issuer_org || scan.certificate.issuer_cn || undefined,
          notValidBefore: scan.certificate.not_before ?? undefined,
          notValidAfter: scan.certificate.not_after ?? undefined,
          signatureAlgorithmRef: scan.certificate.signature_algorithm ?? undefined,
        },
      },
      properties: [
        { name: 'quantumshield:provenance', value: scan.certificate.provenance },
        {
          name: 'quantumshield:public_key',
          value: `${scan.certificate.public_key_algorithm ?? 'unknown'} (${scan.certificate.public_key_bits ?? '?'} bits)`,
        },
        { name: 'quantumshield:pqc_digital_signature', value: scan.pqc_digital_signature },
      ],
    });
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${scan.scan_id}`,
    version: 1,
    metadata: {
      timestamp: scan.scanned_at,
      tools: {
        components: [
          {
            type: 'application',
            name: 'QuantumShield Browser Guard',
            version: '1.2.0',
          },
        ],
      },
      component: {
        type: 'application',
        name: scan.domain,
        properties: [
          { name: 'quantumshield:readiness_score', value: String(scan.readiness.overall_score) },
          { name: 'quantumshield:confidence', value: scan.readiness.confidence },
          { name: 'quantumshield:dns_caa_present', value: String(Boolean(scan.dns_caa?.present)) },
        ],
      },
    },
    components,
  };
}

export function exportScanAsCbom(scan: TlsScanResponse): void {
  const cbom = buildCycloneDxCbom(scan);
  const blob = new Blob([JSON.stringify(cbom, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `quantumshield-cbom-${scan.domain}-${scan.scan_id.slice(0, 8)}.cdx.json`;
  a.click();
  URL.revokeObjectURL(url);
}
