// Reads the fingerprints given in the peer offer (for display before import).
// The master recalculates the values itself on import; decisive is the
// display of the pinned values after import.

export interface OfferInfo {
  master_id: string;
  endpoint: string;
  tls_server_name: string;
  ca_fingerprint: string;
  key_id: string;
  cert_fingerprint?: string;
}

export function parseOffer(text: string): OfferInfo | null {
  const t = text.trim();
  if (!t) return null;
  try {
    const json = t.startsWith('{') ? t : new TextDecoder().decode(Uint8Array.from(atob(t), (c) => c.charCodeAt(0)));
    const o = JSON.parse(json) as Record<string, unknown>;
    const s = (k: string) => (typeof o[k] === 'string' ? (o[k] as string) : '');
    if (!s('master_id') || !s('ca_fingerprint') || !s('key_id')) return null;
    const info: OfferInfo = {
      master_id: s('master_id'),
      endpoint: s('endpoint'),
      tls_server_name: s('tls_server_name'),
      ca_fingerprint: s('ca_fingerprint'),
      key_id: s('key_id'),
    };
    if (s('cert_fingerprint')) info.cert_fingerprint = s('cert_fingerprint');
    return info;
  } catch {
    return null;
  }
}
