// Client-side validation of the ZonePolicy (mirror of swarmblock-core/src/scoring.rs;
// the binding check is done by the master).

export type Obj = Record<string, unknown>;

export interface NumField { key: string; label: string; int?: boolean; min?: number; gtZero?: boolean }

export const TOP_FIELDS: NumField[] = [
  { key: 't_local', label: 'T_local (Score-Schwelle)', gtZero: true },
  { key: 'k_hysteresis', label: 'k-Hysterese (Clients)', int: true, min: 0 },
  { key: 'window_secs', label: 'Bewertungsfenster (s)', int: true, min: 1 },
  { key: 'min_span_secs', label: 'Mindestverteilung (s)', int: true, min: 0 },
  { key: 'per_client_cap', label: 'Deckel je Client', gtZero: true },
  { key: 'dedup_bucket_secs', label: 'Dedup-Bucket (s)', int: true, min: 1 },
  { key: 'max_count_per_bucket', label: 'Max. Zaehlung je Bucket', int: true, min: 1 },
  { key: 'ttl_base_secs', label: 'Basis-TTL (s)', int: true, min: 1 },
  { key: 'ttl_max_secs', label: 'Max. TTL (s)', int: true, min: 1 },
  { key: 'backoff_factor', label: 'Backoff-Faktor (>= 2)', int: true, min: 2 },
  { key: 'new_client_trust_threshold', label: 'Trust-Schwelle "nicht neu"', min: 0 },
  { key: 'max_trust', label: 'Max. Trust', gtZero: true },
  { key: 'min_distinct_ips_per_prefix', label: 'Min. IPs je Praefix', int: true, min: 1 },
  { key: 'prefix_threshold_factor', label: 'Praefix-Schwellenfaktor', gtZero: true },
  { key: 'max_keys', label: 'Max. Schluessel', int: true, min: 1 },
  { key: 'full_quorum_k', label: 'Volles Quorum k (>= 2)', int: true, min: 2 },
  { key: 'max_targets_per_key', label: 'Max. Ziele je Schluessel', int: true, min: 1 },
];

export const TRUST_FIELDS: NumField[] = [
  { key: 'initial_trust', label: 'Start-Trust', min: 0 },
  { key: 'gain_per_confirmation', label: 'Zuwachs je Bestaetigung', min: 0 },
  { key: 'other_operator_factor', label: 'Faktor anderer Betreiber', min: 0 },
  { key: 'gain_cap_per_period', label: 'Max. Zuwachs je Zeitraum', min: 0 },
  { key: 'period_secs', label: 'Zeitraum (s)', int: true, min: 1 },
  { key: 'max_confirmations_per_source', label: 'Max. Bestaetigungen je Quelle', int: true, min: 0 },
  { key: 'lockout_secs', label: 'Sperrfrist (s)', int: true, min: 0 },
  { key: 'penalty', label: 'Abzug je Anomalie', min: 0 },
];

export const PEER_FIELDS: NumField[] = [
  { key: 'k_peer', label: 'k_peer', int: true, min: 1 },
  { key: 't_peer', label: 'T_peer', gtZero: true },
  { key: 'single_source_weight', label: 'Gewicht single_source', min: 0 },
  { key: 'window_secs', label: 'Fenster (s)', int: true, min: 1 },
  { key: 'max_ttl_secs', label: 'Max. TTL (s)', int: true, min: 1 },
  { key: 'max_entries', label: 'Max. Eintraege', int: true, min: 1 },
];

function checkNum(v: unknown, f: NumField, path: string, errs: string[]): void {
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    errs.push(`${path}: Zahl erforderlich`);
    return;
  }
  if (f.int && !Number.isInteger(v)) errs.push(`${path}: ganze Zahl erforderlich`);
  if (f.gtZero && v <= 0) errs.push(`${path}: muss > 0 sein`);
  if (f.min !== undefined && v < f.min) errs.push(`${path}: muss >= ${f.min} sein`);
}

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

export function validatePolicy(p: unknown): string[] {
  const errs: string[] = [];
  if (!isObj(p)) return ['Policy muss ein JSON-Objekt sein'];
  for (const f of TOP_FIELDS) if (f.key in p) checkNum(p[f.key], f, f.key, errs);
  if (isObj(p.trust)) for (const f of TRUST_FIELDS) if (f.key in p.trust) checkNum(p.trust[f.key], f, `trust.${f.key}`, errs);
  if (isObj(p.peer)) for (const f of PEER_FIELDS) if (f.key in p.peer) checkNum(p.peer[f.key], f, `peer.${f.key}`, errs);
  if (isObj(p.peer) && p.peer.community_counts_as_quorum !== undefined && typeof p.peer.community_counts_as_quorum !== 'boolean')
    errs.push('peer.community_counts_as_quorum: true oder false erforderlich');
  const tiers = p.k_tiers;
  if (tiers !== undefined) {
    if (!Array.isArray(tiers) || tiers.length === 0) errs.push('k_tiers: mindestens eine Stufe erforderlich');
    else {
      let prev = -1;
      tiers.forEach((t, i) => {
        if (!Array.isArray(t) || t.length !== 2 || !t.every((n) => Number.isInteger(n) && n >= 0)) {
          errs.push(`k_tiers[${i}]: [min_clients, k] mit ganzen Zahlen erforderlich`);
          return;
        }
        const [m, k] = t as [number, number];
        if (i === 0 && m !== 0) errs.push('k_tiers: erste Stufe muss bei 0 beginnen');
        if (m <= prev) errs.push(`k_tiers[${i}]: min_clients muss aufsteigen`);
        if (k < 1) errs.push(`k_tiers[${i}]: k muss >= 1 sein`);
        prev = m;
      });
    }
  }
  if (isObj(p.scenarios)) {
    for (const [name, s] of Object.entries(p.scenarios)) {
      if (!name.trim()) errs.push('scenarios: leerer Name');
      if (!isObj(s)) { errs.push(`scenarios.${name}: Objekt erforderlich`); continue; }
      checkNum(s.weight, { key: 'weight', label: '', gtZero: true }, `scenarios.${name}.weight`, errs);
      checkNum(s.half_life_secs, { key: 'h', label: '', int: true, min: 1 }, `scenarios.${name}.half_life_secs`, errs);
      if (s.block_scope !== undefined && s.block_scope !== 'single' && s.block_scope !== 'slash64')
        errs.push(`scenarios.${name}.block_scope: single oder slash64`);
    }
  } else if (p.scenarios !== undefined) errs.push('scenarios: Objekt erforderlich');
  if (typeof p.ttl_base_secs === 'number' && typeof p.ttl_max_secs === 'number' && p.ttl_base_secs > p.ttl_max_secs)
    errs.push('ttl_base_secs darf ttl_max_secs nicht uebersteigen');
  if (p.allow_single_client !== undefined) {
    if (typeof p.allow_single_client !== 'boolean') errs.push('allow_single_client: true oder false erforderlich');
    else if (p.allow_single_client) {
      // Default values as in scoring.rs (serde default) if the field is missing.
      const num = (k: string, d: number) => (typeof p[k] === 'number' ? (p[k] as number) : d);
      const single = num('max_trust', 0.9) * num('per_client_cap', 2.0);
      if (single < num('t_local', 3.0))
        errs.push(`allow_single_client: max_trust * per_client_cap (${single}) muss >= t_local sein; per_client_cap oder max_trust erhoehen bzw. t_local senken`);
    }
  }
  return errs;
}
