// Client-side checks of the zone policy. They mirror Validate in internal/scoring/policy.go; the binding
// check is done by the master, which also refuses unknown fields.

export type Obj = Record<string, unknown>;

export interface NumField { key: string; label: string; int?: boolean; min?: number; max?: number; gtZero?: boolean }

/** Upper bound of every duration in seconds (scoring.maxSecs in the master, about 10 years). */
const SECS_MAX = 315_360_000;

export const TOP_FIELDS: NumField[] = [
  { key: 't_local', label: 'T_local (Score-Schwelle)', gtZero: true },
  { key: 'k_hysteresis', label: 'k-Hysterese (Clients)', int: true, min: 0 },
  { key: 'window_secs', label: 'Bewertungsfenster (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'min_span_secs', label: 'Mindestverteilung (s)', int: true, min: 0, max: SECS_MAX },
  { key: 'per_client_cap', label: 'Deckel je Client', gtZero: true },
  { key: 'dedup_bucket_secs', label: 'Dedup-Bucket (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'max_count_per_bucket', label: 'Max. Zählung je Bucket', int: true, min: 1 },
  { key: 'ttl_base_secs', label: 'Basis-TTL (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'ttl_max_secs', label: 'Max. TTL (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'backoff_factor', label: 'Backoff-Faktor (>= 2)', int: true, min: 2 },
  { key: 'new_client_trust_threshold', label: 'Trust-Schwelle "nicht neu"', gtZero: true },
  { key: 'max_trust', label: 'Max. Trust', gtZero: true, max: 1 },
  { key: 'min_distinct_ips_per_prefix', label: 'Min. IPs je Präfix', int: true, min: 2 },
  { key: 'prefix_threshold_factor', label: 'Präfix-Schwellenfaktor', min: 1 },
  { key: 'max_keys', label: 'Max. Schlüssel', int: true, min: 1 },
  { key: 'full_quorum_k', label: 'Volles Quorum k (>= 2)', int: true, min: 2 },
  { key: 'max_targets_per_key', label: 'Max. Ziele je Schlüssel', int: true, min: 1 },
];

export const TRUST_FIELDS: NumField[] = [
  { key: 'initial_trust', label: 'Start-Trust', min: 0 },
  { key: 'gain_per_confirmation', label: 'Zuwachs je Bestätigung', gtZero: true },
  { key: 'other_operator_factor', label: 'Faktor anderer Betreiber', min: 1 },
  { key: 'gain_cap_per_period', label: 'Max. Zuwachs je Zeitraum', gtZero: true },
  { key: 'period_secs', label: 'Zeitraum (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'max_confirmations_per_source', label: 'Max. Bestätigungen je Quelle', int: true, min: 1 },
  { key: 'lockout_secs', label: 'Sperrfrist (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'penalty', label: 'Abzug je Anomalie', gtZero: true },
];

export const PEER_FIELDS: NumField[] = [
  { key: 'k_peer', label: 'k_peer', int: true, min: 1 },
  { key: 't_peer', label: 'T_peer', gtZero: true },
  { key: 'single_source_weight', label: 'Gewicht single_source', min: 0 },
  { key: 'window_secs', label: 'Fenster (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'max_ttl_secs', label: 'Max. TTL (s)', int: true, min: 1, max: SECS_MAX },
  { key: 'max_entries', label: 'Max. Einträge', int: true, min: 1 },
];

// Fields the master knows but the form does not show. They are checked here when they are present.
const PEER_HIDDEN_NUMS: NumField[] = [
  { key: 'aggregate_weight', label: 'aggregate_weight', min: 0 },
  { key: 'aggregate_max_score', label: 'aggregate_max_score', min: 0 },
];

// Known field names, as the master decodes them (unknown fields are refused).
const TOP_KEYS = [...TOP_FIELDS.map((f) => f.key), 'k_tiers', 'scenarios', 'trust', 'peer', 'allow_single_client'];
const TRUST_KEYS = TRUST_FIELDS.map((f) => f.key);
const PEER_KEYS = [...PEER_FIELDS.map((f) => f.key), ...PEER_HIDDEN_NUMS.map((f) => f.key), 'include_local_score', 'community_counts_as_quorum'];
const TIER_KEYS = ['min_clients', 'k'];
const SCENARIO_KEYS = ['weight', 'half_life_secs', 'block_scope'];

/** The master holds k and min_clients as uint32. */
const UINT32_MAX = 4_294_967_295;

function checkNum(v: unknown, f: NumField, path: string, errs: string[]): void {
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    errs.push(`${path}: Zahl erforderlich`);
    return;
  }
  if (f.int && !Number.isInteger(v)) errs.push(`${path}: ganze Zahl erforderlich`);
  if (f.gtZero && v <= 0) errs.push(`${path}: muss > 0 sein`);
  if (f.min !== undefined && v < f.min) errs.push(`${path}: muss >= ${f.min} sein`);
  if (f.max !== undefined && v > f.max) errs.push(`${path}: muss <= ${f.max} sein`);
}

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);

/** A value that is a number, or the default the master uses when the field is absent. */
const numOr = (v: unknown, d: number): number => (typeof v === 'number' ? v : d);

function checkUnknown(o: Obj, known: string[], path: string, errs: string[]): void {
  for (const k of Object.keys(o)) {
    if (!known.includes(k)) errs.push(`${path}${k}: unbekanntes Feld`);
  }
}

export function validatePolicy(p: unknown): string[] {
  const errs: string[] = [];
  if (!isObj(p)) return ['Policy muss ein JSON-Objekt sein'];
  checkUnknown(p, TOP_KEYS, '', errs);
  for (const f of TOP_FIELDS) if (f.key in p) checkNum(p[f.key], f, f.key, errs);
  if (isObj(p.trust)) {
    checkUnknown(p.trust, TRUST_KEYS, 'trust.', errs);
    for (const f of TRUST_FIELDS) if (f.key in p.trust) checkNum(p.trust[f.key], f, `trust.${f.key}`, errs);
  } else if (p.trust !== undefined) errs.push('trust: Objekt erforderlich');
  if (isObj(p.peer)) {
    checkUnknown(p.peer, PEER_KEYS, 'peer.', errs);
    for (const f of PEER_FIELDS) if (f.key in p.peer) checkNum(p.peer[f.key], f, `peer.${f.key}`, errs);
    for (const f of PEER_HIDDEN_NUMS) if (f.key in p.peer) checkNum(p.peer[f.key], f, `peer.${f.key}`, errs);
    if (p.peer.community_counts_as_quorum !== undefined && typeof p.peer.community_counts_as_quorum !== 'boolean')
      errs.push('peer.community_counts_as_quorum: true oder false erforderlich');
    if (p.peer.include_local_score !== undefined && typeof p.peer.include_local_score !== 'boolean')
      errs.push('peer.include_local_score: true oder false erforderlich');
  } else if (p.peer !== undefined) errs.push('peer: Objekt erforderlich');
  const tiers = p.k_tiers;
  if (tiers !== undefined) {
    if (!Array.isArray(tiers) || tiers.length === 0) errs.push('k_tiers: mindestens eine Stufe erforderlich');
    else {
      let prev: { min: number; k: number } | null = null;
      tiers.forEach((t, i) => {
        const ints = isObj(t) && [t.min_clients, t.k].every((n) => Number.isInteger(n) && (n as number) >= 0 && (n as number) <= UINT32_MAX);
        if (!isObj(t) || !ints) {
          errs.push(`k_tiers[${i}]: min_clients und k müssen ganze Zahlen sein`);
          prev = null;
          return;
        }
        checkUnknown(t, TIER_KEYS, `k_tiers[${i}].`, errs);
        const m = t.min_clients as number;
        const k = t.k as number;
        if (i === 0 && m !== 0) errs.push('k_tiers: erste Stufe muss bei 0 beginnen');
        if (k < 1) errs.push(`k_tiers[${i}]: k muss >= 1 sein`);
        if (prev && m <= prev.min) errs.push(`k_tiers[${i}]: min_clients muss aufsteigen`);
        if (prev && k < prev.k) errs.push(`k_tiers[${i}]: k darf nicht sinken`);
        prev = { min: m, k };
      });
    }
  }
  if (isObj(p.scenarios)) {
    if (Object.keys(p.scenarios).length === 0) errs.push('scenarios: mindestens ein Szenario erforderlich');
    for (const [name, s] of Object.entries(p.scenarios)) {
      if (!name.trim()) errs.push('scenarios: leerer Name');
      if (!isObj(s)) { errs.push(`scenarios.${name}: Objekt erforderlich`); continue; }
      checkUnknown(s, SCENARIO_KEYS, `scenarios.${name}.`, errs);
      checkNum(s.weight, { key: 'weight', label: '', gtZero: true }, `scenarios.${name}.weight`, errs);
      checkNum(s.half_life_secs, { key: 'h', label: '', int: true, min: 1, max: SECS_MAX }, `scenarios.${name}.half_life_secs`, errs);
      if (s.block_scope !== undefined && s.block_scope !== 'single' && s.block_scope !== 'slash64')
        errs.push(`scenarios.${name}.block_scope: single oder slash64`);
    }
  } else if (p.scenarios !== undefined) errs.push('scenarios: Objekt erforderlich');
  if (typeof p.ttl_base_secs === 'number' && typeof p.ttl_max_secs === 'number' && p.ttl_base_secs > p.ttl_max_secs)
    errs.push('ttl_base_secs darf ttl_max_secs nicht übersteigen');
  if (typeof p.min_span_secs === 'number' && typeof p.window_secs === 'number' && p.min_span_secs > p.window_secs)
    errs.push('min_span_secs darf window_secs nicht übersteigen');
  // Defaults as in the master (DefaultPolicy) if a field is missing.
  const maxTrust = numOr(p.max_trust, 0.9);
  const perClientCap = numOr(p.per_client_cap, 2.0);
  const tLocal = numOr(p.t_local, 3.0);
  const trust = isObj(p.trust) ? p.trust : {};
  const peer = isObj(p.peer) ? p.peer : {};
  if (numOr(p.new_client_trust_threshold, 0.3) > maxTrust)
    errs.push('new_client_trust_threshold darf max_trust nicht übersteigen');
  if (typeof trust.initial_trust === 'number' && (trust.initial_trust < 0 || trust.initial_trust > maxTrust))
    errs.push('trust.initial_trust muss zwischen 0 und max_trust liegen');
  if (p.allow_single_client !== undefined) {
    if (typeof p.allow_single_client !== 'boolean') errs.push('allow_single_client: true oder false erforderlich');
    else if (p.allow_single_client) {
      const single = maxTrust * perClientCap;
      if (single < tLocal)
        errs.push(`allow_single_client: max_trust * per_client_cap (${single}) muss >= t_local sein; per_client_cap oder max_trust erhöhen bzw. t_local senken`);
    }
  }
  if (p.allow_single_client !== true) {
    // Foreign aggregates must never reach the threshold together with the strongest single local client.
    const aggregate = numOr(peer.aggregate_max_score, 1.0);
    const single = maxTrust * perClientCap;
    if (aggregate + single >= tLocal)
      errs.push(`peer.aggregate_max_score (${aggregate}) + max_trust * per_client_cap (${single}) muss kleiner als t_local (${tLocal}) sein`);
  }
  return errs;
}
