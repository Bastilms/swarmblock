import { describe, expect, it } from 'vitest';
import { validatePolicy } from './policy';
import { splitLines, ttlSecs } from './format';
import defaultPolicyText from './testdata/default-policy.json?raw';

const good = {
  t_local: 3, k_tiers: [{ min_clients: 0, k: 1 }, { min_clients: 5, k: 2 }], backoff_factor: 4, ttl_base_secs: 3600, ttl_max_secs: 7200,
  scenarios: { a: { weight: 1, half_life_secs: 10, block_scope: 'single' } },
  trust: { initial_trust: 0.1 }, peer: { k_peer: 2, t_peer: 1 },
};

describe('validatePolicy', () => {
  it('akzeptiert gueltige Policy', () => expect(validatePolicy(good)).toEqual([]));
  it('meldet Fehler', () => {
    const errs = validatePolicy({
      ...good, t_local: 0, backoff_factor: 1, k_tiers: [{ min_clients: 1, k: 1 }], ttl_base_secs: 9000,
      scenarios: { a: { weight: 1, half_life_secs: 10, block_scope: 'x' } }, peer: { k_peer: 0 },
    });
    expect(errs.join('|')).toMatch(/t_local/);
    expect(errs.join('|')).toMatch(/backoff_factor/);
    expect(errs.join('|')).toMatch(/bei 0 beginnen/);
    expect(errs.join('|')).toMatch(/ttl_base_secs/);
    expect(errs.join('|')).toMatch(/block_scope/);
    expect(errs.join('|')).toMatch(/peer.k_peer/);
  });
  it('lehnt NaN ab', () => expect(validatePolicy({ t_local: NaN })).toHaveLength(1));
  it('Einzel-Client-Modus: Schalter aus ist ohne Zusatzpruefung gueltig', () =>
    expect(validatePolicy({ ...good, per_client_cap: 2, max_trust: 0.9 })).toEqual([]));
  it('Einzel-Client-Modus braucht max_trust * per_client_cap >= t_local', () => {
    const errs = validatePolicy({ ...good, allow_single_client: true, t_local: 3, per_client_cap: 2, max_trust: 0.9 });
    expect(errs.join('|')).toMatch(/allow_single_client/);
    expect(validatePolicy({ ...good, allow_single_client: true, t_local: 3, per_client_cap: 4, max_trust: 0.9 })).toEqual([]);
  });
  it('Einzel-Client-Modus nutzt Standardwerte, wenn Felder fehlen', () =>
    expect(validatePolicy({ allow_single_client: true, t_local: 3 })).toHaveLength(1));
  it('allow_single_client muss boolesch sein', () =>
    expect(validatePolicy({ ...good, allow_single_client: 'ja' }).join('|')).toMatch(/true oder false/));
  it('peer.community_counts_as_quorum: Schalter aus oder an sind gueltig, sonst nicht', () => {
    expect(validatePolicy({ ...good, peer: { k_peer: 2, community_counts_as_quorum: false } })).toEqual([]);
    expect(validatePolicy({ ...good, peer: { k_peer: 2, community_counts_as_quorum: true } })).toEqual([]);
    expect(validatePolicy({ ...good, peer: { k_peer: 2, community_counts_as_quorum: 'ja' } }).join('|'))
      .toMatch(/peer.community_counts_as_quorum: true oder false/);
  });
});

describe('validatePolicy: k-Stufen (Objekte wie in der Go-Policy)', () => {
  it('das echte Default der Go-Policy ist ohne Fehler', () =>
    expect(validatePolicy(JSON.parse(defaultPolicyText))).toEqual([]));
  it('lehnt das alte Paar-Format ab', () =>
    expect(validatePolicy({ ...good, k_tiers: [[0, 1], [5, 2]] }))
      .toEqual(['k_tiers[0]: min_clients und k müssen ganze Zahlen sein', 'k_tiers[1]: min_clients und k müssen ganze Zahlen sein']));
  it('lehnt Stufen mit fehlendem oder nicht ganzem Feld ab', () => {
    expect(validatePolicy({ ...good, k_tiers: [{ min_clients: 0 }] })).toEqual(['k_tiers[0]: min_clients und k müssen ganze Zahlen sein']);
    expect(validatePolicy({ ...good, k_tiers: [{ min_clients: 0, k: 1.5 }] })).toEqual(['k_tiers[0]: min_clients und k müssen ganze Zahlen sein']);
  });
  it('lehnt unbekannte Felder einer Stufe ab', () =>
    expect(validatePolicy({ ...good, k_tiers: [{ min_clients: 0, k: 1, extra: 1 }] }).join('|')).toMatch(/extra/));
  it('k darf von Stufe zu Stufe nicht sinken', () =>
    expect(validatePolicy({ ...good, k_tiers: [{ min_clients: 0, k: 2 }, { min_clients: 5, k: 1 }] }))
      .toEqual(['k_tiers[1]: k darf nicht sinken']));
  it('gleiches k ist erlaubt', () =>
    expect(validatePolicy({ ...good, k_tiers: [{ min_clients: 0, k: 2 }, { min_clients: 5, k: 2 }] })).toEqual([]));
});

describe('validatePolicy: Regeln wie in der Go-Policy', () => {
  it('unbekannte Felder werden abgelehnt (strikte Dekodierung)', () => {
    expect(validatePolicy({ ...good, require_both: true }).join('|')).toMatch(/require_both/);
    expect(validatePolicy({ ...good, trust: { initial_trust: 0.1, nope: 1 } }).join('|')).toMatch(/trust.nope/);
    expect(validatePolicy({ ...good, peer: { k_peer: 2, nope: 1 } }).join('|')).toMatch(/peer.nope/);
  });
  it('trust und peer sind Objekte, wenn sie gesetzt sind (null oder andere Werte fallen sonst auf Defaults)', () => {
    expect(validatePolicy({ ...good, trust: null }).join('|')).toMatch(/trust: Objekt erforderlich/);
    expect(validatePolicy({ ...good, trust: 'x' }).join('|')).toMatch(/trust: Objekt erforderlich/);
    expect(validatePolicy({ ...good, peer: null }).join('|')).toMatch(/peer: Objekt erforderlich/);
    expect(validatePolicy({ ...good, peer: 5 }).join('|')).toMatch(/peer: Objekt erforderlich/);
    expect(validatePolicy({ ...good, trust: undefined, peer: undefined })).toEqual([]);
  });
  it('max_trust liegt in (0, 1]', () => expect(validatePolicy({ ...good, max_trust: 1.1 }).join('|')).toMatch(/max_trust/));
  it('ohne Einzel-Client-Modus gilt peer.aggregate_max_score + max_trust * per_client_cap < t_local', () => {
    expect(validatePolicy({ ...good, per_client_cap: 2.5 }).join('|')).toMatch(/aggregate_max_score/);
    expect(validatePolicy({ ...good, per_client_cap: 2.5, peer: { k_peer: 2, aggregate_max_score: 0.5 } })).toEqual([]);
  });
  it('min_span_secs darf window_secs nicht übersteigen', () =>
    expect(validatePolicy({ ...good, window_secs: 100, min_span_secs: 200 }).join('|')).toMatch(/min_span_secs/));
  it('mindestens ein Szenario, wenn Szenarien angegeben sind', () =>
    expect(validatePolicy({ ...good, scenarios: {} }).join('|')).toMatch(/Szenario/));
  it('new_client_trust_threshold und initial_trust liegen unter max_trust', () => {
    expect(validatePolicy({ ...good, new_client_trust_threshold: 0.95 }).join('|')).toMatch(/new_client_trust_threshold/);
    expect(validatePolicy({ ...good, trust: { initial_trust: 0.95 } }).join('|')).toMatch(/trust.initial_trust/);
  });
  it('trust.other_operator_factor und trust.max_confirmations_per_source sind mindestens 1', () => {
    expect(validatePolicy({ ...good, trust: { other_operator_factor: 0.5 } }).join('|')).toMatch(/trust.other_operator_factor/);
    expect(validatePolicy({ ...good, trust: { max_confirmations_per_source: 0 } }).join('|')).toMatch(/trust.max_confirmations_per_source/);
  });
  it('trust.lockout_secs ist mindestens 1', () =>
    expect(validatePolicy({ ...good, trust: { lockout_secs: 0 } }).join('|')).toMatch(/trust.lockout_secs/));
});

describe('format', () => {
  it('ttlSecs', () => {
    expect(ttlSecs('2', 'h')).toBe(7200);
    expect(ttlSecs('0', 'h')).toBeNull();
    expect(ttlSecs('1.5', 'h')).toBeNull();
  });
  it('splitLines', () => expect(splitLines('a\n b, c\n\n')).toEqual(['a', 'b', 'c']));
});
