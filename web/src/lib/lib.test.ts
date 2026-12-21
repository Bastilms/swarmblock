import { describe, expect, it } from 'vitest';
import { validatePolicy } from './policy';
import { parseOffer } from './offer';
import { splitLines, ttlSecs } from './format';

const good = {
  t_local: 3, k_tiers: [[0, 1], [5, 2]], backoff_factor: 4, ttl_base_secs: 3600, ttl_max_secs: 7200,
  scenarios: { a: { weight: 1, half_life_secs: 10, block_scope: 'single' } },
  trust: { initial_trust: 0.1 }, peer: { k_peer: 2, t_peer: 1 },
};

describe('validatePolicy', () => {
  it('akzeptiert gueltige Policy', () => expect(validatePolicy(good)).toEqual([]));
  it('meldet Fehler', () => {
    const errs = validatePolicy({
      ...good, t_local: 0, backoff_factor: 1, k_tiers: [[1, 1]], ttl_base_secs: 9000,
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

describe('parseOffer', () => {
  const offer = { master_id: 'm1', endpoint: 'h:1', tls_server_name: 'h', ca_fingerprint: 'aa', key_id: 'bb' };
  it('liest JSON und base64', () => {
    expect(parseOffer(JSON.stringify(offer))?.ca_fingerprint).toBe('aa');
    expect(parseOffer(btoa(JSON.stringify(offer)))?.key_id).toBe('bb');
  });
  it('liefert null bei Muell', () => {
    expect(parseOffer('###')).toBeNull();
    expect(parseOffer('{"a":1}')).toBeNull();
  });
});

describe('format', () => {
  it('ttlSecs', () => {
    expect(ttlSecs('2', 'h')).toBe(7200);
    expect(ttlSecs('0', 'h')).toBeNull();
    expect(ttlSecs('1.5', 'h')).toBeNull();
  });
  it('splitLines', () => expect(splitLines('a\n b, c\n\n')).toEqual(['a', 'b', 'c']));
});
