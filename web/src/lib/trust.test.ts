import { describe, expect, it } from 'vitest';
import { maxTrustOf, parseStartTrust } from './trust';

describe('parseStartTrust', () => {
  it('treats empty input as no explicit trust', () => {
    expect(parseStartTrust('', 0.9)).toEqual({ ok: true, value: undefined });
    expect(parseStartTrust('   ', undefined)).toEqual({ ok: true, value: undefined });
  });

  it('accepts numbers greater than 0 up to max_trust, inclusive', () => {
    expect(parseStartTrust(' 0.5 ', 0.9)).toEqual({ ok: true, value: 0.5 });
    expect(parseStartTrust('0.9', 0.9)).toEqual({ ok: true, value: 0.9 });
  });

  it('rejects zero, negative, non-numeric and non-finite values', () => {
    for (const bad of ['0', '-0.1', 'abc', 'NaN', 'Infinity']) {
      expect(parseStartTrust(bad, 0.9).ok, bad).toBe(false);
    }
  });

  it('rejects values above max_trust', () => {
    const r = parseStartTrust('0.95', 0.9);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toContain('0.9');
  });

  it('rejects a value while the zone policy is not loaded', () => {
    expect(parseStartTrust('0.5', undefined).ok).toBe(false);
  });
});

describe('maxTrustOf', () => {
  it('reads a finite max_trust from the policy', () => {
    expect(maxTrustOf({ max_trust: 0.9 })).toBe(0.9);
  });

  it('is undefined without a usable max_trust', () => {
    expect(maxTrustOf(undefined)).toBeUndefined();
    expect(maxTrustOf({})).toBeUndefined();
    expect(maxTrustOf({ max_trust: '0.9' })).toBeUndefined();
  });
});
