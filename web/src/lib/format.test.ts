import { describe, expect, it } from 'vitest';
import { remainingLabel, timeShare } from './format';

describe('remainingLabel', () => {
  it('uses minutes, hours, days and expired', () => {
    const now = 0;
    expect(remainingLabel(45 * 60_000, now)).toBe('noch 45 min');
    expect(remainingLabel(7 * 3_600_000, now)).toBe('noch 7 h');
    expect(remainingLabel(3 * 86_400_000, now)).toBe('noch 3 d');
    expect(remainingLabel(0, now)).toBe('abgelaufen');
  });
});

describe('timeShare', () => {
  it('is the share left, clamped to 0..1, and 0 once expired', () => {
    expect(timeShare(0, 100, 75)).toBe(0.25);
    expect(timeShare(0, 100, -10)).toBe(1);
    expect(timeShare(0, 100, 200)).toBe(0);
    expect(timeShare(100, 100, 50)).toBe(0);
  });
});
