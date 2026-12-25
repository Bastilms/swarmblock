import { describe, expect, it } from 'vitest';
import type { SeriesRow } from '../api/types';
import { axisLabelIndices, bucketCount, bucketStarts, labelTotals, niceStep, pointsOf, reasonLabel, sumPoints, total, valueAxis, valueText } from './series';

const H = 3_600_000;

describe('sumPoints', () => {
  it('adds the known zones per bucket; a bucket is unknown only if no zone knows it', () => {
    const rows: SeriesRow[] = [
      { metric: 'signals_accepted', label: 'a', points: [null, 2, null] },
      { metric: 'signals_accepted', label: 'b', points: [5, 2, null] },
    ];
    expect(sumPoints(rows, 'signals_accepted', 3)).toEqual([5, 4, null]);
  });
  it('different since_ms per zone: the zone that started later adds nothing before its start', () => {
    // zone a recorded from bucket 0, zone b from bucket 2
    const rows: SeriesRow[] = [
      { metric: 'blocks_active', label: '', points: [4, 5, 6, 7] },
      { metric: 'blocks_active', label: '', points: [null, null, 1, 2] },
    ];
    expect(sumPoints(rows, 'blocks_active', 4)).toEqual([4, 5, 7, 9]);
  });
  it('sums zones per bucket', () => {
    const rows: SeriesRow[] = [
      { metric: 'blocks_active', label: '', points: [1, 2, 3] },
      { metric: 'blocks_active', label: '', points: [10, 0, 1] },
    ];
    expect(sumPoints(rows, 'blocks_active', 3)).toEqual([11, 2, 4]);
  });
  it('without any row of the metric the sum is zero', () => {
    expect(sumPoints([], 'signals_rejected', 2)).toEqual([0, 0]);
  });
});

describe('pointsOf and labelTotals', () => {
  const rows: SeriesRow[] = [
    { metric: 'signals_accepted', label: 'ssh', points: [1, null, 4] },
    { metric: 'signals_accepted', label: 'web', points: [9, 9, 9] },
  ];
  it('returns the points of one label, with null where missing', () => {
    expect(pointsOf(rows, 'signals_accepted', 'ssh', 4)).toEqual([1, null, 4, null]);
  });
  it('sums known buckets only and sorts largest first', () => {
    expect(labelTotals(rows, 'signals_accepted')).toEqual([
      { label: 'web', total: 27 },
      { label: 'ssh', total: 5 },
    ]);
  });
});

describe('total', () => {
  it('sums the known buckets and is null only if none is known', () => {
    expect(total([1, 2])).toBe(3);
    expect(total([1, null])).toBe(1);
    expect(total([null, null])).toBeNull();
  });
});

describe('value axis', () => {
  it('uses round steps and whole counts', () => {
    expect(niceStep(1)).toBe(1);
    expect(valueAxis(1)).toEqual({ max: 1, ticks: [0, 1] });
    expect(valueAxis(37)).toEqual({ max: 40, ticks: [0, 10, 20, 30, 40] });
    expect(valueAxis(1_234_567).max).toBe(1_500_000);
  });
  it('decimal axis for small values such as trust', () => {
    expect(valueAxis(0.82, false)).toEqual({ max: 1, ticks: [0, 0.5, 1] });
    expect(valueAxis(0, false).max).toBeGreaterThan(0);
  });
  it('a huge single value still gets a round maximum', () => {
    const a = valueAxis(999_999);
    expect(a.max).toBeGreaterThanOrEqual(999_999);
    expect(a.ticks[0]).toBe(0);
    expect(a.ticks.every((t) => Number.isInteger(t))).toBe(true);
  });
});

describe('bucket starts and label indices', () => {
  const starts = bucketStarts({ from_ms: 0, bucket_ms: H }, 24);
  it('starts every bucket at from_ms plus n buckets', () => {
    expect(starts[0]).toBe(0);
    expect(starts[23]).toBe(23 * H);
  });
  it('labels every n-th bucket to fit the width', () => {
    expect(axisLabelIndices(starts, '24h', 8)).toEqual([0, 3, 6, 9, 12, 15, 18, 21]);
    expect(axisLabelIndices(starts, '24h', 100)).toHaveLength(24);
  });
  it('labels a day once for 7 days in 6 h buckets', () => {
    const d = new Date(2026, 11, 20, 0, 0, 0).getTime();
    const weekly = bucketStarts({ from_ms: d, bucket_ms: 6 * H }, 28);
    const idx = axisLabelIndices(weekly, '7d', 0);
    expect(idx).toEqual([0, 4, 8, 12, 16, 20, 24]);
  });
  it('a single bucket gets one label', () => {
    expect(axisLabelIndices([0], '30d', 1)).toEqual([0]);
  });
});

describe('reasonLabel', () => {
  it('explains the reasons the master really uses and shows unknown ones as they come', () => {
    expect(reasonLabel('malformed')).toBe('Nachricht fehlerhaft');
    expect(reasonLabel('unknown_scenario')).toBe('Szenario nicht bekannt');
    expect(reasonLabel('bad_signature')).toBe('bad_signature');
    expect(reasonLabel('something_new')).toBe('something_new');
  });
});

describe('bucketCount', () => {
  it('is the number of buckets between from and to', () => {
    expect(bucketCount({ from_ms: 0, to_ms: 24 * H, bucket_ms: H })).toBe(24);
    expect(bucketCount({ from_ms: 0, to_ms: 30 * 24 * H, bucket_ms: 24 * H })).toBe(30);
  });
});

describe('valueText', () => {
  it('uses German separators and the given decimals; a gap is unbekannt', () => {
    expect(valueText(1234567)).toBe('1.234.567');
    expect(valueText(0.82, 2)).toBe('0,82');
    expect(valueText(null, 2)).toBe('unbekannt');
  });
});
