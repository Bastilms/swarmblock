import { describe, expect, it } from 'vitest';
import { aggregateSignals, buildTimeline, rankClients } from './dashboard';

const NOW = 1_000_000_000_000;
const H = 3_600_000;
const target = (ip: string, hours: number) => ({ target: ip, score: 1, expires_at_ms: NOW + hours * H, scenarios: [] });

describe('buildTimeline', () => {
  it('merges zones, sorts by expiry, drops expired entries and scales to the longest kept entry', () => {
    const tl = buildTimeline(
      [
        { zone: 'b', top_targets: [target('10.0.0.1', 5), target('10.0.0.2', -1)] },
        { zone: 'a', top_targets: [target('10.0.0.3', 2), target('10.0.0.4', 8)] },
      ],
      NOW,
      2,
    );
    expect(tl.rows.map((r) => r.target)).toEqual(['10.0.0.3', '10.0.0.1']);
    expect(tl.rows[0]!.share).toBeCloseTo(0.4);
    expect(tl.rows[1]!.share).toBe(1);
    expect(tl.ticks.every((t) => t.pct > 0 && t.pct < 100)).toBe(true);
  });

  it('is empty when every entry has expired', () => {
    expect(buildTimeline([{ zone: 'a', top_targets: [target('10.0.0.1', -2)] }], NOW)).toEqual({ rows: [], ticks: [] });
  });
});

describe('aggregateSignals', () => {
  it('sums scenarios over zones and sorts largest first', () => {
    const sig = (scenario: string, count: number) => ({ client_id: 'c', scenario, count });
    expect(aggregateSignals([{ signals: [sig('ssh', 2), sig('http', 1)] }, { signals: [sig('ssh', 3)] }])).toEqual([
      { scenario: 'ssh', count: 5 },
      { scenario: 'http', count: 1 },
    ]);
  });
});

describe('rankClients', () => {
  it('merges zones, sorts by accepted and limits', () => {
    const ranked = rankClients(
      [
        { zone: 'a', clients: [{ client_id: 'x', accepted: 5, rejected: 0 }, { client_id: 'y', accepted: 1, rejected: 9 }] },
        { zone: 'b', clients: [{ client_id: 'z', accepted: 7, rejected: 2 }] },
        { zone: 'c' },
      ],
      2,
    );
    expect(ranked.map((c) => `${c.zone}/${c.client_id}`)).toEqual(['b/z', 'a/x']);
  });
});
