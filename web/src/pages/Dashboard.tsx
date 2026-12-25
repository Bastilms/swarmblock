import { useQueries, useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Loading, Notice, PageHeader, Time } from '../components/common';
import { RankedBars, RangeSelect, TimeChart, type ChartPart } from '../components/charts';
import { useMe, useNow, useRange, useZones, zoneSeriesQuery } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import { aggregateSignals, buildTimeline, rankClients } from '../lib/dashboard';
import { fmtInt, fmtTime, remainingLabel } from '../lib/format';
import { bucketCount, bucketStarts, sinceNote, sumPoints } from '../lib/series';
import type { SeriesRow, SeriesView } from '../api/types';

const clock = (ms: number) => new Date(ms).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });

/** Sums the series of all zones; a bucket is unknown if any zone does not know it. */
function overviewCharts(zones: (SeriesView & { zone: string })[]) {
  const first = zones[0];
  if (!first) return null;
  const rows: SeriesRow[] = zones.flatMap((z) => z.series);
  const n = bucketCount(first);
  const sumOf = (metric: string, labels?: string[]) =>
    sumPoints(labels ? rows.filter((r) => labels.includes(r.label)) : rows, metric, n);
  return {
    n,
    starts: bucketStarts(first, n),
    bucketMs: first.bucket_ms,
    fromMs: first.from_ms,
    sinceMs: Math.max(...zones.map((z) => z.since_ms)),
    accepted: sumOf('signals_accepted'),
    rejected: sumOf('signals_rejected'),
    active: sumOf('blocks_active'),
    clients: sumOf('clients_active'),
    local: sumOf('blocks_created', ['local']),
    manual: sumOf('blocks_created', ['manual']),
    network: sumOf('blocks_created', ['peer', 'community']),
  };
}

export function Dashboard() {
  const api = useApi();
  const zones = useZones();
  const [range, setRange] = useRange();
  const stats = useQueries({
    queries: (zones.data ?? []).map((z) => ({
      queryKey: ['stats', z.zone_id],
      queryFn: () => api.stats(z.zone_id),
      refetchInterval: 30_000,
    })),
  });
  const series = useQueries({ queries: (zones.data ?? []).map((z) => zoneSeriesQuery(api, z.zone_id, range)) });
  const seriesLoaded = (zones.data ?? []).flatMap((z, i) => (Array.isArray(series[i]?.data?.series) ? [{ zone: z.zone_id, ...series[i]!.data! }] : []));
  // Named, because the sums below leave these zones out.
  const seriesFailed = (zones.data ?? []).filter((_, i) => series[i]?.error).map((z) => z.zone_id);
  const charts = overviewCharts(seriesLoaded);
  const ranking = rankClients(seriesLoaded);
  const me = useMe();
  const masterVisible = canMaster(me.data, 'viewer');
  const master = useQuery({ queryKey: ['master-dry-run'], queryFn: () => api.masterDryRunStatus(), enabled: masterVisible });
  const dry = (zones.data ?? []).filter((z) => z.dry_run);
  const now = useNow();
  const loaded = (zones.data ?? []).flatMap((z, i) => (stats[i]?.data ? [{ zone: z.zone_id, ...stats[i]!.data! }] : []));
  const timeline = buildTimeline(loaded.map((z) => ({ zone: z.zone, top_targets: z.top_targets })), now);
  const signals = aggregateSignals(loaded);
  return (
    <>
      <PageHeader title="Übersicht">
        <RangeSelect value={range} onChange={setRange} />
      </PageHeader>
      <Loading q={zones} />
      {dry.length > 0 && (
        <Notice kind="warn">
          Dry-Run aktiv in: {dry.map((z) => `${z.zone_id}${z.dry_run_until_ms ? ` (bis ${fmtTime(z.dry_run_until_ms)})` : ''}`).join(', ')}.
          Decisions werden dort nicht durchgesetzt.
        </Notice>
      )}
      {master.data?.enabled && (
        <Notice kind="warn">
          Master-Dry-Run ist AKTIV{master.data.until_ms ? ` bis ${fmtTime(master.data.until_ms)}` : ' (ohne Frist)'}: Decisions werden im gesamten Master nicht durchgesetzt.
        </Notice>
      )}
      {master.data && !master.data.enabled && <p className="meta">Master-Dry-Run: aus</p>}

      {zones.data && zones.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Zone</th>
                <th className="num">Clients aktiv</th>
                <th className="num">wartend</th>
                <th className="num">gesperrt</th>
                <th className="num">Blöcke</th>
                <th className="num">Allows</th>
                <th className="num">breite Blöcke</th>
                <th className="num">Signale 24 h</th>
                <th className="num">Version</th>
              </tr>
            </thead>
            <tbody>
              {zones.data.map((z, i) => {
                const s = stats[i]?.data;
                const err = stats[i]?.error;
                return (
                  <tr key={z.zone_id}>
                    <td>
                      <span className="mono">{z.zone_id}</span>
                      {z.dry_run && <span className="badge warn">Dry-Run</span>}
                    </td>
                    {s ? (
                      <>
                        <td className="num">{fmtInt(s.clients.active)}</td>
                        <td className="num">
                          {s.clients.pending > 0 ? (
                            <Link className="count-link" to={`/clients?zone=${z.zone_id}`}>{fmtInt(s.clients.pending)}</Link>
                          ) : (
                            fmtInt(s.clients.pending)
                          )}
                        </td>
                        <td className="num">
                          {s.clients.suspended > 0 ? (
                            <Link className="count-link" to={`/clients?zone=${z.zone_id}`}>{fmtInt(s.clients.suspended)}</Link>
                          ) : (
                            fmtInt(s.clients.suspended)
                          )}
                        </td>
                        <td className="num">{fmtInt(s.decisions.block)}</td>
                        <td className="num">{fmtInt(s.decisions.allow)}</td>
                        <td className="num">{fmtInt(s.decisions.admin_wide)}</td>
                        <td className="num">{fmtInt(s.signals_total)}</td>
                        <td className="num">{z.version}</td>
                      </>
                    ) : (
                      <td colSpan={8}>{err ? <ErrorView error={err} /> : <span className="muted">Lädt …</span>}</td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <div className="split">
        <section className="card">
          <h2>Wann Blöcke auslaufen</h2>
          {timeline.rows.length === 0 ? (
            <p className="muted">Keine laufenden Blöcke in den sichtbaren Zonen.</p>
          ) : (
            <div className="table-wrap">
              <table className="timeline">
                <caption>Oberste Ziele je Zone, nicht alle Blöcke. Sortiert nach Ablauf.</caption>
                <thead>
                  <tr>
                    <th>Ziel</th>
                    <th>Zone</th>
                    <th className="tl-track-cell" />
                    <th className="num">Verbleibend</th>
                    <th className="num">Ablauf</th>
                  </tr>
                </thead>
                <tbody>
                  {timeline.rows.map((r, i) => (
                    <tr key={`${r.zone}-${r.target}`}>
                      <td>
                        <code>{r.target}</code>
                      </td>
                      <td className="mono">{r.zone}</td>
                      <td className="tl-track-cell">
                        <svg className="tl-track" width="100%" height="20" aria-hidden="true" focusable="false">
                          {timeline.ticks.map((t) => (
                            <line key={t.atMs} x1={`${t.pct}%`} x2={`${t.pct}%`} y1="0" y2="20" />
                          ))}
                          <rect className={i === 0 ? 'tl-first' : undefined} x="0" y="9" width={`${r.share * 100}%`} height="2" rx="1" />
                        </svg>
                      </td>
                      <td className="num">{remainingLabel(r.expiresMs, now)}</td>
                      <td className="num">
                        <Time ms={r.expiresMs} />
                      </td>
                    </tr>
                  ))}
                </tbody>
                <tfoot>
                  <tr>
                    <td colSpan={2} />
                    <td className="tl-track-cell">
                      <svg className="tl-track" width="100%" height="20" aria-hidden="true" focusable="false">
                        <text x="0" y="14">jetzt</text>
                        {timeline.ticks.map((t) => (
                          <text key={t.atMs} x={`${t.pct}%`} y="14" textAnchor="middle">
                            {clock(t.atMs)}
                          </text>
                        ))}
                      </svg>
                    </td>
                    <td colSpan={2} />
                  </tr>
                </tfoot>
              </table>
            </div>
          )}
        </section>

        {signals.length > 0 && (
          <section className="card">
            <h2>Signale nach Szenario</h2>
            <RankedBars items={signals.map((s) => ({ label: s.scenario, count: s.count }))} empty="" />
          </section>
        )}
      </div>

      {seriesFailed.length > 0 && <Notice kind="warn">Verlauf konnte nicht geladen werden: {seriesFailed.join(', ')}.</Notice>}
      {charts && (
        <div className="charts">
          <TimeChart
            className="chart-wide"
            title="Signale"
            kind="counter"
            range={range}
            starts={charts.starts}
            bucketMs={charts.bucketMs}
            fromMs={charts.fromMs}
            sinceMs={charts.sinceMs}
            parts={[
              { label: 'angenommen', values: charts.accepted, tone: 'main' },
              { label: 'abgelehnt', values: charts.rejected, tone: 'warn' },
            ]}
          />
          <TimeChart
            title="Aktive Blöcke"
            kind="gauge"
            range={range}
            starts={charts.starts}
            bucketMs={charts.bucketMs}
            fromMs={charts.fromMs}
            sinceMs={charts.sinceMs}
            parts={[{ label: 'Aktive Blöcke', values: charts.active, tone: 'main' }]}
          />
          <TimeChart
            title="Neue Blöcke nach Quelle"
            kind="counter"
            range={range}
            starts={charts.starts}
            bucketMs={charts.bucketMs}
            fromMs={charts.fromMs}
            sinceMs={charts.sinceMs}
            parts={
              [
                { label: 'lokal', values: charts.local, tone: 'main' },
                { label: 'manuell', values: charts.manual, tone: 'soft' },
                { label: 'Peer und Community', values: charts.network, tone: 'hatch' },
              ] satisfies ChartPart[]
            }
          />
          <TimeChart
            title="Aktive Clients"
            kind="gauge"
            range={range}
            starts={charts.starts}
            bucketMs={charts.bucketMs}
            fromMs={charts.fromMs}
            sinceMs={charts.sinceMs}
            parts={[{ label: 'Aktive Clients', values: charts.clients, tone: 'main' }]}
          />
          <section className="card chart">
            <div className="chart-head">
              <h3>Clients nach Signalen</h3>
            </div>
            {sinceNote(charts.sinceMs, charts.fromMs) && <p className="meta">{sinceNote(charts.sinceMs, charts.fromMs)}</p>}
            {ranking.length === 0 ? (
              <p className="muted">Keine Signale im Zeitraum.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <caption>Die zehn Clients mit den meisten angenommenen Signalen</caption>
                  <thead>
                    <tr>
                      <th>Client</th>
                      <th>Zone</th>
                      <th className="num">angenommen</th>
                      <th className="num">abgelehnt</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ranking.map((c) => (
                      <tr key={`${c.zone}/${c.client_id}`}>
                        <td>
                          <Link className="link" to={`/clients/${encodeURIComponent(c.zone)}/${encodeURIComponent(c.client_id)}`}>
                            <code>{c.client_id}</code>
                          </Link>
                        </td>
                        <td className="mono">{c.zone}</td>
                        <td className="num">{fmtInt(c.accepted)}</td>
                        <td className="num">{fmtInt(c.rejected)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}
    </>
  );
}
