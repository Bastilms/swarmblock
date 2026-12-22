import { useQueries, useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Loading, Notice, PageHeader, Time } from '../components/common';
import { useMe, useNow, useZones } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import { aggregateSignals, buildTimeline } from '../lib/dashboard';
import { fmtInt, fmtTime, remainingLabel } from '../lib/format';

const clock = (ms: number) => new Date(ms).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });

export function Dashboard() {
  const api = useApi();
  const zones = useZones();
  const stats = useQueries({
    queries: (zones.data ?? []).map((z) => ({
      queryKey: ['stats', z.zone_id],
      queryFn: () => api.stats(z.zone_id),
      refetchInterval: 30_000,
    })),
  });
  const me = useMe();
  const masterVisible = canMaster(me.data, 'viewer');
  const master = useQuery({ queryKey: ['master-dry-run'], queryFn: () => api.masterDryRunStatus(), enabled: masterVisible });
  const dry = (zones.data ?? []).filter((z) => z.dry_run);
  const now = useNow();
  const loaded = (zones.data ?? []).flatMap((z, i) => (stats[i]?.data ? [{ zone: z.zone_id, ...stats[i]!.data! }] : []));
  const timeline = buildTimeline(loaded.map((z) => ({ zone: z.zone, top_targets: z.top_targets })), now);
  const signals = aggregateSignals(loaded);
  const maxSignal = signals[0]?.count ?? 0;
  return (
    <>
      <PageHeader title="Übersicht" />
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
          <h2>Wann Sperren auslaufen</h2>
          {timeline.rows.length === 0 ? (
            <p className="muted">Keine laufenden Sperren in den sichtbaren Zonen.</p>
          ) : (
            <div className="table-wrap">
              <table className="timeline">
                <caption>Oberste Ziele je Zone, nicht alle Sperren. Sortiert nach Ablauf.</caption>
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
            <h2>Signale nach Szenario, 24 h</h2>
            <ul className="signal-list">
              {signals.map((s) => (
                <li key={s.scenario}>
                  <div className="signal-head">
                    <span>{s.scenario}</span>
                    <span className="num">{fmtInt(s.count)}</span>
                  </div>
                  <svg className="signal-bar" width="100%" height="4" aria-hidden="true" focusable="false">
                    <rect x="0" y="0" width={`${(s.count / maxSignal) * 100}%`} height="4" rx="2" />
                  </svg>
                </li>
              ))}
            </ul>
          </section>
        )}
      </div>
    </>
  );
}
