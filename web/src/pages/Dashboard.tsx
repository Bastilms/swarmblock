import { useQueries, useQuery } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Loading, Notice } from '../components/common';
import { useMe, useZones } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import { fmtTime } from '../lib/format';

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
  return (
    <>
      <h2>Dashboard</h2>
      <Loading q={zones} />
      {dry.length > 0 && (
        <Notice kind="warn">
          Dry-Run aktiv in: {dry.map((z) => `${z.zone_id}${z.dry_run_until ? ` (bis ${fmtTime(z.dry_run_until)})` : ''}`).join(', ')}.
          Decisions werden dort nicht durchgesetzt.
        </Notice>
      )}
      {master.data?.enabled && (
        <Notice kind="warn">
          Master-Dry-Run ist AKTIV{master.data.until_ms ? ` bis ${fmtTime(master.data.until_ms)}` : ' (ohne Frist)'}: Decisions werden im gesamten Master nicht durchgesetzt.
        </Notice>
      )}
      {master.data && !master.data.enabled && <p className="muted">Master-Dry-Run: aus.</p>}
      <div className="cards">
        {(zones.data ?? []).map((z, i) => {
          const q = stats[i];
          const s = q?.data;
          return (
            <section key={z.zone_id} className="card">
              <h3>
                {z.zone_id} {z.dry_run && <span className="badge warn">Dry-Run</span>}
              </h3>
              {q?.isLoading && <p className="muted">Laedt …</p>}
              <ErrorView error={q?.error} />
              {s && (
                <>
                  <dl>
                    <dt>Clients aktiv / wartend / gesperrt</dt>
                    <dd>
                      {s.clients.active} / {s.clients.pending} / {s.clients.suspended}
                    </dd>
                    <dt>Decisions gesamt (Block / Allow / breit)</dt>
                    <dd>
                      {s.decisions.total} ({s.decisions.block} / {s.decisions.allow} / {s.decisions.admin_wide})
                    </dd>
                    <dt>Signale (24 h)</dt>
                    <dd>{s.signals_total}</dd>
                    <dt>Zonenversion</dt>
                    <dd>{z.version}</dd>
                  </dl>
                  {s.top_targets.length > 0 && (
                    <table>
                      <caption>Top-Ziele</caption>
                      <thead>
                        <tr><th>Ziel</th><th>Score</th><th>Ablauf</th></tr>
                      </thead>
                      <tbody>
                        {s.top_targets.map((t) => (
                          <tr key={t.target}>
                            <td><code>{t.target}</code></td>
                            <td>{t.score.toFixed(2)}</td>
                            <td>{fmtTime(t.expires_at_ms)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </>
              )}
            </section>
          );
        })}
      </div>
    </>
  );
}
