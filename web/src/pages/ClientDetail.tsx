import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useApi } from '../api/ApiProvider';
import { Loading, Notice, PageHeader, Time } from '../components/common';
import { EnforcerCell } from '../components/EnforcerReport';
import { RankedBars, RangeSelect, TimeChart } from '../components/charts';
import { useMe, useRange, useZoneSeries } from '../lib/queries';
import { canZone } from '../lib/permissions';
import { COUNTER_LABELS } from '../lib/enforcer';
import { fmtTime, STATUS_LABEL } from '../lib/format';
import { bucketCount, bucketStarts, labelTotals, pointsOf, reasonLabel, sumPoints } from '../lib/series';

/** One client: head, then its signals, trust and (operators only) enforcer counters over time. */
export function ClientDetail() {
  const { zone = '', id = '' } = useParams();
  const api = useApi();
  const canOperate = canZone(useMe().data, zone, 'operator');
  const [range, setRange] = useRange();
  const [counter, setCounter] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['clients', zone], queryFn: () => api.clients(zone), enabled: !!zone });
  const series = useZoneSeries(zone, range, id);
  const client = list.data?.find((c) => c.client_id === id);
  const back = (
    <Link className="back-link" to={`/clients?zone=${encodeURIComponent(zone)}`}>
      ← Zu den Clients
    </Link>
  );
  if (!client) {
    return (
      <>
        {back}
        <PageHeader title="Client" />
        <Loading q={list} />
        {list.data && <Notice kind="warn">Client nicht gefunden in dieser Zone.</Notice>}
      </>
    );
  }

  const rows = series.data?.series ?? [];
  const n = series.data ? bucketCount(series.data) : 0;
  const starts = series.data ? bucketStarts(series.data, n) : [];
  const bucketMs = series.data?.bucket_ms ?? 0;
  const fromMs = series.data?.from_ms ?? 0;
  const sinceMs = series.data?.since_ms ?? 0;
  const scenarios = labelTotals(rows, 'signals_accepted').map((r) => ({ label: r.label, count: r.total }));
  const reasons = labelTotals(rows, 'signals_rejected').map((r) => ({ label: reasonLabel(r.label), count: r.total }));
  const counters = [...new Set(rows.filter((r) => r.metric === 'enforcer').map((r) => r.label))].sort();
  const shownCounter = counter && counters.includes(counter) ? counter : (counters[0] ?? null);
  const chart = { range, starts, bucketMs, fromMs, sinceMs };

  return (
    <>
      {back}
      <PageHeader title={client.client_id}>
        <RangeSelect value={range} onChange={setRange} />
      </PageHeader>
      <p className="meta page-sub">Art: {client.kind}</p>

      <section className="card">
        <dl className="facts">
          <div>
            <dt>Status</dt>
            <dd>
              <span className={`badge ${client.status}`}>{STATUS_LABEL[client.status] ?? client.status}</span>
            </dd>
          </div>
          {canOperate && (
            <div>
              <dt>Version</dt>
              <dd>
                {client.version ? (
                  <>
                    <code>{client.version}</code>
                  </>
                ) : (
                  <span className="muted">nicht gemeldet (älter als 0.4.0)</span>
                )}
              </dd>
            </div>
          )}
          <div>
            <dt>Trust</dt>
            <dd>{client.trust.toFixed(2)}</dd>
          </div>
          <div>
            <dt>Zuletzt gesehen</dt>
            <dd>
              <Time ms={client.last_seen_ms} />
            </dd>
          </div>
          <div>
            <dt>Adresse</dt>
            <dd>{client.last_addr ? <code>{client.last_addr}</code> : '–'}</dd>
          </div>
          <div>
            <dt>Dry-Run</dt>
            <dd>{client.dry_run ? `an${client.dry_run_until_ms ? ` bis ${fmtTime(client.dry_run_until_ms)}` : ''}` : 'aus'}</dd>
          </div>
        </dl>
      </section>

      {series.error && <Notice kind="warn">Verlauf konnte nicht geladen werden.</Notice>}
      {series.data && (
        <div className="charts">
          <TimeChart
            {...chart}
            className="chart-wide"
            kind="counter"
            title="Signale"
            parts={[
              { label: 'angenommen', values: sumPoints(rows, 'signals_accepted', n), tone: 'accent' },
              { label: 'abgelehnt', values: sumPoints(rows, 'signals_rejected', n), tone: 'warn' },
            ]}
          />
          <section className="card chart">
            <div className="chart-head">
              <h3>Signale nach Szenario</h3>
            </div>
            <div className="chart-body">
              <RankedBars items={scenarios} empty="Keine angenommenen Signale im Zeitraum." />
            </div>
          </section>
          <section className="card chart">
            <div className="chart-head">
              <h3>Abgelehnte Signale nach Grund</h3>
            </div>
            <div className="chart-body">
              <RankedBars items={reasons} empty="Keine abgelehnten Signale im Zeitraum." />
            </div>
          </section>
          <TimeChart
            {...chart}
            kind="gauge"
            decimals={2}
            title="Trust"
            parts={[{ label: 'Trust', values: pointsOf(rows, 'trust', '', n), tone: 'main' }]}
          />
          {canOperate && shownCounter && (
            <TimeChart
              {...chart}
              kind="counter"
              title="Enforcer-Zähler"
              controls={
                <label className="field">
                  <span>Zähler</span>
                  <select value={shownCounter} onChange={(e) => setCounter(e.target.value)}>
                    {counters.map((c) => (
                      <option key={c} value={c}>
                        {COUNTER_LABELS[c] ?? c}
                      </option>
                    ))}
                  </select>
                </label>
              }
              parts={[{ label: COUNTER_LABELS[shownCounter] ?? shownCounter, values: pointsOf(rows, 'enforcer', shownCounter, n), tone: 'main' }]}
            />
          )}
        </div>
      )}
      {canOperate && (
        <section className="card">
          <h2>Letzter Enforcer-Bericht</h2>
          <EnforcerCell client={client} />
        </section>
      )}
    </>
  );
}
