import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { Loading, Pager, PageHeader } from '../components/common';
import { fmtTimeFull, localToMs } from '../lib/format';
import { scopeZone } from '../lib/permissions';
import { useMe, useZones } from '../lib/queries';
import type { AuditFilter } from '../api/types';

const EMPTY = { action: '', actor: '', zone: '', since: '', until: '' };

export function Audit() {
  const api = useApi();
  const me = useMe();
  const zones = useZones();
  const [cursors, setCursors] = useState<(number | undefined)[]>([undefined]);
  const [form, setForm] = useState(EMPTY);
  const [applied, setApplied] = useState(EMPTY);
  const cur = cursors[cursors.length - 1];
  const filter: AuditFilter = {
    action: applied.action.trim() || undefined,
    actor: applied.actor.trim() || undefined,
    zone: applied.zone || undefined,
    since: localToMs(applied.since) ?? undefined,
    until: localToMs(applied.until) ?? undefined,
  };
  const q = useQuery({ queryKey: ['audit', applied, cur], queryFn: () => api.audit(filter, cur) });
  const fixedZone = scopeZone(me.data);
  const set = (k: keyof typeof EMPTY) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  const apply = () => {
    setApplied(form);
    setCursors([undefined]);
  };
  return (
    <>
      <PageHeader title="Audit-Log" />
      <form
        className="card inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          apply();
        }}
      >
        <label className="field"><span>Aktion (exakt)</span><input value={form.action} onChange={set('action')} placeholder="decision.block" /></label>
        <label className="field"><span>Akteur (exakt)</span><input value={form.actor} onChange={set('actor')} /></label>
        {fixedZone === null && (
          <label className="field">
            <span>Zone</span>
            <select value={form.zone} onChange={set('zone')}>
              <option value="">alle</option>
              {(zones.data ?? []).map((z) => <option key={z.zone_id}>{z.zone_id}</option>)}
            </select>
          </label>
        )}
        <label className="field"><span>Ab</span><input type="datetime-local" value={form.since} onChange={set('since')} /></label>
        <label className="field"><span>Bis</span><input type="datetime-local" value={form.until} onChange={set('until')} /></label>
        <button type="submit" className="primary">Filtern</button>
        <button type="button" onClick={() => { setForm(EMPTY); setApplied(EMPTY); setCursors([undefined]); }}>Zurücksetzen</button>
      </form>
      <Loading q={q} />
      {q.data && (
        <div className="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Zeit</th><th>Akteur</th><th>Aktion</th><th>Ziel</th><th>Details</th></tr></thead>
          <tbody>
            {q.data.events.length === 0 && <tr><td colSpan={6} className="muted">Keine Einträge.</td></tr>}
            {q.data.events.map((e) => (
              <tr key={e.id}>
                <td>{e.id}</td>
                <td>{fmtTimeFull(e.at_ms)}</td>
                <td>{e.actor}</td>
                <td><code>{e.action}</code></td>
                <td>{e.target ?? '–'}</td>
                <td><details><summary>anzeigen</summary><pre>{JSON.stringify(e.details, null, 2)}</pre></details></td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
      <Pager
        hasPrev={cursors.length > 1}
        hasNext={q.data?.next_before_id != null}
        onPrev={() => setCursors((c) => c.slice(0, -1))}
        onNext={() => q.data?.next_before_id != null && setCursors((c) => [...c, q.data!.next_before_id!])}
      />
    </>
  );
}
