import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, Notice, Pager, PageHeader } from '../components/common';
import { TimeLeft } from '../components/TimeLeft';
import { ZoneSelect } from '../components/ZoneSelect';
import { useMe, useNow, useZoneSelection } from '../lib/queries';
import { canZone } from '../lib/permissions';
import { ttlSecs, type TtlUnit } from '../lib/format';
import type { AllowResponse, BlockResponse, DecisionFilter } from '../api/types';

export function Decisions() {
  const api = useApi();
  const qc = useQueryClient();
  const sel = useZoneSelection();
  const now = useNow();
  const zone = sel.zone;
  const me = useMe().data;
  const canOperate = canZone(me, zone, 'operator');
  const [source, setSource] = useState('');
  const [enforced, setEnforced] = useState('');
  const [cursors, setCursors] = useState<(number | undefined)[]>([undefined]);
  const filter: DecisionFilter = {
    source: source || undefined,
    enforced: enforced === '' ? undefined : enforced === 'true',
  };
  const cur = cursors[cursors.length - 1];
  const q = useQuery({
    queryKey: ['decisions', zone, source, enforced, cur],
    queryFn: () => api.decisions(zone!, filter, cur),
    enabled: !!zone,
  });
  const reset = () => setCursors([undefined]);
  const remove = useMutation({
    mutationFn: (id: string) => api.removeDecision(zone!, id),
    onSettled: () => qc.invalidateQueries({ queryKey: ['decisions', zone] }),
  });

  const [kind, setKind] = useState<'block' | 'allow'>('block');
  const [target, setTarget] = useState('');
  const [ttl, setTtl] = useState('1');
  const [unit, setUnit] = useState<TtlUnit>('h');
  const [reason, setReason] = useState('');
  const secs = ttlSecs(ttl, unit);
  const create = useMutation<BlockResponse | AllowResponse>({
    mutationFn: () =>
      kind === 'block' ? api.block(zone!, target.trim(), secs!, reason.trim()) : api.allow(zone!, target.trim(), secs!, reason.trim()),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['decisions', zone] }),
  });
  const result = create.data;
  const cutOut = result && 'cut_out' in result ? result.cut_out : [];
  const removed = result && 'removed_blocks' in result ? result.removed_blocks : [];

  return (
    <>
      <PageHeader title="Decisions">
        <ZoneSelect sel={sel} />
      </PageHeader>
      {canOperate && (
      <section className="card">
        <h3>Manuell sperren / freigeben</h3>
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <Field label="Aktion">
            <select value={kind} onChange={(e) => setKind(e.target.value as 'block' | 'allow')}>
              <option value="block">Block</option>
              <option value="allow">Allow</option>
            </select>
          </Field>
          <Field label="Ziel (IP oder CIDR)">
            <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="203.0.113.7 oder 2001:db8::/64" required />
          </Field>
          <Field label="Dauer">
            <input type="number" min="1" value={ttl} onChange={(e) => setTtl(e.target.value)} />
          </Field>
          <Field label="Einheit">
            <select value={unit} onChange={(e) => setUnit(e.target.value as TtlUnit)}>
              <option value="m">Minuten</option>
              <option value="h">Stunden</option>
              <option value="d">Tage</option>
            </select>
          </Field>
          <Field label="Begründung (Pflicht bei breiten Netzen)">
            <input value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <button type="submit" className="primary" disabled={!zone || !target.trim() || secs === null || create.isPending}>
            {kind === 'block' ? 'Sperren' : 'Freigeben'}
          </button>
        </form>
        <ErrorView error={create.error} />
        {create.isSuccess && (
          <Notice kind="ok">
            Gespeichert.
            {cutOut.length > 0 && <> Geschützte Bereiche ausgeschnitten: <code>{cutOut.join(', ')}</code>.</>}
            {removed.length > 0 && <> Entfernte Blocks: {removed.length}.</>}
          </Notice>
        )}
      </section>
      )}
      <section className="card">
        <h3>Aktive Decisions</h3>
        <div className="inline-form">
          <Field label="Quelle">
            <select value={source} onChange={(e) => { setSource(e.target.value); reset(); }}>
              <option value="">alle</option>
              <option>local</option>
              <option>peer</option>
              <option>community</option>
              <option>manual</option>
            </select>
          </Field>
          <Field label="Durchgesetzt">
            <select value={enforced} onChange={(e) => { setEnforced(e.target.value); reset(); }}>
              <option value="">alle</option>
              <option value="true">ja</option>
              <option value="false">nur beobachtet</option>
            </select>
          </Field>
        </div>
        {zone && <Loading q={q} />}
        <ErrorView error={remove.error} />
        {q.data && (
          <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Ziel</th><th>Aktion</th><th>Quelle</th><th>Score</th><th>Szenarien</th><th>Ablauf</th><th>Durchgesetzt</th><th className="num">Version</th>{canOperate && <th />}</tr>
            </thead>
            <tbody>
              {q.data.decisions.length === 0 && <tr><td colSpan={canOperate ? 9 : 8} className="muted">Keine Decisions.</td></tr>}
              {q.data.decisions.map((d) => (
                <tr key={d.decision_id}>
                  <td><code>{d.target}</code></td>
                  <td>{d.action}{d.override_class === 'admin_wide' ? ' (breit)' : ''}</td>
                  <td>{d.source}</td>
                  <td className="num">{d.score.toFixed(2)}</td>
                  <td>{d.scenarios.join(', ')}</td>
                  <td><TimeLeft createdMs={d.created_at_ms} expiresMs={d.expires_at_ms} now={now} /></td>
                  <td>{d.enforced ? 'ja' : 'nein'}</td>
                  <td className="num">{d.version}</td>
                  {canOperate && (
                    <td><ConfirmButton label="Entfernen" confirmLabel="Ja, entfernen" danger onConfirm={() => remove.mutate(d.decision_id)} /></td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
        <Pager
          hasPrev={cursors.length > 1}
          hasNext={q.data?.next_after_version != null}
          onPrev={() => setCursors((c) => c.slice(0, -1))}
          onNext={() => q.data?.next_after_version != null && setCursors((c) => [...c, q.data!.next_after_version!])}
        />
      </section>
    </>
  );
}
