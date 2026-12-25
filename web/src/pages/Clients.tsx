import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Fragment, useState } from 'react';
import { useApi } from '../api/ApiProvider';
import { Link } from 'react-router-dom';
import { ConfirmButton, DryRunForm, ErrorView, Loading, Notice, PageHeader, Time } from '../components/common';
import { RangeSelect } from '../components/charts';
import { ZoneSelect } from '../components/ZoneSelect';
import { EnforcerCell } from '../components/EnforcerReport';
import { useMe, useRange, useZoneSeries, useZoneSelection } from '../lib/queries';
import { fmtInt } from '../lib/format';
import { canZone } from '../lib/permissions';
import { fmtTime, STATUS_LABEL } from '../lib/format';
import { maxTrustOf, parseStartTrust } from '../lib/trust';
import { adjustWarning } from '../lib/adjust';

/**
 * Approval for admins: same confirmation as `ConfirmButton`, plus an optional starting trust.
 * Operators get the plain `ConfirmButton` (the field is not shown for them).
 */
function ApproveButton({ maxTrust, onConfirm }: { maxTrust: number | undefined; onConfirm: (trust: number | undefined) => void }) {
  const [asking, setAsking] = useState(false);
  const [text, setText] = useState('');
  const [error, setError] = useState<string | null>(null);
  if (!asking)
    return (
      <button type="button" className="approve" onClick={() => setAsking(true)}>
        Freigeben
      </button>
    );
  const reset = () => {
    setAsking(false);
    setText('');
    setError(null);
  };
  const submit = () => {
    const r = parseStartTrust(text, maxTrust);
    if (!r.ok) {
      setError(r.error);
      return;
    }
    reset();
    onConfirm(r.value);
  };
  return (
    <span className="confirm" role="group" aria-label="Freigeben bestätigen">
      <label className="field">
        <span>Start-Vertrauen (optional)</span>
        <input
          type="number"
          inputMode="decimal"
          step="any"
          min="0"
          max={maxTrust}
          value={text}
          aria-invalid={error !== null}
          onChange={(e) => {
            setText(e.target.value);
            setError(null);
          }}
        />
      </label>
      <small className="meta">
        {maxTrust === undefined
          ? 'Größer als 0, höchstens der max. Trust der Zone. Leer = Standard der Zone.'
          : `Größer als 0, höchstens ${maxTrust}. Leer = Standard der Zone. Ein höherer Start-Wert gibt dem Client von Anfang an mehr Gewicht.`}
      </small>
      {error && <small role="alert" className="field-error">{error}</small>}
      <button type="button" className="primary" onClick={submit}>
        Ja, freigeben
      </button>
      <button type="button" onClick={reset}>
        Abbrechen
      </button>
    </span>
  );
}

/** Signal count of one client: a missing client has no signals in the range, unless the range is not recorded yet. */
function countCell(value: number | undefined, recorded: boolean): string {
  if (value !== undefined) return fmtInt(value);
  return recorded ? '0' : '–';
}

export function Clients() {
  const api = useApi();
  const qc = useQueryClient();
  const sel = useZoneSelection();
  const zone = sel.zone;
  const me = useMe().data;
  const canOperate = canZone(me, zone, 'operator');
  const canAdmin = canZone(me, zone, 'admin');
  const [dryFor, setDryFor] = useState<string | null>(null);
  const [range, setRange] = useRange();
  const list = useQuery({ queryKey: ['clients', zone], queryFn: () => api.clients(zone!), enabled: !!zone });
  const series = useZoneSeries(zone, range);
  const signals = new Map((series.data?.clients ?? []).map((c) => [c.client_id, c]));
  // Before the recording started the count is unknown, not zero.
  const countRecorded = series.data !== undefined && series.data.since_ms <= series.data.from_ms;
  // Only needed for the starting-trust range; shares the cache with the policy editor.
  const policy = useQuery({ queryKey: ['policy', zone], queryFn: () => api.policy(zone!), enabled: !!zone && canAdmin });
  const maxTrust = maxTrustOf(policy.data);
  const act = useMutation({
    mutationFn: async (a: { op: 'approve' | 'suspend' | 'unsuspend' | 'remove' | 'protect'; id: string; trust?: number; address?: string; expected?: string }) => {
      if (a.op === 'approve') return api.approveClient(zone!, a.id, a.trust, a.expected);
      if (a.op === 'protect') return api.confirmClientAddress(zone!, a.id, a.address ?? '');
      if (a.op === 'suspend') return api.suspendClient(zone!, a.id);
      if (a.op === 'unsuspend') return api.unsuspendClient(zone!, a.id);
      return api.removeClient(zone!, a.id);
    },
    onSettled: () => qc.invalidateQueries({ queryKey: ['clients', zone] }),
  });
  const dry = useMutation({
    mutationFn: (a: { id: string; enabled: boolean; until?: number }) => api.clientDryRun(zone!, a.id, a.enabled, a.until),
    onSuccess: () => setDryFor(null),
    onSettled: () => qc.invalidateQueries({ queryKey: ['clients', zone] }),
  });
  const cols = canOperate ? 9 : 6;
  return (
    <>
      <PageHeader title="Clients">
        <ZoneSelect sel={sel} />
        <RangeSelect value={range} onChange={setRange} />
      </PageHeader>
      {zone && <Loading q={list} />}
      <ErrorView error={act.error ?? dry.error} />
      {act.isSuccess && adjustWarning(act.data) && <Notice kind="warn">{adjustWarning(act.data)}</Notice>}
      {list.data && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                {canOperate && <th>Version</th>}
                <th>Status</th>
                <th className="num">Trust</th>
                <th>Zuletzt gesehen</th>
                <th className="num">Signale</th>
                <th>Adresse</th>
                {canOperate && <th>Enforcer</th>}
                {canOperate && <th>Aktionen</th>}
              </tr>
            </thead>
            <tbody>
              {list.data.length === 0 && (
                <tr>
                  <td colSpan={cols} className="cell-empty">
                    Keine Clients.
                  </td>
                </tr>
              )}
              {list.data.map((c) => (
                <Fragment key={c.client_id}>
                  <tr>
                    <td>
                      <Link className="link" to={`/clients/${encodeURIComponent(zone!)}/${encodeURIComponent(c.client_id)}`}>
                        <code>{c.client_id}</code>
                      </Link>
                      <small className="meta">{c.kind}</small>
                    </td>
                    {canOperate && (
                      <td>
                        {c.version ? (
                          <>
                            <code>{c.version}</code>
                          </>
                        ) : (
                          <>
                            <span aria-hidden="true">–</span>
                            <span className="visually-hidden">Keine Version gemeldet, der Client ist älter als 0.4.0.</span>
                          </>
                        )}
                      </td>
                    )}
                    <td>
                      <span className={`badge ${c.status}`}>{STATUS_LABEL[c.status] ?? c.status}</span>
                      {c.dry_run && (
                        <>
                          {' '}
                          <span className="badge warn">Dry-Run</span>
                          {c.dry_run_until_ms && <small className="meta">bis {fmtTime(c.dry_run_until_ms)}</small>}
                        </>
                      )}
                    </td>
                    <td className="num">{c.trust.toFixed(2)}</td>
                    <td>
                      <Time ms={c.last_seen_ms} />
                    </td>
                    <td className="num">
                      {countCell(signals.get(c.client_id)?.accepted, countRecorded)}
                      {(signals.get(c.client_id)?.rejected ?? 0) > 0 && <small className="meta">{fmtInt(signals.get(c.client_id)!.rejected)} abgelehnt</small>}
                    </td>
                    <td>
                      {c.last_addr ? <code>{c.last_addr}</code> : '–'}
                      {c.status === 'pending' && c.last_addr && <small className="meta">Freigabe gilt nur für diese Adresse.</small>}
                    </td>
                    {canOperate && (
                      <td>
                        <EnforcerCell client={c} />
                      </td>
                    )}
                    {canOperate && (
                      <td>
                        <div className="row-actions">
                          {/* The master approves only clients that are pending */}
                          {c.status === 'pending' &&
                            (canAdmin ? (
                              <ApproveButton maxTrust={maxTrust} onConfirm={(trust) => act.mutate({ op: 'approve', id: c.client_id, trust, expected: c.last_addr ?? undefined })} />
                            ) : (
                              <ConfirmButton label="Freigeben" className="approve" confirmLabel="Ja, freigeben" onConfirm={() => act.mutate({ op: 'approve', id: c.client_id, expected: c.last_addr ?? undefined })} />
                            ))}
                          {c.status !== 'suspended' && (
                            <ConfirmButton label="Sperren" confirmLabel="Ja, sperren" danger onConfirm={() => act.mutate({ op: 'suspend', id: c.client_id })} />
                          )}
                          {c.status === 'suspended' && (
                            <ConfirmButton label="Entsperren" confirmLabel="Ja, entsperren" onConfirm={() => act.mutate({ op: 'unsuspend', id: c.client_id })} />
                          )}
                          <ConfirmButton label="Entfernen" confirmLabel="Ja, entfernen" danger onConfirm={() => act.mutate({ op: 'remove', id: c.client_id })} />
                          {canAdmin && (
                            <button type="button" onClick={() => setDryFor(dryFor === c.client_id ? null : c.client_id)}>
                              Dry-Run
                            </button>
                          )}
                        </div>
                        {canAdmin && dryFor === c.client_id && (
                          <DryRunForm current={c.dry_run} pending={dry.isPending} onSubmit={(enabled, until) => dry.mutate({ id: c.client_id, enabled, until })} />
                        )}
                      </td>
                    )}
                  </tr>
                  {c.address_alarm_open && (
                    <tr className="alarm-row">
                      <td colSpan={cols}>
                        <div className="alarm">
                          <span>
                            Adresse geändert: bestehende Blöcke bleiben, bis die Adresse bestätigt wird. Bisher bestätigt: {c.confirmed_address ?? 'keine'}. Blöcke, die{' '}
                            {c.last_addr} abdecken: {c.covering_blocks ?? 0}.
                          </span>
                          {canOperate && c.last_addr && (
                            <ConfirmButton
                              label="Adresse bestätigen"
                              confirmLabel="Ja, Adresse bestätigen"
                              onConfirm={() => act.mutate({ op: 'protect', id: c.client_id, address: c.last_addr ?? undefined })}
                            />
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
