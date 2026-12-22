import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, DryRunForm, ErrorView, Loading } from '../components/common';
import { ZoneSelect } from '../components/ZoneSelect';
import { EnforcerCell } from '../components/EnforcerReport';
import { useMe, useZoneSelection } from '../lib/queries';
import { canZone } from '../lib/permissions';
import { fmtTime } from '../lib/format';
import { maxTrustOf, parseStartTrust } from '../lib/trust';
import { useState } from 'react';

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
      <button type="button" onClick={() => setAsking(true)}>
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
    <span className="confirm" role="group" aria-label="Freigeben bestaetigen">
      <label>
        Start-Vertrauen (optional)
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
      <small className="muted">
        {maxTrust === undefined
          ? 'Groesser als 0, hoechstens der max. Trust der Zone. Leer = Standard der Zone.'
          : `Groesser als 0, hoechstens ${maxTrust}. Leer = Standard der Zone. Ein hoeherer Start-Wert gibt dem Client von Anfang an mehr Gewicht.`}
      </small>
      {error && <small role="alert">{error}</small>}
      <button type="button" className="danger" onClick={submit}>
        Ja, freigeben
      </button>
      <button type="button" onClick={reset}>
        Abbrechen
      </button>
    </span>
  );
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
  const list = useQuery({ queryKey: ['clients', zone], queryFn: () => api.clients(zone!), enabled: !!zone });
  // Only needed for the starting-trust range; shares the cache with the policy editor.
  const policy = useQuery({ queryKey: ['policy', zone], queryFn: () => api.policy(zone!), enabled: !!zone && canAdmin });
  const maxTrust = maxTrustOf(policy.data);
  const act = useMutation({
    mutationFn: async (a: { op: 'approve' | 'suspend' | 'remove' | 'protect'; id: string; trust?: number; address?: string; expected?: string }) => {
      if (a.op === 'approve') return api.approveClient(zone!, a.id, a.trust, a.expected);
      if (a.op === 'protect') return api.confirmClientAddress(zone!, a.id, a.address ?? '');
      if (a.op === 'suspend') return api.suspendClient(zone!, a.id);
      return api.removeClient(zone!, a.id);
    },
    onSettled: () => qc.invalidateQueries({ queryKey: ['clients', zone] }),
  });
  const dry = useMutation({
    mutationFn: (a: { id: string; enabled: boolean; until?: number }) => api.clientDryRun(zone!, a.id, a.enabled, a.until),
    onSuccess: () => setDryFor(null),
    onSettled: () => qc.invalidateQueries({ queryKey: ['clients', zone] }),
  });
  return (
    <>
      <h2>Clients</h2>
      <ZoneSelect sel={sel} />
      {zone && <Loading q={list} />}
      <ErrorView error={act.error ?? dry.error} />
      {list.data && (
        <table>
          <thead>
            <tr><th>ID</th><th>Art</th><th>Status</th><th>Trust</th><th>Dry-Run</th><th>Zuletzt gesehen</th><th>Adresse</th>{canOperate && <th>Enforcer</th>}{canOperate && <th>Aktionen</th>}</tr>
          </thead>
          <tbody>
            {list.data.length === 0 && <tr><td colSpan={canOperate ? 9 : 7} className="muted">Keine Clients.</td></tr>}
            {list.data.map((c) => (
              <tr key={c.client_id}>
                <td><code>{c.client_id}</code></td>
                <td>{c.kind}</td>
                <td><span className={`badge ${c.status}`}>{c.status}</span></td>
                <td>{c.trust.toFixed(2)}</td>
                <td>{c.dry_run ? `an${c.dry_run_until ? ` bis ${fmtTime(c.dry_run_until)}` : ''}` : 'aus'}</td>
                <td>{fmtTime(c.last_seen)}</td>
                <td>
                  {c.last_addr ?? '–'}
                  {c.status !== 'active' && c.last_addr && <div className="muted">Freigabe gilt nur fuer diese Adresse.</div>}
                  {c.address_alarm_open && (
                    <div className="muted">Adresse geändert: bestehende Blöcke bleiben, bis die Adresse bestätigt wird.</div>
                  )}
                </td>
                {canOperate && <td><EnforcerCell client={c} /></td>}
                {canOperate && (
                <td className="actions">
                  {c.status !== 'active' && (canAdmin ? (
                    <ApproveButton maxTrust={maxTrust} onConfirm={(trust) => act.mutate({ op: 'approve', id: c.client_id, trust, expected: c.last_addr ?? undefined })} />
                  ) : (
                    <ConfirmButton label="Freigeben" confirmLabel="Ja, freigeben" onConfirm={() => act.mutate({ op: 'approve', id: c.client_id, expected: c.last_addr ?? undefined })} />
                  ))}
                  {c.address_alarm_open && c.last_addr && (
                    <>
                      <ConfirmButton
                        label="Adresse bestätigen"
                        confirmLabel="Ja, Adresse bestätigen"
                        onConfirm={() => act.mutate({ op: 'protect', id: c.client_id, address: c.last_addr ?? undefined })}
                      />
                      <div className="muted">
                        Bisher bestätigt: {c.confirmed_address ?? 'keine'}. Blöcke, die {c.last_addr} abdecken: {c.covering_blocks ?? 0}.
                      </div>
                    </>
                  )}
                  {c.status !== 'suspended' && (
                    <ConfirmButton label="Sperren" confirmLabel="Ja, sperren" danger onConfirm={() => act.mutate({ op: 'suspend', id: c.client_id })} />
                  )}
                  <ConfirmButton label="Entfernen" confirmLabel="Ja, entfernen" danger onConfirm={() => act.mutate({ op: 'remove', id: c.client_id })} />
                  {canAdmin && (
                    <button type="button" onClick={() => setDryFor(dryFor === c.client_id ? null : c.client_id)}>Dry-Run</button>
                  )}
                  {canAdmin && dryFor === c.client_id && (
                    <DryRunForm current={c.dry_run} pending={dry.isPending} onSubmit={(enabled, until) => dry.mutate({ id: c.client_id, enabled, until })} />
                  )}
                </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
