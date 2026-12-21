import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, DryRunForm, ErrorView, Loading } from '../components/common';
import { ZoneSelect } from '../components/ZoneSelect';
import { useMe, useZoneSelection } from '../lib/queries';
import { canZone } from '../lib/permissions';
import { fmtTime } from '../lib/format';
import { useState } from 'react';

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
  const act = useMutation({
    mutationFn: async (a: { op: 'approve' | 'suspend' | 'remove'; id: string }) => {
      if (a.op === 'approve') return api.approveClient(zone!, a.id);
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
            <tr><th>ID</th><th>Art</th><th>Status</th><th>Trust</th><th>Dry-Run</th><th>Zuletzt gesehen</th><th>Adresse</th>{canOperate && <th>Aktionen</th>}</tr>
          </thead>
          <tbody>
            {list.data.length === 0 && <tr><td colSpan={canOperate ? 8 : 7} className="muted">Keine Clients.</td></tr>}
            {list.data.map((c) => (
              <tr key={c.client_id}>
                <td><code>{c.client_id}</code></td>
                <td>{c.kind}</td>
                <td><span className={`badge ${c.status}`}>{c.status}</span></td>
                <td>{c.trust.toFixed(2)}</td>
                <td>{c.dry_run ? `an${c.dry_run_until ? ` bis ${fmtTime(c.dry_run_until)}` : ''}` : 'aus'}</td>
                <td>{fmtTime(c.last_seen)}</td>
                <td>{c.last_addr ?? '–'}</td>
                {canOperate && (
                <td className="actions">
                  {c.status !== 'active' && (
                    <ConfirmButton label="Freigeben" confirmLabel="Ja, freigeben" onConfirm={() => act.mutate({ op: 'approve', id: c.client_id })} />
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
