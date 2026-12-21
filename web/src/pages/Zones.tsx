import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { DryRunForm, ErrorView, Field, Loading, Notice } from '../components/common';
import { useMe, useZones } from '../lib/queries';
import { canMaster, canZone } from '../lib/permissions';
import { fmtTime } from '../lib/format';
import { PolicyEditor } from './PolicyEditor';

const ZONE_RE = /^[a-z0-9-]{1,64}$/;

export function Zones() {
  const api = useApi();
  const qc = useQueryClient();
  const zones = useZones();
  const me = useMe().data;
  const [open, setOpen] = useState<string | null>(null);
  const [newId, setNewId] = useState('');
  const create = useMutation({
    mutationFn: () => api.createZone(newId),
    onSuccess: () => {
      setNewId('');
      return qc.invalidateQueries({ queryKey: ['zones'] });
    },
  });
  const dry = useMutation({
    mutationFn: (a: { zone: string; enabled: boolean; until?: number }) => api.zoneDryRun(a.zone, a.enabled, a.until),
    onSettled: () => qc.invalidateQueries({ queryKey: ['zones'] }),
  });
  return (
    <>
      <h2>Zonen</h2>
      {canMaster(me, 'admin') && (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <Field label="Neue Zone (a-z, 0-9, -)">
            <input value={newId} onChange={(e) => setNewId(e.target.value)} />
          </Field>
          <button type="submit" disabled={!ZONE_RE.test(newId) || create.isPending}>Zone anlegen (Standard-Policy)</button>
        </form>
      )}
      <ErrorView error={create.error ?? dry.error} />
      <Loading q={zones} />
      {zones.data?.map((z) => (
        <section key={z.zone_id} className="card">
          <h3>
            {z.zone_id} {z.dry_run && <span className="badge warn">Dry-Run{z.dry_run_until ? ` bis ${fmtTime(z.dry_run_until)}` : ''}</span>}
          </h3>
          <p className="muted">Angelegt {fmtTime(z.created_at)} · Version {z.version}</p>
          {canZone(me, z.zone_id, 'admin') && (
            <>
              <h4>Zonen-Dry-Run</h4>
              <DryRunForm current={z.dry_run} pending={dry.isPending} onSubmit={(enabled, until) => dry.mutate({ zone: z.zone_id, enabled, until })} />
              <button type="button" onClick={() => setOpen(open === z.zone_id ? null : z.zone_id)}>
                {open === z.zone_id ? 'Policy schliessen' : 'Policy bearbeiten'}
              </button>
              {open === z.zone_id && <PolicyEditor zone={z.zone_id} />}
            </>
          )}
        </section>
      ))}
      {zones.data?.length === 0 && <Notice>Noch keine Zonen.</Notice>}
    </>
  );
}
