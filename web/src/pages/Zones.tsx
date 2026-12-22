import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { DryRunForm, ErrorView, Field, Loading, Notice, PageHeader, Time } from '../components/common';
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
      <PageHeader title="Zonen" />
      {canMaster(me, 'admin') && (
        <section className="card">
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
          <Field label="Neue Zone (a-z, 0-9, -)">
            <input value={newId} onChange={(e) => setNewId(e.target.value)} />
          </Field>
          <button type="submit" className="primary" disabled={!ZONE_RE.test(newId) || create.isPending}>Zone anlegen (Standard-Policy)</button>
        </form>
        </section>
      )}
      <ErrorView error={create.error ?? dry.error} />
      <Loading q={zones} />
      <div className="stack">
      {zones.data?.map((z) => (
        <section key={z.zone_id} className="card stack-tight">
          <h3>
            {z.zone_id} {z.dry_run && <span className="badge warn">Dry-Run{z.dry_run_until_ms ? ` bis ${fmtTime(z.dry_run_until_ms)}` : ''}</span>}
          </h3>
          <p className="meta">Angelegt <Time ms={z.created_at_ms} /> · Version {z.version}</p>
          {canZone(me, z.zone_id, 'admin') && (
            <>
              <h4>Zonen-Dry-Run</h4>
              <DryRunForm current={z.dry_run} pending={dry.isPending} onSubmit={(enabled, until) => dry.mutate({ zone: z.zone_id, enabled, until })} />
              <button type="button" onClick={() => setOpen(open === z.zone_id ? null : z.zone_id)}>
                {open === z.zone_id ? 'Policy schließen' : 'Policy bearbeiten'}
              </button>
              {open === z.zone_id && <PolicyEditor zone={z.zone_id} />}
            </>
          )}
        </section>
      ))}
      {zones.data?.length === 0 && <Notice>Noch keine Zonen.</Notice>}
      </div>
    </>
  );
}
