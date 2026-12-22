import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Field, Loading, Notice, PageHeader } from '../components/common';
import { ZoneSelect } from '../components/ZoneSelect';
import { useMe, useZoneSelection } from '../lib/queries';
import { canMaster, canZone } from '../lib/permissions';
import { splitLines } from '../lib/format';

export function Allowlists() {
  const api = useApi();
  const qc = useQueryClient();
  const sel = useZoneSelection();
  const me = useMe().data;
  const [scope, setScope] = useState<'zone' | 'global'>('zone');
  const zone = scope === 'zone' ? sel.zone : null;
  // Reading and writing require the same permission: global admin@master, zone from operator.
  const allowed = scope === 'global' ? canMaster(me, 'admin') : canZone(me, sel.zone, 'operator');
  const enabled = allowed && (scope === 'global' || !!sel.zone);
  const key = ['allowlist', scope, zone];
  const q = useQuery({ queryKey: key, queryFn: () => api.allowlist(zone), enabled });
  const [draft, setDraft] = useState<{ key: string; text: string } | null>(null);
  const [reason, setReason] = useState('');
  const keyStr = JSON.stringify(key);
  const text = draft && draft.key === keyStr ? draft.text : (q.data?.entries ?? []).join('\n');
  const save = useMutation({
    mutationFn: () => api.putAllowlist(zone, splitLines(text), reason.trim()),
    onSuccess: () => {
      setDraft(null);
      setReason('');
      return qc.invalidateQueries({ queryKey: ['allowlist'] });
    },
  });
  return (
    <>
      <PageHeader title="Allowlists">
        {scope === 'zone' && <ZoneSelect sel={sel} />}
      </PageHeader>
      <div className="inline-form">
        <Field label="Geltungsbereich">
          <select value={scope} onChange={(e) => setScope(e.target.value as 'zone' | 'global')}>
            <option value="zone">Zone</option>
            {canMaster(me, 'admin') && <option value="global">Global</option>}
          </select>
        </Field>
      </div>
      {!allowed && <Notice kind="warn">Fehlende Berechtigung für diese Allowlist.</Notice>}
      {enabled && <Loading q={q} />}
      {q.data && (
        <form
          className="card stack-tight"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <Field label="Einträge (IP oder CIDR, eine je Zeile)">
            <textarea rows={10} value={text} onChange={(e) => setDraft({ key: keyStr, text: e.target.value })} spellCheck={false} />
          </Field>
          <Field label="Begründung (Pflicht für breite Einträge, nur admin)">
            <input value={reason} onChange={(e) => setReason(e.target.value)} />
          </Field>
          <button type="submit" className="primary" disabled={save.isPending}>Speichern (ersetzt die Liste)</button>
        </form>
      )}
      <ErrorView error={save.error} />
      {save.isSuccess && <Notice kind="ok">Gespeichert.</Notice>}
    </>
  );
}
