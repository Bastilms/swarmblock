import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, Notice, PageHeader, Time } from '../components/common';
import { ZoneSelect } from '../components/ZoneSelect';
import { useMe, useZoneSelection } from '../lib/queries';
import { canMaster, canZone } from '../lib/permissions';
import { fmtInt, splitLines } from '../lib/format';
import { adjustWarning } from '../lib/adjust';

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
      {save.isSuccess && (adjustWarning(save.data?.adjust) ? (
        <Notice kind="warn">{adjustWarning(save.data?.adjust)}</Notice>
      ) : (
        <Notice kind="ok">Gespeichert.</Notice>
      ))}
      {canMaster(me, 'viewer') && <KnownServices canConfirm={canMaster(me, 'admin')} />}
    </>
  );
}

/** Known services: lists downloaded from vendors (ADR-0016). A pending state needs confirmation. */
function KnownServices({ canConfirm }: { canConfirm: boolean }) {
  const api = useApi();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['known-services'], queryFn: () => api.knownServices() });
  const approve = useMutation({
    mutationFn: (s: { name: string; hash: string }) => api.confirmKnownService(s.name, s.hash),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['known-services'] }),
  });
  return (
    <section className="card stack-tight">
      <h2>Bekannte Dienste</h2>
      <p className="muted">Listen von Anbietern (CDNs, Suchmaschinen-Crawler, Root-Server). Ihre Adressen werden nicht blockiert. Große Änderungen gelten erst nach Bestätigung.</p>
      <Loading q={q} />
      {q.data && q.data.length === 0 && <p className="muted">Keine Dienste konfiguriert.</p>}
      {q.data && q.data.length > 0 && (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Dienst</th>
                <th>Geltungsbereich</th>
                <th className="num">Einträge</th>
                <th>Letzte Aktualisierung</th>
                <th>Letzter Fehler</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {q.data.map((s) => (
                <tr key={s.name}>
                  <td>{s.name}</td>
                  <td>{s.scope === 'global' ? 'alle Zonen' : 'Community'}</td>
                  <td className="num">{s.entries}</td>
                  <td>
                    <Time ms={s.last_success_ms} />
                  </td>
                  <td>{s.last_error ?? '–'}</td>
                  <td>
                    {s.pending && (
                      <details>
                        <summary>
                          Ausstehend: {s.pending.entries} Einträge, +{s.pending.added.length} / −{s.pending.removed.length}
                        </summary>
                        <p className="muted">
                          Prüfsumme <code>{s.pending.hash.slice(0, 12)}</code>
                        </p>
                        <p>
                          IPv4-Adressen: {fmtInt(s.pending.ipv4_before)} → {fmtInt(s.pending.ipv4_after)}
                        </p>
                        {s.pending.added.length > 0 && (
                          <>
                            <p>Hinzu ({s.pending.added.length}):</p>
                            <pre>{s.pending.added.join('\n')}</pre>
                          </>
                        )}
                        {s.pending.removed.length > 0 && (
                          <>
                            <p>Entfernt ({s.pending.removed.length}):</p>
                            <pre>{s.pending.removed.join('\n')}</pre>
                          </>
                        )}
                      </details>
                    )}
                    {s.pending && canConfirm && (
                      <ConfirmButton
                        label="Übernehmen"
                        confirmLabel="Ja, übernehmen"
                        onConfirm={() => s.pending && approve.mutate({ name: s.name, hash: s.pending.hash })}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ErrorView error={approve.error} />
      {approve.isSuccess && <Notice kind="ok">Übernommen.</Notice>}
    </section>
  );
}
