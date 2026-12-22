import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, PageHeader, SecretOnce, Time } from '../components/common';
import { TimeLeft } from '../components/TimeLeft';
import { ttlSecs } from '../lib/format';
import { useNow, useZones } from '../lib/queries';

const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function ApiTokens() {
  const api = useApi();
  const qc = useQueryClient();
  const zones = useZones();
  const now = useNow();
  const list = useQuery({ queryKey: ['api-tokens'], queryFn: () => api.apiTokens() });
  const [name, setName] = useState('');
  const [role, setRole] = useState('viewer');
  const [scope, setScope] = useState('master');
  const [days, setDays] = useState('30');
  const secs = ttlSecs(days, 'd');
  const valid = NAME_RE.test(name) && secs !== null && secs <= 365 * 86400;
  // The token only lives in component state, never in the mutation cache.
  const [secret, setSecret] = useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => api.createApiToken({ name, role, scope, ttl_secs: secs! }),
    gcTime: 0,
    onSettled: () => qc.invalidateQueries({ queryKey: ['api-tokens'] }),
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeApiToken(id),
    onSettled: () => qc.invalidateQueries({ queryKey: ['api-tokens'] }),
  });
  return (
    <>
      <PageHeader title="API-Tokens" />
      <p className="meta">Erfordert die Rolle admin.</p>
      <form
        className="card inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setSecret(null);
          create.mutate(undefined, { onSuccess: (r) => { setSecret(r.token); create.reset(); } });
        }}
      >
        <Field label="Name">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="ops-readonly" />
        </Field>
        <Field label="Rolle">
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option>viewer</option>
            <option>operator</option>
            <option>admin</option>
          </select>
        </Field>
        <Field label="Scope">
          <select value={scope} onChange={(e) => setScope(e.target.value)}>
            <option value="master">master</option>
            {(zones.data ?? []).map((z) => (
              <option key={z.zone_id} value={`zone:${z.zone_id}`}>zone:{z.zone_id}</option>
            ))}
          </select>
        </Field>
        <Field label="Gültigkeit (Tage, max. 365)">
          <input type="number" min="1" max="365" value={days} onChange={(e) => setDays(e.target.value)} />
        </Field>
        <button type="submit" className="primary" disabled={!valid || create.isPending}>Token erzeugen</button>
        {name && !NAME_RE.test(name) && <span className="field-error">Name: [a-z0-9][a-z0-9._-]{'{0,63}'}</span>}
      </form>
      <ErrorView error={create.error ?? revoke.error} />
      {secret && <SecretOnce label="API-Token" value={secret} onDismiss={() => setSecret(null)} />}
      <Loading q={list} />
      {list.data && (
        <div className="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Rolle</th><th>Scope</th><th>Ablauf</th><th>Zuletzt genutzt</th><th>Status</th><th /></tr></thead>
          <tbody>
            {list.data.map((t) => (
              <tr key={t.token_id}>
                <td>{t.name}</td>
                <td>{t.role}</td>
                <td>{t.scope}</td>
                <td><TimeLeft createdMs={t.created_at_ms} expiresMs={t.expires_at_ms} now={now} /></td>
                <td><Time ms={t.last_used_at_ms} /></td>
                <td>{t.revoked_at_ms ? <>widerrufen <Time ms={t.revoked_at_ms} /></> : <span className="badge active">aktiv</span>}</td>
                <td>
                  {!t.revoked_at_ms && (
                    <ConfirmButton label="Widerrufen" confirmLabel="Ja, widerrufen" danger onConfirm={() => revoke.mutate(t.token_id)} />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
    </>
  );
}
