import { useState, type FormEvent } from 'react';
import { useMutation } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Field, SecretOnce } from '../components/common';
import { ZoneSelect } from '../components/ZoneSelect';
import { useZoneSelection } from '../lib/queries';
import { fmtTime, ttlSecs, type TtlUnit } from '../lib/format';

export function Enrollment() {
  const api = useApi();
  const sel = useZoneSelection();
  const [kind, setKind] = useState('client');
  const [ttl, setTtl] = useState('1');
  const [unit, setUnit] = useState<TtlUnit>('h');
  const secs = ttlSecs(ttl, unit);
  const tooLong = secs !== null && secs > 7 * 86400;
  // The token only lives in component state, never in the mutation cache.
  const [secret, setSecret] = useState<{ token: string; expires_at_ms: number } | null>(null);
  const m = useMutation({ mutationFn: () => api.enrollmentToken(sel.zone!, kind, secs!), gcTime: 0 });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setSecret(null);
    m.mutate(undefined, { onSuccess: (r) => { setSecret({ token: r.token, expires_at_ms: r.expires_at_ms }); m.reset(); } });
  };
  return (
    <>
      <h2>Enrollment-Tokens</h2>
      <ZoneSelect sel={sel} />
      <form onSubmit={submit} className="inline-form">
        <Field label="Art">
          <select value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="client">client</option>
            <option value="bouncer">bouncer</option>
          </select>
        </Field>
        <Field label="Gueltigkeit (max. 7 Tage)">
          <input type="number" min="1" value={ttl} onChange={(e) => setTtl(e.target.value)} />
        </Field>
        <Field label="Einheit">
          <select value={unit} onChange={(e) => setUnit(e.target.value as TtlUnit)}>
            <option value="m">Minuten</option>
            <option value="h">Stunden</option>
            <option value="d">Tage</option>
          </select>
        </Field>
        <button type="submit" disabled={!sel.zone || secs === null || tooLong || m.isPending}>Token erzeugen</button>
        {tooLong && <span className="field-error">Hoechstens 7 Tage.</span>}
      </form>
      <ErrorView error={m.error} />
      {secret && (
        <>
          <SecretOnce label="Enrollment-Token" value={secret.token} onDismiss={() => setSecret(null)} />
          <p className="muted">Laeuft ab: {fmtTime(secret.expires_at_ms)}</p>
        </>
      )}
    </>
  );
}
