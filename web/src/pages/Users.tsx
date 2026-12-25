import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, PageHeader, SecretOnce, Time } from '../components/common';
import { useMe, useZones } from '../lib/queries';

const NAME_RE = /^[a-z0-9._-]{1,64}$/;
const MIN_PASSWORD = 12;

export function Users() {
  const api = useApi();
  const qc = useQueryClient();
  const me = useMe();
  const zones = useZones();
  const list = useQuery({ queryKey: ['users'], queryFn: () => api.users() });
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('viewer');
  const [scope, setScope] = useState('master');
  const valid = NAME_RE.test(name) && [...password].length >= MIN_PASSWORD;
  const refresh = () => qc.invalidateQueries({ queryKey: ['users'] });
  // TOTP secret only in component state; the initial password (mutation variable) leaves the cache
  // immediately.
  const [secret, setSecret] = useState<{ uri: string; secret: string } | null>(null);
  const [createError, setCreateError] = useState<unknown>(null);
  const create = useMutation({
    mutationFn: () => api.createUser({ name, password, role, scope }),
    gcTime: 0,
    onSettled: refresh,
  });
  const disable = useMutation({
    mutationFn: (a: { name: string; disabled: boolean }) => api.setUserDisabled(a.name, a.disabled),
    onSettled: refresh,
  });
  const remove = useMutation({ mutationFn: (n: string) => api.deleteUser(n), onSettled: refresh });
  // The new TOTP secret is shown once, like at creation; the mutation cache does not keep it.
  const resetTotp = useMutation({
    mutationFn: (n: string) => api.resetTOTP(n),
    gcTime: 0,
    onSuccess: (r) => {
      setSecret({ uri: r.totp_uri, secret: r.totp_secret });
      resetTotp.reset();
    },
    onSettled: refresh,
  });
  return (
    <>
      <PageHeader title="Benutzer" />
      <p className="meta">Lokale Panel-Benutzer (Passwort + TOTP). Erfordert admin mit Geltungsbereich master.</p>
      <form
        className="card inline-form"
        onSubmit={(e) => {
          e.preventDefault();
          setSecret(null);
          setCreateError(null);
          create.mutate(undefined, {
            onSuccess: (r) => {
              setSecret({ uri: r.totp_uri, secret: r.totp_secret });
              setName('');
              setPassword('');
            },
            onError: (err) => setCreateError(err),
            // reset() removes the initial password (mutation variable) from the cache; the error
            // therefore lives in its own state.
            onSettled: () => create.reset(),
          });
        }}
      >
        <Field label="Name">
          <input value={name} autoComplete="off" onChange={(e) => setName(e.target.value)} placeholder="alice" />
        </Field>
        <Field label={`Anfangspasswort (min. ${MIN_PASSWORD} Zeichen)`}>
          <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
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
        <button type="submit" className="primary" disabled={!valid || create.isPending}>Benutzer anlegen</button>
        {name && !NAME_RE.test(name) && <span className="field-error">Name: [a-z0-9._-]{'{1,64}'}</span>}
        {password && [...password].length < MIN_PASSWORD && <span className="field-error">Passwort: mindestens {MIN_PASSWORD} Zeichen</span>}
      </form>
      <ErrorView error={createError ?? disable.error ?? remove.error ?? resetTotp.error} />
      {secret && (
        <>
          <SecretOnce label="TOTP-URI (QR-Code/Authenticator-App)" value={secret.uri} onDismiss={() => setSecret(null)} />
          <SecretOnce label="TOTP-Geheimnis (Base32)" value={secret.secret} onDismiss={() => setSecret(null)} />
        </>
      )}
      <Loading q={list} />
      {list.data && (
        <div className="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Rolle</th><th>Scope</th><th>Letzter Login</th><th>Status</th><th /></tr></thead>
          <tbody>
            {list.data.map((u) => (
              <tr key={u.name}>
                <td>{u.name}</td>
                <td>{u.role}</td>
                <td>{u.scope}</td>
                <td><Time ms={u.last_login_ms} /></td>
                <td>{u.disabled ? 'gesperrt' : 'aktiv'}</td>
                <td>
                  <div className="row-actions">
                  <ConfirmButton
                    label={u.disabled ? 'Entsperren' : 'Sperren'}
                    confirmLabel="Ja"
                    danger={!u.disabled}
                    disabled={u.name === me.data?.name}
                    onConfirm={() => disable.mutate({ name: u.name, disabled: !u.disabled })}
                  />
                  <ConfirmButton
                    label="Zwei-Faktor zurücksetzen"
                    confirmLabel="Ja, zurücksetzen"
                    disabled={u.name === me.data?.name}
                    onConfirm={() => {
                      setSecret(null);
                      resetTotp.mutate(u.name);
                    }}
                  />
                  <ConfirmButton
                    label="Löschen"
                    confirmLabel="Ja, löschen"
                    danger
                    disabled={u.name === me.data?.name}
                    onConfirm={() => remove.mutate(u.name)}
                  />
                  </div>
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
