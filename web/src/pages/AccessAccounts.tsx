import { useState, type FormEvent } from 'react';
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ApiError } from '../api/client';
import { ConfirmButton, ErrorView, Field, Loading, Notice, PageHeader, SecretOnce, Time } from '../components/common';
import { canMaster } from '../lib/permissions';
import { STATUS_LABEL } from '../lib/format';
import { useMe } from '../lib/queries';
import type { AccessTokenResponse } from '../api/types';

/** Accounts per page of the list; a full page means that more accounts may follow. */
const PAGE = 100;

/** 409 from the master: the access role is not active. */
function RoleInactive({ error }: { error: unknown }) {
  if (error instanceof ApiError && error.status === 409) {
    return <Notice kind="warn">Die Access-Rolle ist auf diesem Master nicht aktiv. ({error.message})</Notice>;
  }
  return <ErrorView error={error} />;
}

function CreateForm({ onDone }: { onDone: () => void }) {
  const api = useApi();
  const [identity, setIdentity] = useState('');
  const [banned, setBanned] = useState(false);
  const m = useMutation({
    mutationFn: () => api.createAccessAccount({ login_identity: identity.trim() || undefined, approve_banned: banned }),
    onSuccess: () => {
      setIdentity('');
      setBanned(false);
      onDone();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    m.mutate();
  };
  return (
    <section className="card">
      <h3>Account anlegen</h3>
      <form onSubmit={submit} className="inline-form">
        <Field label="Login-Identität (optional, wird nur gehasht gespeichert)">
          <input value={identity} onChange={(e) => setIdentity(e.target.value)} autoComplete="off" />
        </Field>
        <label className="check">
          <input type="checkbox" checked={banned} onChange={(e) => setBanned(e.target.checked)} /> Trotz Sperreintrag freigeben
        </label>
        <button type="submit" className="primary" disabled={m.isPending}>Anlegen</button>
      </form>
      <ErrorView error={m.error} />
      {m.isSuccess && <Notice kind="ok">Account angelegt.</Notice>}
    </section>
  );
}

function Detail({ id, canWrite, onGone }: { id: string; canWrite: boolean; onGone: () => void }) {
  const api = useApi();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ['access-account', id], queryFn: () => api.accessAccount(id), refetchInterval: 15_000 });
  // The token only lives in component state, never in the query/mutation cache.
  const [secret, setSecret] = useState<AccessTokenResponse | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [banOnRemove, setBanOnRemove] = useState(false);
  const refresh = () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: ['access-account', id] }),
      qc.invalidateQueries({ queryKey: ['access-accounts'] }),
    ]);
  const issue = useMutation({
    mutationFn: () => api.issueAccessToken(id),
    gcTime: 0,
    onSettled: refresh,
  });
  const invalidate = useMutation({
    mutationFn: () => api.invalidateAccessTokens(id),
    onSuccess: (r) => setInfo(`${r.invalidated} offene Tokens invalidiert.`),
    onSettled: refresh,
  });
  const suspend = useMutation({ mutationFn: () => api.suspendAccessAccount(id), onSettled: refresh });
  const resume = useMutation({ mutationFn: () => api.resumeAccessAccount(id), onSettled: refresh });
  const revoke = useMutation({ mutationFn: (key: string) => api.revokeAccessKey(id, key), onSettled: refresh });
  const remove = useMutation({
    mutationFn: () => api.removeAccessAccount(id, banOnRemove),
    onSuccess: () => {
      setSecret(null);
      onGone();
    },
    onSettled: refresh,
  });
  const a = q.data;
  return (
    <section className="card">
      <h3>Account {id}</h3>
      <Loading q={q} />
      <ErrorView error={issue.error ?? invalidate.error ?? suspend.error ?? resume.error ?? revoke.error ?? remove.error} />
      {secret && (
        <>
          <SecretOnce label="Access-Token" value={secret.token} onDismiss={() => setSecret(null)} />
          <p className="muted">Läuft ab: <Time ms={secret.expires_at_ms} /></p>
        </>
      )}
      {info && <Notice kind="ok">{info}</Notice>}
      {a && (
        <>
          <dl>
            <dt>Identität (maskiert)</dt><dd>{a.login_identity ?? '–'}</dd>
            <dt>Trust / Status</dt><dd>{a.trust} / <span className={`badge ${a.status === 'active' ? 'active' : 'suspended'}`}>{STATUS_LABEL[a.status] ?? a.status}</span></dd>
            <dt>Erstellt</dt><dd><Time ms={a.created_at_ms} /></dd>
            <dt>Geändert</dt><dd><Time ms={a.updated_at_ms} /></dd>
          </dl>
          <h4>Schlüssel</h4>
          {a.keys.length === 0 ? (
            <p className="muted">Keine Schlüssel registriert.</p>
          ) : (
            <div className="table-wrap"><table>
              <thead><tr><th>Fingerprint</th><th>Registriert</th><th>Karenz bis</th><th>Widerrufen</th>{canWrite && <th />}</tr></thead>
              <tbody>
                {a.keys.map((k) => (
                  <tr key={k.key_id}>
                    <td><code>{k.key_id}</code></td>
                    <td><Time ms={k.registered_at_ms} /></td>
                    <td><Time ms={k.grace_until_ms} /></td>
                    <td><Time ms={k.revoked_at_ms} /></td>
                    {canWrite && (
                      <td>
                        {k.revoked_at_ms === null && (
                          <ConfirmButton label="Widerrufen" confirmLabel="Ja, Schlüssel widerrufen" danger onConfirm={() => revoke.mutate(k.key_id)} />
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
          <h4>Statistik</h4>
          <dl>
            <dt>Angenommene Meldungen</dt><dd>{a.stats.accepted}</dd>
            <dt>Decisions</dt><dd>{a.stats.decisions}</dd>
            <dt>Letzte angenommene Meldung</dt><dd><Time ms={a.stats.last_accepted_ms || null} /></dd>
            <dt>Verworfen (nach Grund)</dt>
            <dd>
              {Object.keys(a.stats.rejected).length === 0
                ? '–'
                : Object.entries(a.stats.rejected).map(([why, n]) => `${why}: ${n}`).join(', ')}
            </dd>
          </dl>
          {canWrite && a.status !== 'removed' && (
            <div className="actions">
              <button type="button" disabled={issue.isPending} onClick={() => { setInfo(null); issue.mutate(undefined, { onSuccess: (r) => { setSecret(r); issue.reset(); } }); }}>Token ausstellen</button>
              <ConfirmButton label="Offene Tokens invalidieren" confirmLabel="Ja, invalidieren" danger onConfirm={() => { setInfo(null); invalidate.mutate(); }} />
              {a.status === 'active' && (
                <ConfirmButton label="Sperren" confirmLabel="Ja, sperren" danger onConfirm={() => suspend.mutate()} />
              )}
              {a.status === 'suspended' && (
                <ConfirmButton label="Freigeben" confirmLabel="Ja, freigeben" onConfirm={() => resume.mutate()} />
              )}
              <label className="check">
                <input type="checkbox" checked={banOnRemove} onChange={(e) => setBanOnRemove(e.target.checked)} /> Mit Sperreintrag (Identität kann sich nicht erneut registrieren)
              </label>
              <ConfirmButton
                label="Account entfernen"
                confirmLabel={banOnRemove ? 'Ja, entfernen und Sperreintrag anlegen' : 'Ja, entfernen'}
                danger
                onConfirm={() => remove.mutate()}
              />
            </div>
          )}
        </>
      )}
    </section>
  );
}

export function AccessAccounts() {
  const api = useApi();
  const qc = useQueryClient();
  const canWrite = canMaster(useMe().data, 'admin');
  const list = useInfiniteQuery({
    queryKey: ['access-accounts'],
    queryFn: ({ pageParam }) => api.accessAccounts(pageParam, PAGE),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => (last.length === PAGE ? last[last.length - 1]!.account_id : undefined),
    refetchInterval: 15_000,
    retry: false,
  });
  const accounts = list.data?.pages.flat() ?? [];
  const [sel, setSel] = useState<string | null>(null);
  return (
    <>
      <PageHeader title="Access-Accounts" />
      {!canWrite && <p className="muted">Schreibende Aktionen erfordern admin mit Geltungsbereich master.</p>}
      {list.isLoading ? <Loading q={list} /> : <RoleInactive error={list.error} />}
      {canWrite && !list.error && <CreateForm onDone={() => qc.invalidateQueries({ queryKey: ['access-accounts'] })} />}
      {list.data && (
        accounts.length === 0 ? (
          <Notice>Keine Accounts.</Notice>
        ) : (
          <div className="table-wrap"><table>
            <thead><tr><th>Account-ID</th><th>Identität</th><th>Trust</th><th>Status</th><th>Erstellt</th><th /></tr></thead>
            <tbody>
              {accounts.map((a) => (
                <tr key={a.account_id}>
                  <td><code>{a.account_id}</code></td>
                  <td>{a.login_identity ?? (a.identity_hash_legacy ? 'ohne Identität' : '–')}</td>
                  <td>{a.trust}</td>
                  <td><span className={`badge ${a.status === 'active' ? 'active' : 'suspended'}`}>{STATUS_LABEL[a.status] ?? a.status}</span></td>
                  <td><Time ms={a.created_at_ms} /></td>
                  <td><button type="button" onClick={() => setSel(sel === a.account_id ? null : a.account_id)}>Details</button></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )
      )}
      {list.hasNextPage && (
        <button type="button" disabled={list.isFetchingNextPage} onClick={() => list.fetchNextPage()}>Weitere Accounts laden</button>
      )}
      {sel && <Detail key={sel} id={sel} canWrite={canWrite} onGone={() => setSel(null)} />}
    </>
  );
}
