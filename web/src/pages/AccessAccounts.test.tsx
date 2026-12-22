import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { createApiClient } from '../api/client';
import { endpoints } from '../api/endpoints';
import { App } from '../App';
import { AccessAccounts } from './AccessAccounts';
import type { AccessAccountDetailView, AccessAccountView, Me } from '../api/types';

const ME: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const ACC: AccessAccountView = {
  account_id: 'acc1', login_identity: 'al***@ex***', trust: 0.5, status: 'active', created_at_ms: 1000, updated_at_ms: 1000,
  identity_hash_legacy: false,
};
const KEY = 'ab'.repeat(32);
const DETAIL: AccessAccountDetailView = {
  ...ACC,
  keys: [{ key_id: KEY, registered_at_ms: 1, grace_until_ms: 2, revoked_at_ms: null }],
  stats: { accepted: 7, rejected: { rate_limited: 3 }, decisions: 4, last_accepted_ms: 5 },
};
const TOKEN = 'swba1.secret-token-value';

type Handler = (method: string, path: string, body: unknown) => Response | undefined;

function mockFetch(me: Me, extra: Handler = () => undefined) {
  return vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    const r = extra(method, path, body) ?? (() => {
      if (path === '/me') return new Response(JSON.stringify(me), { status: 200 });
      if (path === '/access/accounts') return new Response(JSON.stringify([ACC]), { status: 200 });
      if (path === '/access/accounts/acc1') return new Response(JSON.stringify(DETAIL), { status: 200 });
      if (method !== 'GET') return new Response(null, { status: 204 });
      return new Response('[]', { status: 200 });
    })();
    return r;
  });
}

function setup(ui: React.ReactNode, f: ReturnType<typeof vi.fn>) {
  const a = new MemoryTokenAdapter();
  a.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={a}>
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>{ui}</ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
  return qc;
}

const calls = (f: ReturnType<typeof vi.fn>, method: string, suffix: string) =>
  f.mock.calls.filter((c) => String(c[0]).split('?')[0]!.endsWith(suffix) && (c[1]?.method ?? 'GET') === method);

describe('Access-Endpunkte', () => {
  it('trifft die Pfade und Methoden des Masters', async () => {
    const f = vi.fn().mockImplementation(async () => new Response(null, { status: 204 }));
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const api = endpoints(createApiClient(a, { fetchImpl: f }));
    await api.accessAccounts();
    await api.createAccessAccount({ login_identity: 'x', approve_banned: true });
    await api.accessAccount('a/1');
    await api.accessAccountStats('acc1');
    await api.removeAccessAccount('acc1', true);
    await api.removeAccessAccount('acc1', false);
    await api.issueAccessToken('acc1');
    await api.invalidateAccessTokens('acc1');
    await api.suspendAccessAccount('acc1');
    await api.resumeAccessAccount('acc1');
    await api.revokeAccessKey('acc1', KEY);
    await api.communityJoin({ token: TOKEN, send_enabled: true, receive_mode: 'apply' });
    await api.communityLeave();
    const seen = f.mock.calls.map((c) => `${c[1].method} ${c[0]}`);
    expect(seen).toEqual([
      'GET /api/v1/access/accounts?limit=100',
      'POST /api/v1/access/accounts',
      'GET /api/v1/access/accounts/a%2F1',
      'GET /api/v1/access/accounts/acc1/stats',
      'DELETE /api/v1/access/accounts/acc1?ban=true',
      'DELETE /api/v1/access/accounts/acc1',
      'POST /api/v1/access/accounts/acc1/tokens',
      'DELETE /api/v1/access/accounts/acc1/tokens',
      'POST /api/v1/access/accounts/acc1/suspend',
      'POST /api/v1/access/accounts/acc1/resume',
      `DELETE /api/v1/access/accounts/acc1/keys/${KEY}`,
      'POST /api/v1/community/join',
      'DELETE /api/v1/community/join',
    ]);
    expect(JSON.parse(f.mock.calls[1]![1].body)).toEqual({ login_identity: 'x', approve_banned: true });
    expect(JSON.parse(f.mock.calls[11]![1].body)).toEqual({ token: TOKEN, send_enabled: true, receive_mode: 'apply' });
  });
});

describe('Access-Accounts Seite', () => {
  it('zeigt Liste und Detail mit Schluesseln, Tokens und Statistik', async () => {
    setup(<AccessAccounts />, mockFetch(ME));
    expect(await screen.findByText('al***@ex***')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Details' }));
    expect(await screen.findByText(KEY)).toBeInTheDocument();
    expect(screen.getByText('rate_limited: 3')).toBeInTheDocument();
    expect(screen.getByText('Letzte angenommene Meldung').nextSibling).toHaveTextContent(/\S/);
  });

  it('viewer@master sieht keine Schreibaktionen', async () => {
    setup(<AccessAccounts />, mockFetch({ ...ME, role: 'viewer' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    await screen.findByText(KEY);
    expect(screen.queryByRole('button', { name: 'Anlegen' })).not.toBeInTheDocument();
    for (const b of ['Token ausstellen', 'Sperren', 'Account entfernen', 'Widerrufen']) {
      expect(screen.queryByRole('button', { name: b })).not.toBeInTheDocument();
    }
  });

  it('Navigation nur fuer master-weite Rollen', async () => {
    setup(<App />, mockFetch({ ...ME, role: 'viewer', scope: 'zone:z' }));
    expect(await screen.findByTestId('who')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Access-Accounts' })).not.toBeInTheDocument();
  });

  it('Navigation zeigt den Link fuer viewer@master', async () => {
    setup(<App />, mockFetch({ ...ME, role: 'viewer' }));
    expect(await screen.findByRole('link', { name: 'Access-Accounts' })).toBeInTheDocument();
  });

  it('legt Account an', async () => {
    const f = mockFetch(ME);
    setup(<AccessAccounts />, f);
    await userEvent.type(await screen.findByLabelText(/Login-Identität/), 'alice@example.org');
    await userEvent.click(screen.getByLabelText(/Trotz Sperreintrag/));
    await userEvent.click(screen.getByRole('button', { name: 'Anlegen' }));
    await vi.waitFor(() => expect(calls(f, 'POST', '/access/accounts')).toHaveLength(1));
    expect(JSON.parse(calls(f, 'POST', '/access/accounts')[0]![1].body)).toEqual({ login_identity: 'alice@example.org', approve_banned: true });
  });

  it('zeigt das Token genau einmal und legt es nicht ab', async () => {
    const f = mockFetch(ME, (m, p) =>
      m === 'POST' && p === '/access/accounts/acc1/tokens' ? new Response(JSON.stringify({ token: TOKEN, expires_at_ms: 9 }), { status: 201 }) : undefined);
    const qc = setup(<AccessAccounts />, f);
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Token ausstellen' }));
    expect(await screen.findByLabelText('Access-Token')).toHaveValue(TOKEN);
    expect(JSON.stringify(qc.getQueryCache().getAll().map((q) => q.state.data))).not.toContain(TOKEN);
    expect(JSON.stringify(qc.getMutationCache().getAll().map((m) => m.state.data))).not.toContain(TOKEN);
    expect(setItem).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Ausblenden' }));
    expect(screen.queryByDisplayValue(TOKEN)).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(TOKEN);
  });

  it('sperrt mit Bestaetigung und gibt gesperrte Accounts frei', async () => {
    const f = mockFetch(ME);
    setup(<AccessAccounts />, f);
    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Sperren' }));
    expect(calls(f, 'POST', '/suspend')).toHaveLength(0);
    await userEvent.click(screen.getByRole('button', { name: 'Ja, sperren' }));
    await vi.waitFor(() => expect(calls(f, 'POST', '/access/accounts/acc1/suspend')).toHaveLength(1));
  });

  it('gibt einen gesperrten Account frei', async () => {
    const f = mockFetch(ME, (m, p) =>
      m === 'GET' && p === '/access/accounts/acc1' ? new Response(JSON.stringify({ ...DETAIL, status: 'suspended' }), { status: 200 }) : undefined);
    setup(<AccessAccounts />, f);
    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    expect(screen.queryByRole('button', { name: 'Sperren' })).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: 'Freigeben' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, freigeben' }));
    await vi.waitFor(() => expect(calls(f, 'POST', '/access/accounts/acc1/resume')).toHaveLength(1));
  });

  it('entfernt mit Sperreintrag (?ban=true), sonst ohne', async () => {
    const f = mockFetch(ME);
    setup(<AccessAccounts />, f);
    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Account entfernen' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, entfernen' }));
    await vi.waitFor(() => expect(calls(f, 'DELETE', '/access/accounts/acc1')).toHaveLength(1));
    expect(String(calls(f, 'DELETE', '/access/accounts/acc1')[0]![0])).not.toContain('ban');

    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    await userEvent.click(await screen.findByLabelText(/Mit Sperreintrag/));
    await userEvent.click(screen.getByRole('button', { name: 'Account entfernen' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, entfernen und Sperreintrag anlegen' }));
    await vi.waitFor(() => expect(calls(f, 'DELETE', '/access/accounts/acc1')).toHaveLength(2));
    expect(String(calls(f, 'DELETE', '/access/accounts/acc1')[1]![0])).toContain('?ban=true');
  });

  it('widerruft Schluessel und invalidiert Tokens', async () => {
    const f = mockFetch(ME, (m, p) =>
      m === 'DELETE' && p.endsWith('/tokens') ? new Response(JSON.stringify({ invalidated: 2 }), { status: 200 }) : undefined);
    setup(<AccessAccounts />, f);
    await userEvent.click(await screen.findByRole('button', { name: 'Details' }));
    const row = (await screen.findByText(KEY)).closest('tr')!;
    await userEvent.click(within(row).getByRole('button', { name: 'Widerrufen' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, Schlüssel widerrufen' }));
    await vi.waitFor(() => expect(calls(f, 'DELETE', `/access/accounts/acc1/keys/${KEY}`)).toHaveLength(1));
    await userEvent.click(screen.getByRole('button', { name: 'Offene Tokens invalidieren' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, invalidieren' }));
    expect(await screen.findByText('2 offene Tokens invalidiert.')).toBeInTheDocument();
  });

  it('erklaert eine inaktive Access-Rolle statt einer leeren Seite', async () => {
    const f = mockFetch(ME, (_m, p) =>
      p === '/access/accounts' ? new Response(JSON.stringify({ error: 'conflict', message: 'the access role is not enabled' }), { status: 409 }) : undefined);
    setup(<AccessAccounts />, f);
    expect(await screen.findByRole('alert')).toHaveTextContent(/Access-Rolle ist auf diesem Master nicht aktiv/);
  });
});

describe('Access-Accounts Seite, Seitenweise', () => {
  it('laedt weitere Accounts ab dem letzten Account-ID', async () => {
    const page = Array.from({ length: 100 }, (_, i) => ({ ...ACC, account_id: `p${String(i).padStart(3, '0')}` }));
    const paged = vi.fn().mockImplementation(async (url: string) => {
      if (url.includes('after=')) return new Response(JSON.stringify([{ ...ACC, account_id: 'last' }]), { status: 200 });
      return new Response(JSON.stringify(page), { status: 200 });
    });
    setup(<AccessAccounts />, paged);
    await userEvent.click(await screen.findByRole('button', { name: 'Weitere Accounts laden' }));
    expect(await screen.findByText('last')).toBeInTheDocument();
    expect(paged.mock.calls.map((c) => String(c[0]))).toContain('/api/v1/access/accounts?after=p099&limit=100');
    expect(screen.queryByRole('button', { name: 'Weitere Accounts laden' })).not.toBeInTheDocument();
  });
});
