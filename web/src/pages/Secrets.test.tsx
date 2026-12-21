import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { ApiTokens } from './ApiTokens';
import { Enrollment } from './Enrollment';
import { Users } from './Users';
import { Peers } from './Peers';
import type { Me } from '../api/types';

const ME: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at: 1, idle_timeout_secs: null, csrf_token: null };
const API_TOKEN = 'swbt1.api-secret-value';
const ENROLL = 'swbe1.enroll-secret-value';
const TOTP_URI = 'otpauth://totp/x?secret=TOTPSECRETBASE32';
const TOTP = 'TOTPSECRETBASE32';
const PASSWORD = 'initial-password-123';

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });

function mockFetch() {
  return vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    if (path === '/me') return json(ME);
    if (path === '/zones') return json([{ zone_id: 'z1', dry_run: false, dry_run_until: null }]);
    if (method === 'POST' && path === '/api-tokens') return json({ token: API_TOKEN, info: {} }, 201);
    if (method === 'POST' && path === '/zones/z1/enrollment-tokens') return json({ token: ENROLL, expires_at_ms: 9 }, 201);
    if (method === 'POST' && path === '/users') return json({ user: { name: 'alice' }, totp_uri: TOTP_URI, totp_secret: TOTP }, 201);
    return json([]);
  });
}

function setup(ui: React.ReactNode) {
  const a = new MemoryTokenAdapter();
  a.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <AuthProvider adapter={a}>
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ApiProvider options={{ fetchImpl: mockFetch() as unknown as typeof fetch }}>{ui}</ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
  return { qc, view };
}

const cacheDump = (qc: QueryClient) =>
  JSON.stringify([
    qc.getQueryCache().getAll().map((q) => q.state.data),
    qc.getMutationCache().getAll().map((m) => [m.state.variables, m.state.data]),
  ]);

describe('Geheimnisse bleiben nicht im Cache', () => {
  it('API-Token', async () => {
    const { qc, view } = setup(<ApiTokens />);
    await userEvent.type(screen.getByLabelText('Name'), 'ops-ro');
    await userEvent.click(screen.getByRole('button', { name: 'Token erzeugen' }));
    expect(await screen.findByLabelText('API-Token')).toHaveValue(API_TOKEN);
    expect(cacheDump(qc)).not.toContain(API_TOKEN);
    view.unmount();
    expect(cacheDump(qc)).not.toContain(API_TOKEN);
  });

  it('Enrollment-Token', async () => {
    const { qc, view } = setup(<Enrollment />);
    const btn = await screen.findByRole('button', { name: 'Token erzeugen' });
    await vi.waitFor(() => expect(btn).toBeEnabled());
    await userEvent.click(btn);
    expect(await screen.findByLabelText('Enrollment-Token')).toHaveValue(ENROLL);
    expect(cacheDump(qc)).not.toContain(ENROLL);
    view.unmount();
    expect(cacheDump(qc)).not.toContain(ENROLL);
  });

  it('TOTP-Geheimnis und Anfangspasswort', async () => {
    const { qc, view } = setup(<Users />);
    await userEvent.type(screen.getByLabelText('Name'), 'alice');
    await userEvent.type(screen.getByLabelText(/Anfangspasswort/), PASSWORD);
    await userEvent.click(screen.getByRole('button', { name: 'Benutzer anlegen' }));
    expect(await screen.findByLabelText('TOTP-Geheimnis (Base32)')).toHaveValue(TOTP);
    expect(screen.getByLabelText(/TOTP-URI/)).toHaveValue(TOTP_URI);
    for (const s of [TOTP, TOTP_URI, PASSWORD]) expect(cacheDump(qc)).not.toContain(s);
    view.unmount();
    for (const s of [TOTP, TOTP_URI, PASSWORD]) expect(cacheDump(qc)).not.toContain(s);
  });
});

describe('Beitritt: Hinweis zur Annahme-Policy', () => {
  it('erscheint bei apply und observe, nicht bei none', async () => {
    setup(<Peers />);
    const mode = await screen.findByLabelText('Empfangsmodus (Access-Master)');
    expect(screen.queryByText(/Annahme-Policy leer/)).not.toBeInTheDocument();
    await userEvent.selectOptions(mode, 'apply');
    const hint = screen.getByText(/Annahme-Policy leer/);
    expect(hint).toHaveTextContent(/accept_policy/);
    expect(hint).toHaveTextContent(/target_zones/);
    expect(hint).toHaveTextContent(/scenarios/);
    await userEvent.selectOptions(mode, 'observe');
    expect(screen.getByText(/Annahme-Policy leer/)).toBeInTheDocument();
    await userEvent.selectOptions(mode, 'none');
    expect(screen.queryByText(/Annahme-Policy leer/)).not.toBeInTheDocument();
  });
});
