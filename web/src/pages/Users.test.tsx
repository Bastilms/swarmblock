import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { Users } from './Users';
import type { Me } from '../api/types';

const ME: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const PASSWORD = 'initial-password-123';
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });

describe('Benutzer anlegen', () => {
  it('zeigt Fehler beim Anlegen, ohne das Passwort zu cachen; Meldung verschwindet nach Erfolg', async () => {
    let posts = 0;
    const fetchImpl = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const path = url.split('?')[0]!.replace('/api/v1', '');
      const method = init?.method ?? 'GET';
      if (path === '/me') return json(ME);
      if (path === '/zones') return json([]);
      if (method === 'POST' && path === '/users') {
        posts += 1;
        if (posts === 1) return json({ error: 'conflict', message: 'name taken' }, 409);
        return json({ user: { name: 'alice' }, totp_uri: 'otpauth://x', totp_secret: 'SECRET' }, 201);
      }
      return json([]);
    });
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <AuthProvider adapter={a}>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ApiProvider options={{ fetchImpl: fetchImpl as unknown as typeof fetch }}>
              <Users />
            </ApiProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </AuthProvider>,
    );
    await userEvent.type(screen.getByLabelText('Name'), 'alice');
    await userEvent.type(screen.getByLabelText(/Anfangspasswort/), PASSWORD);
    await userEvent.click(screen.getByRole('button', { name: 'Benutzer anlegen' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Konflikt/);
    const dump = JSON.stringify([
      qc.getQueryCache().getAll().map((q) => q.state.data),
      qc.getMutationCache().getAll().map((m) => [m.state.variables, m.state.data]),
    ]);
    expect(dump).not.toContain(PASSWORD);

    await userEvent.click(screen.getByRole('button', { name: 'Benutzer anlegen' }));
    expect(await screen.findByLabelText(/TOTP-Geheimnis/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });
});

describe('Passwort-Hinweis beim Anlegen', () => {
  it('zeigt einen Hinweis, solange das Passwort kürzer als 12 Zeichen ist', async () => {
    const fetchImpl = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const path = url.split('?')[0]!.replace('/api/v1', '');
      const method = init?.method ?? 'GET';
      if (path === '/me') return json(ME);
      if (path === '/zones') return json([]);
      if (method === 'GET' && path === '/users') return json([]);
      return json([]);
    });
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <AuthProvider adapter={a}>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ApiProvider options={{ fetchImpl: fetchImpl as unknown as typeof fetch }}>
              <Users />
            </ApiProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </AuthProvider>,
    );
    expect(screen.queryByText(/mindestens 12 Zeichen/)).toBeNull();
    await userEvent.type(screen.getByLabelText(/Anfangspasswort/), 'elevenchars');
    expect(screen.getByText(/Passwort: mindestens 12 Zeichen/)).toHaveClass('field-error');
    expect(screen.getByRole('button', { name: 'Benutzer anlegen' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/Anfangspasswort/), 'x');
    expect(screen.queryByText(/mindestens 12 Zeichen/)).toBeNull();
  });
});

describe('Zwei-Faktor zurücksetzen', () => {
  it('fragt zweimal nach und zeigt das neue Geheimnis einmalig an', async () => {
    const other = { name: 'bob', role: 'viewer', scope: 'master', disabled: false, created_at_ms: 1, last_login_ms: null };
    const fetchImpl = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      const path = url.split('?')[0]!.replace('/api/v1', '');
      const method = init?.method ?? 'GET';
      if (path === '/me') return json(ME);
      if (path === '/zones') return json([]);
      if (method === 'GET' && path === '/users') return json([other]);
      if (method === 'POST' && path === '/users/bob/totp-reset') return json({ totp_uri: 'otpauth://y', totp_secret: 'NEWSECRET' });
      return json([]);
    });
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <AuthProvider adapter={a}>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ApiProvider options={{ fetchImpl: fetchImpl as unknown as typeof fetch }}>
              <Users />
            </ApiProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </AuthProvider>,
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Zwei-Faktor zurücksetzen' }));
    expect(fetchImpl.mock.calls.some(([u, i]) => String(u).endsWith('/totp-reset') && i?.method === 'POST')).toBe(false);
    await userEvent.click(screen.getByRole('button', { name: 'Ja, zurücksetzen' }));
    expect(await screen.findByLabelText(/TOTP-Geheimnis/)).toHaveValue('NEWSECRET');
    expect(fetchImpl.mock.calls.some(([u, i]) => String(u).endsWith('/totp-reset') && i?.method === 'POST')).toBe(true);
  });
});

