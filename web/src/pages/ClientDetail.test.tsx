import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { ClientDetail } from './ClientDetail';
import type { ClientView, Me, SeriesView } from '../api/types';

const H = 3_600_000;
const VIEWER: Me = { kind: 'token', name: 'v', role: 'viewer', scope: 'zone:z1', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const CLIENT: ClientView = {
  client_id: 'web 1/a',
  kind: 'client',
  status: 'active',
  trust: 1.5,
  dry_run: false,
  dry_run_until_ms: null,
  enrolled_at_ms: 1,
  last_seen_ms: 1,
  last_addr: '203.0.113.7',
  address_alarm_open: false,
  confirmed_address: null,
  scenario_version: null,
  version: null,
  covering_blocks: null,
  enforcer_report: null,
  enforcer_unreachable: null,
};
const SERIES: SeriesView = {
  range: '24h',
  bucket_ms: H,
  from_ms: 0,
  to_ms: 3 * H,
  since_ms: 0,
  series: [
    { metric: 'signals_accepted', label: 'ssh-bruteforce', points: [1, 2, 3] },
    { metric: 'signals_rejected', label: 'malformed', points: [0, 1, null] },
    { metric: 'trust', label: '', points: [1, 1.5, null] },
  ],
};

function renderPage(me: Me, calls: string[]) {
  const f = vi.fn().mockImplementation(async (url: string) => {
    calls.push(url);
    const u = new URL(url, 'http://localhost');
    const path = u.pathname.replace('/api/v1', '');
    const body =
      path === '/me'
        ? me
        : path === '/zones/z1/clients'
          ? [CLIENT]
          : path === '/zones/z1/series'
            ? { ...SERIES, range: u.searchParams.get('range') === '7d' ? '7d' : '24h' }
            : [];
    return new Response(JSON.stringify(body), { status: 200 });
  });
  const a = new MemoryTokenAdapter();
  a.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={a}>
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/clients/z1/web%201%2Fa']}>
          <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
            <Routes>
              <Route path="/clients/:zone/:id" element={<ClientDetail />} />
            </Routes>
          </ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
}

describe('ClientDetail', () => {
  it('decodes the client ID from the URL and asks the series for that client', async () => {
    const calls: string[] = [];
    renderPage(VIEWER, calls);
    expect(await screen.findByRole('heading', { name: 'web 1/a' })).toBeInTheDocument();
    expect(screen.getAllByText('Signale').length).toBeGreaterThan(0);
    await waitFor(() => expect(calls.some((c) => new URL(c, 'http://x').searchParams.get('client') === 'web 1/a')).toBe(true));
  });

  it('shows no enforcer section to a viewer and no error for the missing series', async () => {
    renderPage(VIEWER, []);
    await screen.findByRole('heading', { name: 'web 1/a' });
    expect(screen.queryByText('Enforcer-Zähler')).toBeNull();
    expect(screen.queryByText('Letzter Enforcer-Bericht')).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('asks for the new range when the range is changed', async () => {
    const calls: string[] = [];
    renderPage(VIEWER, calls);
    await screen.findByRole('heading', { name: 'web 1/a' });
    await userEvent.click(screen.getByRole('button', { name: '7 Tage' }));
    await waitFor(() => expect(calls.some((c) => new URL(c, 'http://x').searchParams.get('range') === '7d')).toBe(true));
  });

  it('lists the rejections with German reason labels', async () => {
    renderPage(VIEWER, []);
    expect(await screen.findByText('Nachricht fehlerhaft')).toBeInTheDocument();
    expect(screen.getByText('ssh-bruteforce')).toBeInTheDocument();
  });
});
