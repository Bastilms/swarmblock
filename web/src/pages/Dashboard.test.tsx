import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MultiAuthAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { Dashboard } from './Dashboard';
import type { Me, StatsView } from '../api/types';

const ME: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const STATS: StatsView = {
  zone_id: 'z1',
  generated_at_ms: 0,
  since_ms: 0,
  version: 3,
  clients: { pending: 2, active: 1234, suspended: 0 },
  decisions: { total: 9, block: 7, allow: 1, admin_wide: 0 },
  top_targets: [],
  signals: [{ client_id: 'c1', scenario: 'ssh', count: 4 }],
  signals_total: 4,
};

function renderDashboard(seriesStatus = 200) {
  const f = vi.fn().mockImplementation(async (url: string) => {
    const path = url.split('?')[0]!;
    if (path.endsWith('/series') && seriesStatus !== 200) return new Response('{}', { status: seriesStatus });
    const body = path.endsWith('/me') ? ME : path.endsWith('/stats') ? STATS : path.endsWith('/zones') ? [{ zone_id: 'z1', dry_run: false, dry_run_until_ms: null, created_at_ms: 1, version: 3 }] : [];
    return new Response(JSON.stringify(body), { status: 200 });
  });
  const adapter = new MultiAuthAdapter();
  void adapter.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={adapter}>
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
            <Dashboard />
          </ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
}

describe('Dashboard zones table', () => {
  it('names the zones whose history could not be loaded', async () => {
    renderDashboard(500);
    expect(await screen.findByText('Verlauf konnte nicht geladen werden: z1.')).toBeInTheDocument();
  });

  it('formats values with thousands separators and links waiting clients to the clients page', async () => {
    renderDashboard();
    expect(await screen.findByText('1.234')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '2' })).toHaveAttribute('href', '/clients?zone=z1');
    expect(screen.getByText('Signale nach Szenario')).toBeInTheDocument();
  });
});
