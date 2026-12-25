import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { Clients } from './Clients';
import type { ClientView, Me } from '../api/types';

const ME: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const client = (id: string, status: ClientView['status']): ClientView => ({
  client_id: id,
  kind: 'client',
  status,
  trust: 1,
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
});

describe('Clients', () => {
  it('bietet Freigeben nur für wartende Clients an', async () => {
    const f = vi.fn().mockImplementation(async (url: string) => {
      const path = url.split('?')[0]!.replace('/api/v1', '');
      const body =
        path === '/me'
          ? ME
          : path === '/zones'
            ? [{ zone_id: 'z1', dry_run: false, dry_run_until_ms: null, created_at_ms: 1, version: 1 }]
            : path === '/zones/z1/clients'
              ? [client('pending1', 'pending'), client('susp1', 'suspended'), client('act1', 'active')]
              : [];
      return new Response(JSON.stringify(body), { status: 200 });
    });
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <AuthProvider adapter={a}>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
              <Clients />
            </ApiProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </AuthProvider>,
    );
    expect(await screen.findByText('pending1')).toBeInTheDocument();
    expect(screen.getByText('susp1')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Freigeben' })).toHaveLength(1);
    expect(screen.getAllByText('Freigabe gilt nur für diese Adresse.')).toHaveLength(1);
  });
});

describe('Clients signals and versions', () => {
  it('links the ID to the client page and shows signal counts', async () => {
    const ME_ADMIN: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
    const f = vi.fn().mockImplementation(async (url: string) => {
      const path = url.split('?')[0]!.replace('/api/v1', '');
      const body =
        path === '/me'
          ? ME_ADMIN
          : path === '/zones'
            ? [{ zone_id: 'z1', dry_run: false, dry_run_until_ms: null, created_at_ms: 1, version: 1 }]
            : path === '/zones/z1/clients'
              ? [{ ...client('old1', 'active'), version: '0.9.0' }, { ...client('new1', 'active'), version: '0.10.0' }, { ...client('none1', 'active'), version: null }]
              : path === '/zones/z1/series'
                ? { range: '24h', bucket_ms: 3600000, from_ms: 0, to_ms: 86400000, since_ms: 0, series: [], clients: [{ client_id: 'new1', accepted: 1234, rejected: 5 }] }
                : [];
      return new Response(JSON.stringify(body), { status: 200 });
    });
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <AuthProvider adapter={a}>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
              <Clients />
            </ApiProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </AuthProvider>,
    );
    expect(await screen.findByText('1.234')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'new1' })).toHaveAttribute('href', '/clients/z1/new1');
    expect(screen.getByText('Keine Version gemeldet, der Client ist älter als 0.4.0.')).toBeInTheDocument();
  });
});

describe('Clients table columns', () => {
  it('shows kind under the ID, Dry-Run only as badge when on, rejected signals only when there are some', async () => {
    const ME_ADMIN: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
    const f = vi.fn().mockImplementation(async (url: string) => {
      const path = url.split('?')[0]!.replace('/api/v1', '');
      const body =
        path === '/me'
          ? ME_ADMIN
          : path === '/zones'
            ? [{ zone_id: 'z1', dry_run: false, dry_run_until_ms: null, created_at_ms: 1, version: 1 }]
            : path === '/zones/z1/clients'
              ? [
                  { ...client('dry1', 'active'), dry_run: true, dry_run_until_ms: null, version: '0.10.0' },
                  { ...client('rej1', 'active'), version: '0.10.0' },
                ]
              : path === '/zones/z1/series'
                ? { range: '24h', bucket_ms: 3600000, from_ms: 0, to_ms: 86400000, since_ms: 0, series: [], clients: [{ client_id: 'dry1', accepted: 1234, rejected: 0 }, { client_id: 'rej1', accepted: 7, rejected: 33 }] }
                : [];
      return new Response(JSON.stringify(body), { status: 200 });
    });
    const a = new MemoryTokenAdapter();
    a.login('swbt1.ok');
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <AuthProvider adapter={a}>
        <QueryClientProvider client={qc}>
          <MemoryRouter>
            <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
              <Clients />
            </ApiProvider>
          </MemoryRouter>
        </QueryClientProvider>
      </AuthProvider>,
    );
    expect(await screen.findByText('33 abgelehnt')).toBeInTheDocument();
    expect(screen.getAllByText(/abgelehnt/)).toHaveLength(1);
    expect(screen.getAllByText('Dry-Run', { selector: '.badge' })).toHaveLength(1);
    expect(screen.queryByRole('columnheader', { name: 'Art' })).toBeNull();
    expect(screen.getAllByRole('columnheader')).toHaveLength(9);
    expect(screen.getAllByText('client', { selector: 'small' })).toHaveLength(2);
  });
});
