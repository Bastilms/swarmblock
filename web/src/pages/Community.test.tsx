import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { Community } from './Community';
import type { CommunityDecisionView, CommunityStatusView, JoinResponse, Me } from '../api/types';

const admin: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const viewer: Me = { ...admin, role: 'viewer' };
const OBSERVE = 'a'.repeat(32);
const DECISION: CommunityDecisionView = {
  observe_id: OBSERVE, block_id: 'b'.repeat(32), target: '203.0.113.0/24', state: 'distributed',
  created_at_ms: 1_000, canary_until_ms: 2_000, promoted_at_ms: 0, expires_at_ms: 4_000_000_000_000,
  score: 2.5, confidence: 0.9, scenarios: ['ssh'], contributors: ['op1'], disputed_at_ms: 0, paused_until_ms: 0,
  confirmed_at_ms: 0, confirmations: 0, disputes: [], review_needed: false,
};
const VIEW: CommunityStatusView = {
  enabled: true, candidates: [{ target: '198.51.100.0/24', voters: 2, weight: 1.5 }], decisions: [DECISION],
};
const JOINED: JoinResponse = { account_id: 'acc', access_master_id: 'am', community_master_id: 'cm', grace_until_ms: 5_000 };

type Handler = (method: string, path: string, body: unknown) => Response | undefined;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function mockFetch(me: Me, view: CommunityStatusView = VIEW, extra: Handler = () => undefined) {
  return vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    return (
      extra(method, path, body) ??
      (path === '/me' ? json(me) : path === '/community' ? json(view) : method !== 'GET' ? new Response(null, { status: 204 }) : json({}))
    );
  });
}

function setup(f: ReturnType<typeof vi.fn>) {
  const a = new MemoryTokenAdapter();
  a.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={a}>
      <QueryClientProvider client={qc}>
        <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
          <Community />
        </ApiProvider>
      </QueryClientProvider>
    </AuthProvider>,
  );
}

const calls = (f: ReturnType<typeof vi.fn>, method: string, suffix: string) =>
  f.mock.calls.filter((c) => String(c[0]).split('?')[0]!.endsWith(suffix) && (c[1]?.method ?? 'GET') === method);

describe('Community-Seite', () => {
  it('zeigt Hochstufung und Pausierung nur, wenn der Server einen Zeitpunkt sendet (0 = nicht gesetzt)', async () => {
    setup(mockFetch(admin));
    expect(await screen.findByText('Decision-IDs (observe / block)')).toBeInTheDocument();
    expect(screen.queryByText('Hochgestuft')).not.toBeInTheDocument();
    expect(screen.queryByText('Pausiert bis')).not.toBeInTheDocument();
  });

  it('zeigt Hochstufung, wenn promoted_at_ms gesetzt ist', async () => {
    setup(mockFetch(admin, { ...VIEW, decisions: [{ ...DECISION, promoted_at_ms: 1_500 }] }));
    expect(await screen.findByText('Hochgestuft')).toBeInTheDocument();
  });

  it('zieht eine Decision mit der observe_id zurück und sendet die Begründung', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByRole('button', { name: 'Zurückziehen' }));
    await userEvent.type(screen.getByLabelText(/Begründung/), 'Fehlalarm');
    await userEvent.click(screen.getByRole('button', { name: 'Ja, zurückziehen' }));
    await vi.waitFor(() => expect(calls(f, 'POST', `/community/decisions/${OBSERVE}/withdraw`)).toHaveLength(1));
    expect(JSON.parse(calls(f, 'POST', `/withdraw`)[0]![1].body)).toEqual({ reason: 'Fehlalarm' });
  });

  it('zeigt Zurückziehen und den Beitritt nur einem Admin', async () => {
    setup(mockFetch(viewer));
    expect(await screen.findByText('Decision-IDs (observe / block)')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Zurückziehen' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Beitreten' })).not.toBeInTheDocument();
  });

  it('tritt einem Access-Master bei, leert das Token und sendet die Felder des Vertrags', async () => {
    const f = mockFetch(admin, VIEW, (method, path) => (method === 'POST' && path === '/community/join' ? json(JOINED) : undefined));
    setup(f);
    const token = await screen.findByLabelText(/Beitritts-Token/);
    expect(token).toHaveAttribute('type', 'password');
    await userEvent.type(token, 'swbt1.join');
    await userEvent.click(screen.getByRole('button', { name: 'Beitreten' }));
    expect(await screen.findByText(/Beitritt eingerichtet/)).toBeInTheDocument();
    expect(token).toHaveValue('');
    expect(JSON.parse(calls(f, 'POST', '/community/join')[0]![1].body)).toEqual({
      token: 'swbt1.join', send_enabled: false, receive_mode: 'observe',
    });
  });

  it('verlässt den Access-Master erst nach Bestätigung', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByRole('button', { name: 'Austreten' }));
    expect(calls(f, 'DELETE', '/community/join')).toHaveLength(0);
    await userEvent.click(screen.getByRole('button', { name: 'Ja, austreten' }));
    await vi.waitFor(() => expect(calls(f, 'DELETE', '/community/join')).toHaveLength(1));
  });

  it('zeigt die Dispute-Zeit aus at_ms in der Tabelle', async () => {
    const dispute = { operator_id: 'op2', peer_id: 'p2', at_ms: 1_000, reason: 'falsch', weight: 1, penalized: true, automatic: false };
    setup(mockFetch(admin, { ...VIEW, decisions: [{ ...DECISION, disputes: [dispute] }] }));
    const row = (await screen.findByText('op2')).closest('tr')!;
    expect(within(row).getByText('falsch')).toBeInTheDocument();
    expect(within(row).getByText('ja')).toBeInTheDocument();
    expect(row.querySelector('time')).toHaveAttribute('title');
  });
});
