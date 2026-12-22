import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ConfirmButton, ErrorView, SecretOnce } from './common';
import { ApiError } from '../api/client';
import { App } from '../App';
import { AuthProvider } from '../auth/AuthProvider';
import { CookieSessionAdapter, MemoryTokenAdapter, MultiAuthAdapter, type AuthAdapter } from '../auth/adapter';
import type { Me } from '../api/types';
import { ApiProvider } from '../api/ApiProvider';
import { Peers } from '../pages/Peers';
import { Community, communityStatus } from '../pages/Community';
import type { CommunityDecisionView, CommunityStatusView } from '../api/types';
import { MasterDryRun } from '../pages/MasterDryRun';
import { Audit } from '../pages/Audit';

describe('ConfirmButton', () => {
  it('fuehrt erst nach Bestaetigung aus', async () => {
    const on = vi.fn();
    render(<ConfirmButton label="Entfernen" onConfirm={on} />);
    await userEvent.click(screen.getByText('Entfernen'));
    expect(on).not.toHaveBeenCalled();
    await userEvent.click(screen.getByText('Ja, ausführen'));
    expect(on).toHaveBeenCalledOnce();
  });
  it('Abbrechen verwirft', async () => {
    const on = vi.fn();
    render(<ConfirmButton label="X" onConfirm={on} />);
    await userEvent.click(screen.getByText('X'));
    await userEvent.click(screen.getByText('Abbrechen'));
    expect(on).not.toHaveBeenCalled();
    expect(screen.getByText('X')).toBeInTheDocument();
  });
});

describe('ErrorView / SecretOnce', () => {
  it('zeigt geschuetzte Netze', () => {
    render(<ErrorView error={new ApiError(422, 'target_protected', 'm', ['10.0.0.0/8'])} />);
    expect(screen.getByRole('alert')).toHaveTextContent('10.0.0.0/8');
  });
  it('zeigt Geheimnis und Kopieren-Button', () => {
    render(<SecretOnce label="Token" value="swbt1.xyz" onDismiss={() => {}} />);
    expect(screen.getByLabelText('Token')).toHaveValue('swbt1.xyz');
    expect(screen.getByText('Kopieren')).toBeInTheDocument();
  });
});

const ME: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };

/** Fetch mock: `/me` returns `me`, everything else `[]`; calls are logged. */
function api(me: Me = ME, overrides: Record<string, unknown> = {}) {
  return vi.fn().mockImplementation(async (url: string) => {
    const path = url.split('?')[0]!;
    if (path in overrides) return new Response(JSON.stringify(overrides[path]), { status: 200 });
    return new Response(path.endsWith('/me') ? JSON.stringify(me) : '[]', { status: 200 });
  });
}

function setup(ui: React.ReactNode, fetchImpl: typeof fetch, adapter: AuthAdapter = new MemoryTokenAdapter()) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const opts = { fetchImpl };
  render(
    <AuthProvider adapter={adapter}>
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ApiProvider options={opts}>{ui}</ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
  return adapter;
}

describe('Login', () => {
  it('meldet an und wechselt zur Anwendung; bei 401 zurueck zum Login', async () => {
    const f = api();
    const adapter = setup(<App />, f as unknown as typeof fetch);
    await userEvent.click(screen.getByRole('tab', { name: 'API-Token' }));
    await userEvent.type(screen.getByLabelText('API-Token'), 'swbt1.good');
    await userEvent.click(screen.getByText('Anmelden'));
    expect(await screen.findByText('Abmelden')).toBeInTheDocument();
    expect(await screen.findByTestId('who')).toHaveTextContent('root (admin@master)');
    expect(adapter.isAuthenticated()).toBe(true);
    await userEvent.click(screen.getByText('Abmelden'));
    expect(await screen.findByText('Anmelden')).toBeInTheDocument();
  });

  it('zeigt Fehler bei ungueltigem Token', async () => {
    const f = vi.fn().mockImplementation(async () => new Response('{"error":"unauthorized"}', { status: 401 }));
    const adapter = setup(<App />, f as unknown as typeof fetch);
    await userEvent.click(screen.getByRole('tab', { name: 'API-Token' }));
    await userEvent.type(screen.getByLabelText('API-Token'), 'swbt1.bad');
    await userEvent.click(screen.getByText('Anmelden'));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Token\/Sitzung ungültig/);
    expect(adapter.isAuthenticated()).toBe(false);
  });
});

describe('Benutzer-Login (Cookie-Session)', () => {
  it('meldet mit Passwort und TOTP an und sendet CSRF-Header bei Schreibzugriffen', async () => {
    const me: Me = { ...ME, kind: 'session', name: 'alice', csrf_token: 'csrf-1' };
    let loggedIn = false;
    const f = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
      if (!loggedIn && !url.endsWith('/session/login')) return new Response('{"error":"unauthorized"}', { status: 401 });
      if (url.endsWith('/session/login')) {
        loggedIn = true;
        expect(init?.credentials).toBe('same-origin');
        expect(JSON.parse(String(init?.body))).toEqual({ name: 'alice', password: 'pw-123456789012', totp_code: '123456' });
        return new Response(JSON.stringify(me), { status: 200 });
      }
      return new Response(url.endsWith('/me') ? JSON.stringify(me) : '[]', { status: 200 });
    });
    const adapter = new MultiAuthAdapter(new MemoryTokenAdapter(), new CookieSessionAdapter(f as unknown as typeof fetch));
    setup(<App />, f as unknown as typeof fetch, adapter);
    await userEvent.type(await screen.findByLabelText('Benutzername'), 'alice');
    await userEvent.type(screen.getByLabelText('Passwort'), 'pw-123456789012');
    await userEvent.type(screen.getByLabelText('TOTP-Code'), '123456');
    await userEvent.click(screen.getByText('Anmelden'));
    expect(await screen.findByTestId('who')).toHaveTextContent('alice (admin@master)');
    expect(adapter.headers('POST')).toEqual({ 'X-CSRF-Token': 'csrf-1' });
    expect(adapter.headers('GET')).toEqual({});
  });

  it('zeigt eine generische Fehlermeldung bei 401', async () => {
    const f = vi.fn().mockResolvedValue(new Response('{"error":"unauthorized"}', { status: 401 }));
    const adapter = new MultiAuthAdapter(new MemoryTokenAdapter(), new CookieSessionAdapter(f as unknown as typeof fetch));
    setup(<App />, f as unknown as typeof fetch, adapter);
    await userEvent.type(await screen.findByLabelText('Benutzername'), 'alice');
    await userEvent.type(screen.getByLabelText('Passwort'), 'x');
    await userEvent.type(screen.getByLabelText('TOTP-Code'), '123456');
    await userEvent.click(screen.getByText('Anmelden'));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Benutzer, Passwort oder TOTP-Code ungültig/);
    expect(adapter.isAuthenticated()).toBe(false);
  });
});

describe('rollenbewusste Anzeige', () => {
  function authed(): MultiAuthAdapter {
    const a = new MultiAuthAdapter();
    void a.login('swbt1.ok');
    return a;
  }

  it('viewer@zone sieht nur erlaubte Navigation', async () => {
    const me: Me = { ...ME, name: 'v', role: 'viewer', scope: 'zone:zone-a' };
    setup(<App />, api(me) as unknown as typeof fetch, authed());
    expect(await screen.findByTestId('who')).toHaveTextContent('v (viewer@zone:zone-a)');
    for (const hidden of ['API-Tokens', 'Benutzer', 'Audit', 'Peers', 'Master-Dry-Run', 'Enrollment', 'Allowlists']) {
      expect(screen.queryByRole('link', { name: hidden })).not.toBeInTheDocument();
    }
    expect(screen.getByRole('link', { name: 'Decisions' })).toBeInTheDocument();
  });

  it('admin@master sieht Benutzer, Audit und Master-Dry-Run', async () => {
    setup(<App />, api() as unknown as typeof fetch, authed());
    for (const shown of ['API-Tokens', 'Benutzer', 'Audit', 'Peers', 'Master-Dry-Run']) {
      expect(await screen.findByRole('link', { name: shown })).toBeInTheDocument();
    }
  });

  it('blendet Peer-Import fuer viewer@master aus', async () => {
    const me: Me = { ...ME, role: 'viewer' };
    setup(<Peers />, api(me) as unknown as typeof fetch, authed());
    expect(await screen.findByText(/erfordern admin mit Geltungsbereich master/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Angebot/)).not.toBeInTheDocument();
  });
});

describe('Master-Dry-Run und Audit', () => {
  it('zeigt den aktuellen Master-Dry-Run mit Frist', async () => {
    const f = api(ME, { '/api/v1/master/dry-run': { enabled: true, until_ms: 4_102_444_800_000 } });
    const a = new MultiAuthAdapter();
    void a.login('swbt1.ok');
    setup(<MasterDryRun />, f as unknown as typeof fetch, a);
    expect(await screen.findByText(/Master-Dry-Run ist AKTIV bis/)).toBeInTheDocument();
  });

  it('sendet Audit-Filter serverseitig', async () => {
    const f = api(ME, { '/api/v1/audit': { events: [], next_before_id: null } });
    const a = new MultiAuthAdapter();
    void a.login('swbt1.ok');
    setup(<Audit />, f as unknown as typeof fetch, a);
    await userEvent.type(await screen.findByLabelText('Aktion (exakt)'), 'decision.block');
    await userEvent.type(screen.getByLabelText('Akteur (exakt)'), 'alice');
    await userEvent.click(screen.getByRole('button', { name: 'Filtern' }));
    await vi.waitFor(() => {
      const urls = f.mock.calls.map((c) => String(c[0]));
      expect(urls.some((u) => u.includes('/audit?') && u.includes('action=decision.block') && u.includes('actor=alice'))).toBe(true);
    });
  });
});

function authed(): MultiAuthAdapter {
  const a = new MultiAuthAdapter();
  void a.login('swbt1.ok');
  return a;
}

const DEC: CommunityDecisionView = {
  observe_id: 'a'.repeat(32), block_id: 'b'.repeat(32), target: '203.0.113.0/24', state: 'canary', created_at: 1, canary_until: 2,
  promoted_at: null, expires_at: 3, score: 0.9, confidence: 0.8, scenarios: ['ssh-bf'], contributors: ['op1', 'op2'], disputed_at: 5,
  paused_until: 0, confirmed_at: null, withdrawn_at: null, withdrawn_reason: null, confirmations: 0,
  disputes: [{ operator_id: 'opx', peer_id: 'p1', at: 6, reason: 'falsch positiv', weight: 1.5, penalized: false }],
};
const COMMUNITY: CommunityStatusView = { enabled: true, candidates: [{ target: '198.51.100.7', voters: 2, weight: 1.25 }], decisions: [DEC] };

describe('Community', () => {
  it('Statusableitung', () => {
    expect(communityStatus(DEC, 10)).toBe('canary');
    expect(communityStatus({ ...DEC, state: 'distributed' }, 10)).toBe('block');
    expect(communityStatus({ ...DEC, paused_until: 100 }, 10)).toBe('paused');
    expect(communityStatus({ ...DEC, state: 'withdrawn', paused_until: 100 }, 10)).toBe('withdrawn');
  });

  it('zeigt Kandidaten, Decisions und Disputes', async () => {
    setup(<Community />, api(ME, { '/api/v1/community': COMMUNITY }) as unknown as typeof fetch, authed());
    expect(await screen.findByText('198.51.100.7')).toBeInTheDocument();
    expect(screen.getByText('1.25')).toBeInTheDocument();
    expect(screen.getByText('203.0.113.0/24')).toBeInTheDocument();
    expect(screen.getByText('Canary')).toBeInTheDocument();
    expect(screen.getByText('falsch positiv')).toBeInTheDocument();
  });

  it('Navigation nur fuer master-weite Rollen', async () => {
    const me: Me = { ...ME, role: 'viewer', scope: 'zone:z' };
    setup(<App />, api(me) as unknown as typeof fetch, authed());
    expect(await screen.findByTestId('who')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Community' })).not.toBeInTheDocument();
  });

  it('admin@master sieht den Link', async () => {
    setup(<App />, api() as unknown as typeof fetch, authed());
    expect(await screen.findByRole('link', { name: 'Community' })).toBeInTheDocument();
  });
});

