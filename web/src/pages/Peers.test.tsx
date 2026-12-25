import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { Peers } from './Peers';
import type { Me, PeerPreview, PeerView, SignedOffer } from '../api/types';

const admin: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const viewer: Me = { ...admin, role: 'viewer' };
const OFFER: SignedOffer = { key_id: 'bb', payload: 'cGF5', ed25519: 'e', mldsa65: 'm' };
const PREVIEW: PeerPreview = {
  master_id: 'm2', operator_id: 'op2', endpoint: 'h:1', tls_server_name: 'localhost', ca_fingerprint: 'cafe01', key_id: 'beef02',
};
const PEER: PeerView = {
  peer_id: 'm2', operator_id: 'op2', endpoint: 'h:1', tls_server_name: 'localhost', enabled: true, send_enabled: true,
  receive_mode: 'observe', role: 'peer', canary: false, trust_score: 0.5, trust_level: 'observer', accept_policy: { min_score: 1 },
  forward_policy: {}, rate_limits: { messages_per_minute: 10 }, in_seq: 1, out_seq: 2, created_at_ms: 1, connected: true,
  last_exchange_ms: 0, active_applied: 3, active_observed: 4, decision_results: { bad_signature: 2, expired: 0 },
  ca_fingerprint: 'cafe01', key_id: 'beef02',
};

type Handler = (method: string, path: string, body: unknown) => Response | undefined;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function mockFetch(me: Me, peers: PeerView[] = [PEER], extra: Handler = () => undefined) {
  return vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    return (
      extra(method, path, body) ??
      (path === '/me' ? json(me) : path === '/peers' ? json(peers) : method !== 'GET' ? new Response(null, { status: 204 }) : json([]))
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
        <MemoryRouter>
          <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
            <Peers />
          </ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
}

const calls = (f: ReturnType<typeof vi.fn>, method: string, suffix: string) =>
  f.mock.calls.filter((c) => String(c[0]).split('?')[0]!.endsWith(suffix) && (c[1]?.method ?? 'GET') === method);

describe('Peer-Import in zwei Schritten', () => {
  it('prüft das Angebot, zeigt die Fingerprints und importiert erst nach dem Vergleich', async () => {
    const f = mockFetch(admin, [], (method, path) => {
      if (method === 'POST' && path === '/peers/preview') return json(PREVIEW);
      if (method === 'POST' && path === '/peers') return json({ ...PEER, peer_id: 'm2' }, 201);
      return undefined;
    });
    setup(f);
    await userEvent.click(await screen.findByLabelText(/Signiertes Angebot/));
    await userEvent.paste(JSON.stringify(OFFER));
    await userEvent.click(screen.getByRole('button', { name: 'Angebot prüfen' }));

    expect(await screen.findByText('cafe01')).toBeInTheDocument();
    expect(screen.getByText('beef02')).toBeInTheDocument();
    const btn = screen.getByRole('button', { name: 'Importieren' });
    expect(btn).toBeDisabled();
    await userEvent.click(screen.getByLabelText(/stimmen mit dem Betreiber überein/));
    expect(btn).toBeEnabled();
    await userEvent.click(btn);

    await vi.waitFor(() => expect(calls(f, 'POST', '/peers')).toHaveLength(1));
    const body = JSON.parse(calls(f, 'POST', '/peers')[0]![1].body);
    expect(body.offer).toEqual(OFFER);
    expect(body.confirm).toEqual({ ca_fingerprint: 'cafe01', key_id: 'beef02' });
    expect(body.operator_id).toBe('op2');
  });

  it('zeigt eine Fehlermeldung bei einem Angebot, das kein JSON-Objekt ist', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByLabelText(/Signiertes Angebot/));
    await userEvent.paste('[1,2]');
    await userEvent.click(screen.getByRole('button', { name: 'Angebot prüfen' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Angebot muss ein JSON-Objekt sein.');
    expect(calls(f, 'POST', '/peers/preview')).toHaveLength(0);
  });
});

describe('Peer-Tabelle', () => {
  it('zeigt Verbindung, letzten Austausch, Entscheidungen und Ablehnungen je Grund', async () => {
    setup(mockFetch(admin));
    const table = await screen.findByRole('table');
    const row = within(table).getByText('m2').closest('tr')!;
    expect(within(row).getByText('verbunden')).toBeInTheDocument();
    expect(within(row).getByText('nie')).toBeInTheDocument();
    expect(within(row).getByText('3 / 4')).toBeInTheDocument();
    expect(within(row).getByText('bad_signature: 2')).toBeInTheDocument();
    expect(within(row).queryByText(/expired/)).not.toBeInTheDocument();
  });

  it('lehnt eine Policy ab, die kein JSON-Objekt ist, und sendet dann nichts', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    const accept = screen.getByLabelText('Annahme-Policy (JSON-Objekt)');
    await userEvent.clear(accept);
    await userEvent.click(accept);
    await userEvent.paste('[1]');
    await userEvent.click(screen.getByRole('button', { name: 'Speichern' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Annahme-Policy muss ein JSON-Objekt sein.');
    expect(calls(f, 'PUT', '/peers/m2')).toHaveLength(0);
  });

  it('sendet beim Speichern eines anderen Feldes keinen Endpoint', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    await userEvent.type(screen.getByLabelText('TLS-Servername'), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Speichern' }));
    await screen.findByText('Gespeichert.');
    const body = JSON.parse(String(calls(f, 'PUT', '/peers/m2')[0]![1]?.body));
    expect(body).not.toHaveProperty('endpoint');
    expect(body.tls_server_name).toBe('localhostx');
  });

  it('sendet den Endpoint, wenn er geändert wurde', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    await userEvent.type(screen.getByLabelText('Endpoint'), '2');
    await userEvent.click(screen.getByRole('button', { name: 'Speichern' }));
    await screen.findByText('Gespeichert.');
    const body = JSON.parse(String(calls(f, 'PUT', '/peers/m2')[0]![1]?.body));
    expect(body.endpoint).toBe('h:12');
  });

  it('behält Eingaben im Formular, wenn die Liste neu geladen wird', async () => {
    let n = 0;
    const f = mockFetch(admin, [], (method, path) =>
      method === 'GET' && path === '/peers' ? json([{ ...PEER, last_exchange_ms: ++n }]) : undefined);
    setup(f);
    await userEvent.click(await screen.findByRole('button', { name: 'Bearbeiten' }));
    const tls = screen.getByLabelText('TLS-Servername');
    await userEvent.clear(tls);
    await userEvent.type(tls, 'neu.example');
    await userEvent.click(screen.getByRole('button', { name: 'Decisions zurückziehen' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, zurückziehen' }));
    await vi.waitFor(() => expect(n).toBeGreaterThan(1));
    expect(await screen.findByLabelText('TLS-Servername')).toHaveValue('neu.example');
  });

  it('entfernt mit keep_key, wenn das Kästchen gesetzt ist', async () => {
    const f = mockFetch(admin);
    setup(f);
    await userEvent.click(await screen.findByLabelText(/Schlüssel beim Entfernen nicht sperren/));
    await userEvent.click(screen.getByRole('button', { name: 'Peer entfernen' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, entfernen' }));
    await vi.waitFor(() => expect(calls(f, 'DELETE', '/peers/m2')).toHaveLength(1));
    expect(String(calls(f, 'DELETE', '/peers/m2')[0]![0])).toMatch(/\/peers\/m2\?keep_key=true$/);
  });
});

describe('Peers für Viewer', () => {
  it('zeigt die Liste, aber keine schreibenden Aktionen', async () => {
    setup(mockFetch(viewer));
    expect(await screen.findByRole('table')).toBeInTheDocument();
    expect(screen.queryByText('Peer-Angebot importieren')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Bearbeiten' })).not.toBeInTheDocument();
  });
});

describe('Verlauf der Peers', () => {
  const SERIES = {
    range: '24h', bucket_ms: 3600000, from_ms: 0, to_ms: 7200000, since_ms: 0,
    series: [
      { metric: 'decisions_adopted', label: 'm2', points: [1, 2] },
      { metric: 'decisions_withdrawn', label: 'm2', points: [0, 1] },
      { metric: 'messages', label: 'm2', points: [3, 4] },
    ],
  };
  const seriesFor = (series: unknown) => mockFetch(admin, [PEER], (method, path) => (method === 'GET' && path === '/peer-series' ? json(series) : undefined));

  it('steht nach der Peer-Tabelle und vor den Aktionen', async () => {
    setup(seriesFor(SERIES));
    const heading = await screen.findByRole('heading', { name: 'Verlauf' });
    const table = screen.getByText('verbunden').closest('table')!;
    const actions = screen.getByRole('heading', { name: 'Aktionen' });
    expect(table.compareDocumentPosition(heading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(heading.compareDocumentPosition(actions) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('zeigt Decisions als einen Chart mit zwei Teilen und Nachrichten daneben', async () => {
    setup(seriesFor(SERIES));
    const decisions = await screen.findByRole('heading', { name: 'Decisions' });
    const section = decisions.closest('section')!;
    const legend = section.querySelector('.chart-legend')!;
    expect(legend).toHaveTextContent('übernommen');
    expect(legend).toHaveTextContent('zurückgezogen');
    expect(legend.querySelectorAll('li')).toHaveLength(2);
    expect(screen.getByRole('heading', { name: 'Nachrichten' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Decisions übernommen' })).not.toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Decisions zurückgezogen' })).not.toBeInTheDocument();
  });

  it('zeigt bei einem Peer den Namen als Text ohne Auswahl', async () => {
    setup(seriesFor(SERIES));
    const heading = await screen.findByRole('heading', { name: 'Verlauf' });
    const head = heading.parentElement!;
    expect(within(head).getByText('m2')).toBeInTheDocument();
    expect(within(head).queryByRole('combobox')).not.toBeInTheDocument();
  });

  it('zeigt bei mehreren Peers eine Auswahl im Kopf des Verlaufs', async () => {
    const two = { ...SERIES, series: [...SERIES.series, { metric: 'messages', label: 'm3', points: [5, 0] }] };
    setup(seriesFor(two));
    const heading = await screen.findByRole('heading', { name: 'Verlauf' });
    const select = within(heading.parentElement!).getByRole('combobox', { name: 'Peer' });
    expect(select).toHaveValue('m2');
    await userEvent.selectOptions(select, 'm3');
    expect(select).toHaveValue('m3');
  });

  it('lässt den Abschnitt weg, wenn kein Peer im Zeitraum vorkommt', async () => {
    setup(seriesFor({ ...SERIES, series: [] }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Verlauf' })).not.toBeInTheDocument();
  });
});
