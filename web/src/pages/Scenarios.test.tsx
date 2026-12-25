import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { Scenarios } from './Scenarios';
import { MAX_SOURCE_BYTES, sourceBytes } from '../lib/scenarios';
import type { Me, ScenarioPackageView } from '../api/types';
import defaultSource from '../../../scenarios/default.toml?raw';

const admin: Me = { kind: 'token', name: 'root', role: 'admin', scope: 'master', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null };
const viewer: Me = { ...admin, role: 'viewer' };
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });
const EMPTY: ScenarioPackageView = { version: 0, issued_at_ms: 0, scenarios: [] };
const ACTIVE: ScenarioPackageView = { version: 1700000000, issued_at_ms: 1_700_000_000_000, scenarios: ['ssh-failed-password', 'http-probing'] };

function renderPage(me: Me, view: ScenarioPackageView, put?: (source: string) => Response) {
  const puts: string[] = [];
  const fetchImpl = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    if (path === '/me') return json(me);
    if (path === '/zones') return json([]);
    if (method === 'GET' && path === '/scenarios') return json(view);
    if (method === 'PUT' && path === '/scenarios') {
      const body = JSON.parse(String(init?.body)) as { source: string };
      puts.push(body.source);
      return put ? put(body.source) : json(ACTIVE);
    }
    return json([]);
  });
  const a = new MemoryTokenAdapter();
  a.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={a}>
      <QueryClientProvider client={qc}>
        <ApiProvider options={{ fetchImpl: fetchImpl as unknown as typeof fetch }}>
          <Scenarios />
        </ApiProvider>
      </QueryClientProvider>
    </AuthProvider>,
  );
  return { puts };
}

describe('Szenarien: Rollen', () => {
  it('zeigt dem Viewer das aktive Paket, aber kein Formular', async () => {
    renderPage(viewer, ACTIVE);
    expect(await screen.findByText('ssh-failed-password')).toBeInTheDocument();
    expect(screen.getByText('Der Quelltext des aktiven Pakets wird nicht angezeigt.')).toBeInTheDocument();
    expect(screen.queryByLabelText('TOML-Quelltext')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Verteilen' })).toBeNull();
    expect(await screen.findByText('Verteilen erfordert die Rolle admin.')).toBeInTheDocument();
  });

  it('zeigt ohne verteiltes Paket einen Hinweis', async () => {
    renderPage(admin, EMPTY);
    expect(await screen.findByText('Noch kein Paket verteilt.')).toBeInTheDocument();
  });
});

describe('Szenarien: verteilen', () => {
  it('lädt das Standardpaket und verteilt genau dessen Inhalt erst nach zweiter Bestätigung', async () => {
    const { puts } = renderPage(admin, EMPTY);
    await userEvent.click(await screen.findByRole('button', { name: 'Standardpaket laden' }));
    expect(screen.getByLabelText('TOML-Quelltext')).toHaveValue(defaultSource);

    await userEvent.click(screen.getByRole('button', { name: 'Verteilen' }));
    expect(puts).toEqual([]);
    await userEvent.click(screen.getByRole('button', { name: 'Ja, auf allen Clients ersetzen' }));

    expect(await screen.findByText(/Verteilt: Version 1700000000, 2 Szenarien/)).toBeInTheDocument();
    expect(puts).toEqual([defaultSource]);
  });

  it('fragt vor dem Laden, wenn im Feld schon Text steht', async () => {
    renderPage(admin, EMPTY);
    const area = await screen.findByLabelText('TOML-Quelltext');
    fireEvent.change(area, { target: { value: 'eigener Text' } });
    await userEvent.click(screen.getByRole('button', { name: 'Standardpaket laden' }));
    expect(area).toHaveValue('eigener Text');
    await userEvent.click(screen.getByRole('button', { name: 'Ja, Text ersetzen' }));
    expect(area).toHaveValue(defaultSource);
  });

  it('zeigt die Meldung des Masters und behält den Text', async () => {
    renderPage(admin, EMPTY, () => json({ error: 'invalid', message: 'scenario 3: unknown field' }, 422));
    const area = await screen.findByLabelText('TOML-Quelltext');
    fireEvent.change(area, { target: { value: '[[scenario]]\nname = "x"' } });
    await userEvent.click(screen.getByRole('button', { name: 'Verteilen' }));
    await userEvent.click(screen.getByRole('button', { name: 'Ja, auf allen Clients ersetzen' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('scenario 3: unknown field');
    expect(area).toHaveValue('[[scenario]]\nname = "x"');
    expect(screen.queryByText(/Verteilt: Version/)).toBeNull();
  });

  it('verteilt nicht, wenn der Text leer ist', async () => {
    renderPage(admin, EMPTY);
    expect(await screen.findByRole('button', { name: 'Verteilen' })).toBeDisabled();
  });
});

describe('Szenarien: Container-Quelle', () => {
  it('ergänzt die Docker-Quelle in den Szenarien mit file-Quelle', async () => {
    renderPage(admin, EMPTY);
    const area = await screen.findByLabelText('TOML-Quelltext');
    fireEvent.change(area, { target: { value: '[[scenario]]\nname = "web"\nsources = ["file:/var/log/nginx/access.log"]\n' } });
    await userEvent.type(screen.getByLabelText('Container'), 'web-nginx');
    await userEvent.click(screen.getByRole('button', { name: 'Als Quelle ergänzen' }));
    expect(area).toHaveValue('[[scenario]]\nname = "web"\nsources = ["docker:web-nginx", "file:/var/log/nginx/access.log"]\n');
    expect(screen.getByText('docker:web-nginx in 1 Szenario ergänzt.')).toBeInTheDocument();
  });

  it('meldet, wenn kein Szenario eine file-Quelle hat', async () => {
    renderPage(admin, EMPTY);
    const area = await screen.findByLabelText('TOML-Quelltext');
    fireEvent.change(area, { target: { value: '[[scenario]]\nname = "ssh"\nsources = ["journald:sshd"]\n' } });
    await userEvent.type(screen.getByLabelText('Container'), 'web-nginx');
    await userEvent.click(screen.getByRole('button', { name: 'Als Quelle ergänzen' }));
    expect(screen.getByText('Kein Szenario mit einer file-Quelle im Text.')).toBeInTheDocument();
    expect(area).toHaveValue('[[scenario]]\nname = "ssh"\nsources = ["journald:sshd"]\n');
  });
});

describe('Szenarien: Größe der Anfrage', () => {
  it('sperrt Verteilen, wenn die JSON-Anfrage über 1 MiB liegt, obwohl der Text darunter bleibt', async () => {
    renderPage(admin, EMPTY);
    const area = await screen.findByLabelText('TOML-Quelltext');
    // 600 000 bytes raw, but each newline becomes two bytes in the JSON body.
    const text = '\n'.repeat(600_000);
    expect(sourceBytes(text)).toBeLessThanOrEqual(MAX_SOURCE_BYTES);
    fireEvent.change(area, { target: { value: text } });
    expect(await screen.findByRole('alert')).toHaveTextContent('Der Text ist zu groß');
    expect(screen.getByRole('button', { name: 'Verteilen' })).toBeDisabled();
  });
});

describe('Szenarien: Dateigröße', () => {
  it('lehnt eine Datei über 1 MiB ab', async () => {
    renderPage(admin, EMPTY);
    const input = (await screen.findByLabelText(/Datei laden/)) as HTMLInputElement;
    const big = new File(['x'], 'big.toml', { type: 'text/plain' });
    Object.defineProperty(big, 'size', { value: MAX_SOURCE_BYTES + 1 });
    await userEvent.upload(input, big);
    expect(await screen.findByRole('alert')).toHaveTextContent('Die Datei ist größer als 1 MiB.');
    expect(screen.getByLabelText('TOML-Quelltext')).toHaveValue('');
  });
});
