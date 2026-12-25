import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider } from '../auth/AuthProvider';
import { MemoryTokenAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import { PolicyEditor } from './PolicyEditor';
import defaultPolicyText from '../lib/testdata/default-policy.json?raw';

const policy = JSON.parse(defaultPolicyText) as Record<string, unknown>;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

function setup() {
  const putBodies: unknown[] = [];
  const f = vi.fn().mockImplementation(async (url: string, init?: RequestInit) => {
    const path = url.split('?')[0]!.replace('/api/v1', '');
    const method = init?.method ?? 'GET';
    if (method === 'PUT' && path === '/zones/z1/policy') {
      const body = JSON.parse(String(init?.body));
      putBodies.push(body);
      return json(body);
    }
    if (path === '/zones/z1/policy') return json(policy);
    return json({ error: 'nicht erwartet' }, 404);
  });
  const a = new MemoryTokenAdapter();
  a.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={a}>
      <QueryClientProvider client={qc}>
        <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
          <PolicyEditor zone="z1" />
        </ApiProvider>
      </QueryClientProvider>
    </AuthProvider>,
  );
  return { putBodies };
}

describe('PolicyEditor: k-Stufen', () => {
  it('laedt das echte Default ohne Fehler', async () => {
    setup();
    expect(await screen.findByLabelText('Stufe 0 min')).toHaveValue(0);
    expect(screen.getByLabelText('Stufe 1 min')).toHaveValue(5);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('button', { name: 'Policy speichern' })).toBeEnabled();
  });

  it('aendert, fuegt hinzu, entfernt und speichert Stufen als Objekte', async () => {
    const user = userEvent.setup();
    const { putBodies } = setup();
    await screen.findByLabelText('Stufe 1 min');

    // change a step
    await user.clear(screen.getByLabelText('Stufe 1 min'));
    await user.type(screen.getByLabelText('Stufe 1 min'), '6');
    // add one, then set it to 30 / 4
    await user.click(screen.getByRole('button', { name: 'Stufe hinzufügen' }));
    await user.clear(screen.getByLabelText('Stufe 3 min'));
    await user.type(screen.getByLabelText('Stufe 3 min'), '30');
    await user.clear(screen.getByLabelText('Stufe 3 k'));
    await user.type(screen.getByLabelText('Stufe 3 k'), '4');
    // remove one: the step with 6 clients
    await user.click(screen.getAllByRole('button', { name: 'Entfernen' })[1]!);

    await user.click(screen.getByRole('button', { name: 'Policy speichern' }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    const body = putBodies[0] as Record<string, unknown>;
    expect(body.k_tiers).toEqual([
      { min_clients: 0, k: 1 },
      { min_clients: 20, k: 3 },
      { min_clients: 30, k: 4 },
    ]);
    expect(body).toEqual({ ...policy, k_tiers: body.k_tiers });
  });
});

describe('PolicyEditor: JSON-Tab speichert nur den übernommenen Stand', () => {
  const hint = 'Änderungen im JSON erst übernehmen';

  it('speichern ist gesperrt, solange der JSON-Text nicht übernommen ist, und bleibt im JSON-Tab', async () => {
    const user = userEvent.setup();
    setup();
    await screen.findByLabelText('Stufe 1 min');
    await user.click(screen.getByRole('tab', { name: 'JSON' }));
    const ta = screen.getByLabelText('Policy-JSON');
    fireEvent.change(ta, { target: { value: JSON.stringify({ ...policy, t_local: 4 }, null, 2) } });

    expect(screen.getByRole('button', { name: 'Policy speichern' })).toBeDisabled();
    expect(screen.getByText(hint)).toBeVisible();

    // leaving the tab with unapplied text is refused: the text stays
    await user.click(screen.getByRole('tab', { name: 'Formular' }));
    expect(screen.getByLabelText('Policy-JSON')).toHaveValue(JSON.stringify({ ...policy, t_local: 4 }, null, 2));
    expect(screen.getByText(hint)).toBeVisible();
  });

  it('nach Übernehmen speichert der JSON-Tab den geänderten Stand', async () => {
    const user = userEvent.setup();
    const { putBodies } = setup();
    await screen.findByLabelText('Stufe 1 min');
    await user.click(screen.getByRole('tab', { name: 'JSON' }));
    fireEvent.change(screen.getByLabelText('Policy-JSON'), { target: { value: JSON.stringify({ ...policy, t_local: 4 }, null, 2) } });
    await user.click(screen.getByRole('button', { name: 'Übernehmen' }));
    await user.click(screen.getByRole('tab', { name: 'JSON' }));

    expect(screen.queryByText(hint)).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Policy speichern' }));
    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0]).toEqual({ ...policy, t_local: 4 });
    expect(await screen.findByText('Policy gespeichert.')).toBeVisible();
    // the text shows the saved policy, so the button is not blocked again
    expect(screen.getByLabelText('Policy-JSON')).toHaveValue(JSON.stringify({ ...policy, t_local: 4 }, null, 2));
    expect(screen.getByRole('button', { name: 'Policy speichern' })).toBeEnabled();
  });
});
