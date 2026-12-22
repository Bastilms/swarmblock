import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App } from '../App';
import { AuthProvider } from '../auth/AuthProvider';
import { MultiAuthAdapter } from '../auth/adapter';
import { ApiProvider } from '../api/ApiProvider';
import type { Me } from '../api/types';

/** Renders the signed-in app; `/me` returns `me`, every other endpoint an empty list. */
export function renderApp(me: Me) {
  const f = vi.fn().mockImplementation(async (url: string) => {
    const path = url.split('?')[0]!;
    return new Response(JSON.stringify(path.endsWith('/me') ? me : []), { status: 200 });
  });
  const adapter = new MultiAuthAdapter();
  void adapter.login('swbt1.ok');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AuthProvider adapter={adapter}>
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ApiProvider options={{ fetchImpl: f as unknown as typeof fetch }}>
            <App />
          </ApiProvider>
        </MemoryRouter>
      </QueryClientProvider>
    </AuthProvider>,
  );
}

describe('Navigation groups', () => {
  it('hides a group whose entries are all hidden by permissions', async () => {
    renderApp({ kind: 'token', name: 'v', role: 'viewer', scope: 'zone:z1', expires_at_ms: 1, idle_timeout_secs: null, csrf_token: null });
    expect(await screen.findByTestId('who')).toHaveTextContent('v (viewer@zone:z1)');
    expect(screen.getByRole('link', { name: 'Übersicht' })).toBeInTheDocument();
    expect(screen.getByText('Betrieb')).toBeInTheDocument();
    expect(screen.queryByText('Verbund')).not.toBeInTheDocument();
    expect(screen.queryByText('Verwaltung')).not.toBeInTheDocument();
  });
});
