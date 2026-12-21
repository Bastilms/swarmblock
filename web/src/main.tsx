import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { App } from './App';
import { AuthProvider } from './auth/AuthProvider';
import { MultiAuthAdapter } from './auth/adapter';
import { ApiProvider } from './api/ApiProvider';
import { ApiError } from './api/client';
import './styles.css';

const adapter = new MultiAuthAdapter();
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      retry: (n, e) => !(e instanceof ApiError && e.status !== 0 && e.status < 500) && n < 2,
    },
  },
});
// Beim Abmelden alle gecachten Daten verwerfen.
adapter.subscribe(() => {
  if (!adapter.isAuthenticated()) queryClient.clear();
});

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <AuthProvider adapter={adapter}>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <ApiProvider>
            <App />
          </ApiProvider>
        </BrowserRouter>
      </QueryClientProvider>
    </AuthProvider>
  </StrictMode>,
);
