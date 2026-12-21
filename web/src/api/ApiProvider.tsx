import { createContext, useContext, useMemo, type ReactNode } from 'react';
import { createApiClient, type ClientOptions } from './client';
import { endpoints, type Api } from './endpoints';
import { useAuth } from '../auth/AuthProvider';

const Ctx = createContext<Api | null>(null);

export function ApiProvider({ children, options }: { children: ReactNode; options?: ClientOptions }) {
  const { adapter } = useAuth();
  const api = useMemo(
    () =>
      endpoints(
        createApiClient(adapter, {
          // 401: discard the session, the app shows the login page.
          onUnauthorized: () => adapter.logout(),
          ...options,
        }),
      ),
    [adapter, options],
  );
  return <Ctx.Provider value={api}>{children}</Ctx.Provider>;
}

export function useApi(): Api {
  const c = useContext(Ctx);
  if (!c) throw new Error('ApiProvider fehlt');
  return c;
}
