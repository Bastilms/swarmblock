import { createContext, useContext, useMemo, useSyncExternalStore, type ReactNode } from 'react';
import type { AuthAdapter } from './adapter';

interface AuthCtx { adapter: AuthAdapter; authenticated: boolean }
const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ adapter, children }: { adapter: AuthAdapter; children: ReactNode }) {
  const authenticated = useSyncExternalStore(adapter.subscribe, () => adapter.isAuthenticated());
  const value = useMemo(() => ({ adapter, authenticated }), [adapter, authenticated]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error('AuthProvider fehlt');
  return c;
}
