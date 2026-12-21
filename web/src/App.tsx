import { useEffect, useState } from 'react';
import { Route, Routes } from 'react-router-dom';
import { useAuth } from './auth/AuthProvider';
import { Layout } from './components/Layout';
import { RequirePerm } from './components/common';
import { atLeast, canMaster } from './lib/permissions';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { Zones } from './pages/Zones';
import { Clients } from './pages/Clients';
import { Enrollment } from './pages/Enrollment';
import { Decisions } from './pages/Decisions';
import { Allowlists } from './pages/Allowlists';
import { Peers } from './pages/Peers';
import { Community } from './pages/Community';
import { AccessAccounts } from './pages/AccessAccounts';
import { ApiTokens } from './pages/ApiTokens';
import { Users } from './pages/Users';
import { Audit } from './pages/Audit';
import { MasterDryRun } from './pages/MasterDryRun';

export function App() {
  const { adapter, authenticated } = useAuth();
  // Fehler im App-Zustand, damit er das Aus-/Einblenden der Login-Seite uebersteht.
  const [loginError, setLoginError] = useState<string | null>(null);
  // Eine bestehende Cookie-Session wird nach dem Neuladen fortgesetzt.
  const [restored, setRestored] = useState(!adapter.restore);
  useEffect(() => {
    let alive = true;
    void (adapter.restore?.() ?? Promise.resolve()).finally(() => {
      if (alive) setRestored(true);
    });
    return () => {
      alive = false;
    };
  }, [adapter]);
  if (!restored) return <p className="muted">Laedt …</p>;
  if (!authenticated) return <Login error={loginError} onError={setLoginError} />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="zones" element={<Zones />} />
        <Route path="clients" element={<Clients />} />
        <Route path="enrollment" element={<RequirePerm allowed={(me) => atLeast(me, 'operator')}><Enrollment /></RequirePerm>} />
        <Route path="decisions" element={<Decisions />} />
        <Route path="allowlists" element={<RequirePerm allowed={(me) => atLeast(me, 'operator')}><Allowlists /></RequirePerm>} />
        <Route path="peers" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><Peers /></RequirePerm>} />
        <Route path="community" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><Community /></RequirePerm>} />
        <Route path="access" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><AccessAccounts /></RequirePerm>} />
        <Route path="api-tokens" element={<RequirePerm allowed={(me) => canMaster(me, 'admin')}><ApiTokens /></RequirePerm>} />
        <Route path="users" element={<RequirePerm allowed={(me) => canMaster(me, 'admin')}><Users /></RequirePerm>} />
        <Route path="audit" element={<RequirePerm allowed={(me) => atLeast(me, 'admin')}><Audit /></RequirePerm>} />
        <Route path="dry-run" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><MasterDryRun /></RequirePerm>} />
        <Route path="*" element={<p>Seite nicht gefunden.</p>} />
      </Route>
    </Routes>
  );
}
