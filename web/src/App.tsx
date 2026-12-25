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
import { ClientDetail } from './pages/ClientDetail';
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
import { Scenarios } from './pages/Scenarios';

export function App() {
  const { adapter, authenticated } = useAuth();
  // Error in the app state, so that it survives showing and hiding the login page.
  const [loginError, setLoginError] = useState<string | null>(null);
  // An existing cookie session is continued after a reload.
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
  if (!restored) return <p className="muted">Lädt …</p>;
  if (!authenticated) return <Login error={loginError} onError={setLoginError} />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="zones" element={<Zones />} />
        <Route path="clients" element={<Clients />} />
        <Route path="clients/:zone/:id" element={<ClientDetail />} />
        <Route path="enrollment" element={<RequirePerm allowed={(me) => atLeast(me, 'operator')}><Enrollment /></RequirePerm>} />
        <Route path="decisions" element={<Decisions />} />
        <Route path="allowlists" element={<RequirePerm allowed={(me) => atLeast(me, 'operator')}><Allowlists /></RequirePerm>} />
        <Route path="peers" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><Peers /></RequirePerm>} />
        <Route path="community" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><Community /></RequirePerm>} />
        <Route path="access" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><AccessAccounts /></RequirePerm>} />
        <Route path="scenarios" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><Scenarios /></RequirePerm>} />
        <Route path="api-tokens" element={<RequirePerm allowed={(me) => canMaster(me, 'admin')}><ApiTokens /></RequirePerm>} />
        <Route path="users" element={<RequirePerm allowed={(me) => canMaster(me, 'admin')}><Users /></RequirePerm>} />
        <Route path="audit" element={<RequirePerm allowed={(me) => atLeast(me, 'admin')}><Audit /></RequirePerm>} />
        <Route path="dry-run" element={<RequirePerm allowed={(me) => canMaster(me, 'viewer')}><MasterDryRun /></RequirePerm>} />
        <Route path="*" element={<p>Seite nicht gefunden.</p>} />
      </Route>
    </Routes>
  );
}
