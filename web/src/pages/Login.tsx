import { useState, type FormEvent } from 'react';
import { useAuth } from '../auth/AuthProvider';
import { useApi } from '../api/ApiProvider';
import { describeError } from '../api/client';

type Mode = 'user' | 'token';

export function Login({ error, onError }: { error: string | null; onError: (m: string | null) => void }) {
  const { adapter } = useAuth();
  const api = useApi();
  const [mode, setMode] = useState<Mode>('user');
  const [token, setToken] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    onError(null);
    setBusy(true);
    try {
      if (mode === 'token') {
        await adapter.login(token);
        // Check token: the zone list requires valid authentication.
        await api.zones();
      } else {
        await adapter.login({ name: name.trim(), password, totp_code: totp.trim() });
      }
    } catch (e) {
      adapter.logout();
      onError(describeError(e));
    } finally {
      setBusy(false);
      setToken('');
      setPassword('');
      setTotp('');
    }
  };

  const ready = mode === 'token' ? token.trim() !== '' : name.trim() !== '' && password !== '' && /^\d{6}$/.test(totp.trim());

  return (
    <main className="login-page">
      <div className="login-card">
        <h1>swarmblock Webpanel</h1>
        <div className="segmented" role="tablist" aria-label="Anmeldeart">
          <button type="button" role="tab" aria-selected={mode === 'user'} onClick={() => setMode('user')}>
            Benutzer
          </button>
          <button type="button" role="tab" aria-selected={mode === 'token'} onClick={() => setMode('token')}>
            API-Token
          </button>
        </div>
        <form onSubmit={submit}>
          {mode === 'token' ? (
            <>
              <label className="field">
                <span>API-Token</span>
                <input
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="swbt1.…"
                  required
                />
              </label>
              <p className="meta">Das Token wird nur im Arbeitsspeicher gehalten und beim Abmelden oder Neuladen verworfen.</p>
            </>
          ) : (
            <>
              <label className="field">
                <span>Benutzername</span>
                <input autoComplete="username" spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} required />
              </label>
              <label className="field">
                <span>Passwort</span>
                <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
              </label>
              <label className="field">
                <span>TOTP-Code</span>
                <input
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  value={totp}
                  onChange={(e) => setTotp(e.target.value)}
                  required
                />
              </label>
              <p className="meta">Die Sitzung liegt in einem HttpOnly-Cookie und läuft nach 30 Minuten Inaktivität bzw. 8 Stunden ab.</p>
            </>
          )}
          {error && (
            <div className="notice error" role="alert">
              {error}
            </div>
          )}
          <button type="submit" className="primary" disabled={busy || !ready}>
            Anmelden
          </button>
        </form>
      </div>
    </main>
  );
}
