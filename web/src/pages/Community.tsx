import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, Notice, PageHeader, Time } from '../components/common';
import { TimeLeft } from '../components/TimeLeft';
import { useMe, useNow } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import type { CommunityDecisionView, JoinRequest } from '../api/types';

/** Display status: canary, block (distributed) or paused. */
export function communityStatus(d: CommunityDecisionView, now = Date.now()): 'canary' | 'block' | 'paused' {
  if (d.paused_until_ms > now) return 'paused';
  return d.state === 'canary' ? 'canary' : 'block';
}

const STATUS_TEXT: Record<ReturnType<typeof communityStatus>, string> = {
  canary: 'Canary',
  block: 'Block',
  paused: 'pausiert',
};

const MODES = ['none', 'observe', 'apply'] as const;
const MODE_LABEL: Record<JoinRequest['receive_mode'], string> = { none: 'keiner', observe: 'beobachten', apply: 'anwenden' };

/** Join an access master with a token. The token is cleared on submit and only kept in the mutation until it settles. */
function JoinForm() {
  const api = useApi();
  const qc = useQueryClient();
  const [token, setToken] = useState('');
  const [send, setSend] = useState(false);
  const [mode, setMode] = useState<JoinRequest['receive_mode']>('observe');
  const join = useMutation({
    mutationFn: (b: JoinRequest) => api.communityJoin(b),
    gcTime: 0,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['community'] }),
  });
  const leave = useMutation({
    mutationFn: () => api.communityLeave(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['community'] }),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const body: JoinRequest = { token: token.trim(), send_enabled: send, receive_mode: mode };
    setToken('');
    join.mutate(body);
  };
  return (
    <section className="card">
      <h3>Access-Master</h3>
      <form onSubmit={submit} className="inline-form">
        <Field label="Beitritts-Token (wird nach dem Absenden verworfen)">
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <label className="check">
          <input type="checkbox" checked={send} onChange={(e) => setSend(e.target.checked)} /> Senden an den Access-Master
        </label>
        <Field label="Empfangsmodus">
          <select value={mode} onChange={(e) => setMode(e.target.value as JoinRequest['receive_mode'])}>
            {MODES.map((r) => <option key={r} value={r}>{MODE_LABEL[r]}</option>)}
          </select>
        </Field>
        <button type="submit" className="primary" disabled={!token.trim() || join.isPending}>Beitreten</button>
      </form>
      <div className="actions">
        <ConfirmButton label="Austreten" confirmLabel="Ja, austreten" danger disabled={leave.isPending} onConfirm={() => leave.mutate()} />
      </div>
      <ErrorView error={join.error ?? leave.error} />
      {join.data && <Notice kind="ok">Beitritt eingerichtet. Karenz bis <Time ms={join.data.grace_until_ms} />.</Notice>}
      {leave.isSuccess && <Notice kind="ok">Austritt durchgeführt.</Notice>}
    </section>
  );
}

/** Admin withdrawal with a reason. Submitting the form after the warning text is the confirmation. */
function WithdrawForm({ decision, onDone }: { decision: CommunityDecisionView; onDone: () => void }) {
  const api = useApi();
  const qc = useQueryClient();
  const [reason, setReason] = useState('');
  const withdraw = useMutation({
    mutationFn: () => api.withdrawCommunityDecision(decision.observe_id, { reason: reason.trim() }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['community'] });
      onDone();
    },
  });
  return (
    <div className="card">
      <h5>Decision {decision.target} zurückziehen</h5>
      <p className="muted">
        Die Decision wird widerrufen und nicht mehr verteilt. Beitragende verlieren dadurch keinen Trust.
      </p>
      <form onSubmit={(e) => { e.preventDefault(); withdraw.mutate(); }}>
        <Field label="Begründung (höchstens 256 Zeichen)">
          <textarea rows={2} maxLength={256} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="confirm">
          <button type="submit" className="danger" disabled={!reason.trim() || withdraw.isPending}>
            Ja, zurückziehen
          </button>
          <button type="button" onClick={onDone}>Abbrechen</button>
        </div>
      </form>
      <ErrorView error={withdraw.error} />
    </div>
  );
}

export function Community() {
  const api = useApi();
  const canWrite = canMaster(useMe().data, 'admin');
  const q = useQuery({ queryKey: ['community'], queryFn: () => api.community(), refetchInterval: 15_000 });
  const [withdrawing, setWithdrawing] = useState<string | null>(null);
  const now = useNow();
  const c = q.data;
  return (
    <>
      <PageHeader title="Community" />
      <Loading q={q} />
      {c && !c.enabled && <Notice>Die Community-Rolle ist auf diesem Master nicht aktiv.</Notice>}
      {c && (
        <>
          <section className="card">
            <h3>Offene Kandidaten</h3>
            {c.candidates.length === 0 ? (
              <p className="muted">Keine Kandidaten.</p>
            ) : (
              <div className="table-wrap"><table>
                <thead><tr><th>Ziel</th><th>Stimmen (Betreiber)</th><th>Gewicht</th></tr></thead>
                <tbody>
                  {c.candidates.map((k) => (
                    <tr key={k.target}><td>{k.target}</td><td>{k.voters}</td><td>{k.weight}</td></tr>
                  ))}
                </tbody>
              </table></div>
            )}
          </section>
          <section className="card">
            <h3>Community-Decisions</h3>
            {c.decisions.length === 0 && <p className="muted">Keine Community-Decisions.</p>}
            {c.decisions.map((d) => {
              const st = communityStatus(d);
              return (
                <article key={d.observe_id} className="card">
                  <h4>
                    {d.target} <span className="badge">{STATUS_TEXT[st]}</span>
                    {d.review_needed && <> <span className="badge suspended">Prüfung nötig</span></>}
                  </h4>
                  <dl>
                    <dt>Decision-IDs (observe / block)</dt><dd><code>{d.observe_id}</code> / <code>{d.block_id}</code></dd>
                    <dt>Konfidenz / Score</dt><dd>{d.confidence} / {d.score}</dd>
                    <dt>Entstanden</dt><dd><Time ms={d.created_at_ms} /></dd>
                    <dt>Canary bis</dt><dd><Time ms={d.canary_until_ms} /></dd>
                    <dt>Ablauf</dt><dd><TimeLeft createdMs={d.created_at_ms} expiresMs={d.expires_at_ms} now={now} /></dd>
                    {d.promoted_at_ms > 0 && <><dt>Hochgestuft</dt><dd><Time ms={d.promoted_at_ms} /></dd></>}
                    {d.paused_until_ms > 0 && <><dt>Pausiert bis</dt><dd><Time ms={d.paused_until_ms} /></dd></>}
                    <dt>Szenarien</dt><dd>{d.scenarios.join(', ') || '–'}</dd>
                    <dt>Beteiligte Betreiber</dt><dd>{d.contributors.join(', ') || '–'}</dd>
                    <dt>Späte Bestätigungen</dt><dd>{d.confirmations}{d.confirmed_at_ms > 0 && <> (zuletzt <Time ms={d.confirmed_at_ms} />)</>}</dd>
                  </dl>
                  {d.disputes.length > 0 && (
                    <>
                      <h5>Disputes ({d.disputes.length})</h5>
                      <div className="table-wrap"><table>
                        <thead><tr><th>Zeit</th><th>Betreiber</th><th>Peer</th><th>Gewicht</th><th>Grund</th><th>Trust-Abzug</th></tr></thead>
                        <tbody>
                          {d.disputes.map((x) => (
                            <tr key={`${x.operator_id}-${x.at_ms}`}>
                              <td><Time ms={x.at_ms} /></td><td>{x.operator_id}</td><td>{x.peer_id}</td><td>{x.weight}</td><td>{x.reason}{x.automatic && <> <span className="badge">Hinweis</span></>}</td><td>{x.penalized ? 'ja' : 'nein'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table></div>
                    </>
                  )}
                  {canWrite && (
                    <div className="actions">
                      <button
                        type="button"
                        onClick={() => setWithdrawing(withdrawing === d.observe_id ? null : d.observe_id)}
                      >
                        Zurückziehen
                      </button>
                    </div>
                  )}
                  {canWrite && withdrawing === d.observe_id && (
                    <WithdrawForm decision={d} onDone={() => setWithdrawing(null)} />
                  )}
                </article>
              );
            })}
          </section>
        </>
      )}
      {canWrite && <JoinForm />}
    </>
  );
}
