import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ErrorView, Field, Loading, Notice } from '../components/common';
import { fmtTime } from '../lib/format';
import { useMe } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import type { CommunityDecisionView } from '../api/types';

/** Display status: canary, block (distributed), paused or withdrawn. */
export function communityStatus(d: CommunityDecisionView, now = Date.now()): 'canary' | 'block' | 'paused' | 'withdrawn' {
  if (d.state === 'withdrawn') return 'withdrawn';
  if (d.paused_until > now) return 'paused';
  return d.state === 'canary' ? 'canary' : 'block';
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
      <h5>Decision {decision.target} zurueckziehen</h5>
      <p className="muted">
        Die Decision wird widerrufen und nicht mehr verteilt. Beitragende verlieren dadurch keinen Trust.
      </p>
      <form onSubmit={(e) => { e.preventDefault(); withdraw.mutate(); }}>
        <Field label="Begruendung (hoechstens 256 Zeichen)">
          <textarea rows={2} maxLength={256} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="actions">
          <button type="submit" className="danger" disabled={!reason.trim() || withdraw.isPending}>
            Ja, zurueckziehen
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
  const c = q.data;
  return (
    <>
      <h2>Community</h2>
      <Loading q={q} />
      {c && !c.enabled && <Notice>Die Community-Rolle ist auf diesem Master nicht aktiv.</Notice>}
      {c && (
        <>
          <section className="card">
            <h3>Offene Kandidaten</h3>
            {c.candidates.length === 0 ? (
              <p className="muted">Keine Kandidaten.</p>
            ) : (
              <table>
                <thead><tr><th>Ziel</th><th>Stimmen (Betreiber)</th><th>Gewicht</th></tr></thead>
                <tbody>
                  {c.candidates.map((k) => (
                    <tr key={k.target}><td>{k.target}</td><td>{k.voters}</td><td>{k.weight}</td></tr>
                  ))}
                </tbody>
              </table>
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
                    {d.target} <span className="badge">{st}</span>
                    {d.review_needed && <> <span className="badge suspended">Prüfung nötig</span></>}
                  </h4>
                  <dl>
                    <dt>Decision-IDs (observe / block)</dt><dd><code>{d.observe_id}</code> / <code>{d.block_id}</code></dd>
                    <dt>Konfidenz / Score</dt><dd>{d.confidence} / {d.score}</dd>
                    <dt>Entstanden / Canary bis / Ablauf (TTL)</dt><dd>{fmtTime(d.created_at)} / {fmtTime(d.canary_until)} / {fmtTime(d.expires_at)}</dd>
                    {d.promoted_at !== null && <><dt>Hochgestuft</dt><dd>{fmtTime(d.promoted_at)}</dd></>}
                    {d.paused_until > 0 && <><dt>Pausiert bis</dt><dd>{fmtTime(d.paused_until)}</dd></>}
                    {d.withdrawn_at !== null && <><dt>Zurueckgezogen</dt><dd>{fmtTime(d.withdrawn_at)}{d.withdrawn_reason ? ` (${d.withdrawn_reason})` : ''}</dd></>}
                    <dt>Szenarien</dt><dd>{d.scenarios.join(', ') || '–'}</dd>
                    <dt>Beteiligte Betreiber</dt><dd>{d.contributors.join(', ') || '–'}</dd>
                    <dt>Spaete Bestaetigungen</dt><dd>{d.confirmations}{d.confirmed_at !== null ? ` (zuletzt ${fmtTime(d.confirmed_at)})` : ''}</dd>
                  </dl>
                  {d.disputes.length > 0 && (
                    <>
                      <h5>Disputes ({d.disputes.length})</h5>
                      <table>
                        <thead><tr><th>Zeit</th><th>Betreiber</th><th>Peer</th><th>Gewicht</th><th>Grund</th><th>Trust-Abzug</th></tr></thead>
                        <tbody>
                          {d.disputes.map((x) => (
                            <tr key={`${x.operator_id}-${x.at}`}>
                              <td>{fmtTime(x.at)}</td><td>{x.operator_id}</td><td>{x.peer_id}</td><td>{x.weight}</td><td>{x.reason}{x.automatic && <> <span className="badge">Hinweis</span></>}</td><td>{x.penalized ? 'ja' : 'nein'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </>
                  )}
                  {canWrite && st !== 'withdrawn' && (
                    <div className="actions">
                      <button
                        type="button"
                        onClick={() => setWithdrawing(withdrawing === d.observe_id ? null : d.observe_id)}
                      >
                        Zurueckziehen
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
    </>
  );
}
