import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useApi } from '../api/ApiProvider';
import { ConfirmButton, ErrorView, Field, Loading, Notice, PageHeader, Time } from '../components/common';
import { parseOffer } from '../lib/offer';
import { useMe } from '../lib/queries';
import { canMaster } from '../lib/permissions';
import type { JoinRequest, JoinResponse, PeerView, UpdatePeerRequest } from '../api/types';

const ROLES = ['peer', 'upstream_community', 'downstream_submaster'];
const TRUST = ['untrusted', 'observer', 'trusted', 'core'];
const MODES = ['none', 'observe', 'apply'];
/* German labels for the API values, which stay unchanged */
const ROLE_LABEL: Record<string, string> = { peer: 'Peer', upstream_community: 'Upstream-Community', downstream_submaster: 'Downstream-Sub-Master' };
const TRUST_LABEL: Record<string, string> = { untrusted: 'unvertraut', observer: 'Beobachter', trusted: 'vertraut', core: 'Kern' };
const MODE_LABEL: Record<string, string> = { none: 'keiner', observe: 'beobachten', apply: 'anwenden' };

function Fingerprints({ p }: { p: Pick<PeerView, 'ca_fingerprint' | 'key_id' | 'cert_fingerprint'> }) {
  return (
    <dl className="fp">
      <dt>CA-Fingerprint (BLAKE3)</dt>
      <dd><code>{p.ca_fingerprint}</code></dd>
      <dt>Key-ID</dt>
      <dd><code>{p.key_id}</code></dd>
      {p.cert_fingerprint && (<><dt>Leaf-Zertifikat (informativ)</dt><dd><code>{p.cert_fingerprint}</code></dd></>)}
    </dl>
  );
}

function ImportForm() {
  const api = useApi();
  const qc = useQueryClient();
  const [offer, setOffer] = useState('');
  const [checked, setChecked] = useState(false);
  const [role, setRole] = useState('peer');
  const [trust, setTrust] = useState('untrusted');
  const [mode, setMode] = useState('none');
  const [send, setSend] = useState(false);
  const [operator, setOperator] = useState('');
  const [enabled, setEnabled] = useState(true);
  const info = parseOffer(offer);
  const imp = useMutation({
    mutationFn: () =>
      api.importPeer({ offer: offer.trim(), role, trust_level: trust, receive_mode: mode, send_enabled: send, operator_id: operator.trim() || undefined, enabled }),
    onSuccess: () => {
      setChecked(false);
      return qc.invalidateQueries({ queryKey: ['peers'] });
    },
  });
  const mismatch = imp.data && info && (imp.data.ca_fingerprint !== info.ca_fingerprint || imp.data.key_id !== info.key_id);
  return (
    <section className="card">
      <h3>Peer-Angebot importieren</h3>
      <form onSubmit={(e) => { e.preventDefault(); imp.mutate(); }}>
        <Field label="Angebot (base64 oder JSON, aus `swarmblock-master peer export`)">
          <textarea rows={4} value={offer} onChange={(e) => { setOffer(e.target.value); setChecked(false); }} spellCheck={false} />
        </Field>
        {offer.trim() && !info && <div className="notice warn">Angebot nicht lesbar – der Master prüft es beim Import erneut.</div>}
        {info && (
          <div className="notice info">
            <p>Master <code>{info.master_id}</code> · {info.endpoint} · TLS-Name {info.tls_server_name}</p>
            <Fingerprints p={{ ca_fingerprint: info.ca_fingerprint, key_id: info.key_id, cert_fingerprint: info.cert_fingerprint ?? null }} />
            <p className="muted">Angaben aus dem Angebot; nach dem Import werden die vom Master gepinnten Werte angezeigt.</p>
          </div>
        )}
        <div className="grid">
          <Field label="Rolle"><select value={role} onChange={(e) => setRole(e.target.value)}>{ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select></Field>
          <Field label="Vertrauensstufe"><select value={trust} onChange={(e) => setTrust(e.target.value)}>{TRUST.map((r) => <option key={r} value={r}>{TRUST_LABEL[r]}</option>)}</select></Field>
          <Field label="Empfangsmodus"><select value={mode} onChange={(e) => setMode(e.target.value)}>{MODES.map((r) => <option key={r} value={r}>{MODE_LABEL[r]}</option>)}</select></Field>
          <Field label="Betreiber-ID (empfohlen bei apply)"><input value={operator} onChange={(e) => setOperator(e.target.value)} /></Field>
        </div>
        <label className="check"><input type="checkbox" checked={send} onChange={(e) => setSend(e.target.checked)} /> Senden an den Peer</label>
        <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Nach Import aktivieren</label>
        <label className="check">
          <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} /> Fingerprints out-of-band abgeglichen
        </label>
        <button type="submit" className="primary" disabled={!offer.trim() || !checked || imp.isPending}>Importieren</button>
      </form>
      <ErrorView error={imp.error} />
      {imp.data && (
        <Notice kind={mismatch ? 'warn' : 'ok'}>
          Peer <code>{imp.data.peer_id}</code> importiert. Gepinnte Werte des Masters:
          <Fingerprints p={imp.data} />
          {mismatch && <strong>Abweichung zum Angebot! Peer entfernen und Angebot neu prüfen.</strong>}
          {imp.data.warnings?.map((w) => <div key={w}>Hinweis: {w}</div>)}
        </Notice>
      )}
    </section>
  );
}

/** Joining an access master (small master); the token is never stored. */
function JoinForm() {
  const api = useApi();
  const qc = useQueryClient();
  const [token, setToken] = useState('');
  const [send, setSend] = useState(false);
  const [mode, setMode] = useState<JoinRequest['receive_mode']>('none');
  const [result, setResult] = useState<JoinResponse | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [left, setLeft] = useState(false);
  const refresh = () => Promise.all([qc.invalidateQueries({ queryKey: ['peers'] }), qc.invalidateQueries({ queryKey: ['community'] })]);
  // The token is only in the mutation variables; they are discarded immediately after submission.
  const join = useMutation({ mutationFn: (b: JoinRequest) => api.communityJoin(b), gcTime: 0 });
  const leave = useMutation({ mutationFn: () => api.communityLeave(), onSuccess: () => { setResult(null); setLeft(true); }, onSettled: refresh });
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const body: JoinRequest = { token: token.trim(), send_enabled: send, receive_mode: mode };
    setToken('');
    setResult(null);
    setError(null);
    setLeft(false);
    join.mutate(body, {
      onSuccess: (r) => setResult(r),
      onError: (err) => setError(err),
      onSettled: () => { join.reset(); void refresh(); },
    });
  };
  return (
    <section className="card">
      <h3>Access-Master beitreten</h3>
      <form onSubmit={submit} autoComplete="off">
        <Field label="Access-Token (swba1.…, wird nicht gespeichert)">
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <div className="grid">
          <Field label="Empfangsmodus (Access-Master)"><select value={mode} onChange={(e) => setMode(e.target.value as JoinRequest['receive_mode'])}>{MODES.map((r) => <option key={r} value={r}>{MODE_LABEL[r]}</option>)}</select></Field>
        </div>
        {mode !== 'none' && (
          <Notice>
            Nach dem Beitritt ist die Annahme-Policy leer: Auch bei <code>{mode}</code> wird nichts übernommen, bis in den Peer-Einstellungen unter <code>accept_policy</code> Zielzonen (<code>target_zones</code>) und Szenarien (<code>scenarios</code>) gesetzt sind.
          </Notice>
        )}
        <label className="check"><input type="checkbox" checked={send} onChange={(e) => setSend(e.target.checked)} /> Senden an den Access-Master</label>
        <button type="submit" className="primary" disabled={!token.trim() || join.isPending}>Beitreten</button>
      </form>
      <ErrorView error={error ?? leave.error} />
      {result && (
        <Notice kind="ok">
          Beigetreten: Account <code>{result.account_id}</code> bei Access-Master <code>{result.access_master_id}</code> (Community-Master <code>{result.community_master_id}</code>), Karenz bis <Time ms={result.grace_until_ms} />.
        </Notice>
      )}
      {left && <Notice kind="ok">Access-Master verlassen.</Notice>}
      <div className="actions">
        <ConfirmButton label="Access-Master verlassen" confirmLabel="Ja, verlassen" danger onConfirm={() => leave.mutate()} />
      </div>
    </section>
  );
}

function PeerEditor({ peer, onDone }: { peer: PeerView; onDone: () => void }) {
  const api = useApi();
  const qc = useQueryClient();
  const [f, setF] = useState({
    endpoint: peer.endpoint, tls: peer.tls_server_name, operator: peer.operator_id ?? '', role: peer.role,
    trust: peer.trust_level, score: String(peer.trust_score), send: peer.send_enabled, canary: peer.canary, mode: peer.receive_mode,
    accept: JSON.stringify(peer.accept_policy, null, 2), forward: JSON.stringify(peer.forward_policy, null, 2), rates: JSON.stringify(peer.rate_limits, null, 2),
  });
  const [jsonErr, setJsonErr] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const upd = useMutation({
    mutationFn: (b: UpdatePeerRequest) => api.updatePeer(peer.peer_id, b),
    onSuccess: (p) => {
      setWarnings(p.warnings ?? []);
      return qc.invalidateQueries({ queryKey: ['peers'] });
    },
  });
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((s) => ({ ...s, [k]: v }));
  const submit = () => {
    const score = Number(f.score);
    if (!Number.isFinite(score)) return setJsonErr('Trust-Wert muss eine Zahl sein');
    let accept: unknown, forward: unknown, rates: unknown;
    try {
      accept = JSON.parse(f.accept);
      forward = JSON.parse(f.forward);
      rates = JSON.parse(f.rates);
    } catch {
      return setJsonErr('Policy-Felder müssen gültiges JSON sein');
    }
    setJsonErr(null);
    upd.mutate({
      endpoint: f.endpoint, tls_server_name: f.tls, operator_id: f.operator, role: f.role, trust_level: f.trust,
      trust_score: score, send_enabled: f.send, canary: f.canary, receive_mode: f.mode, accept_policy: accept, forward_policy: forward, rate_limits: rates,
    });
  };
  return (
    <div className="card">
      <h4>Peer {peer.peer_id} bearbeiten</h4>
      <div className="grid">
        <Field label="Endpoint"><input value={f.endpoint} onChange={(e) => set('endpoint', e.target.value)} /></Field>
        <Field label="TLS-Servername"><input value={f.tls} onChange={(e) => set('tls', e.target.value)} /></Field>
        <Field label="Betreiber-ID (leer = löschen)"><input value={f.operator} onChange={(e) => set('operator', e.target.value)} /></Field>
        <Field label="Rolle"><select value={f.role} onChange={(e) => set('role', e.target.value)}>{ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}</select></Field>
        <Field label="Vertrauensstufe"><select value={f.trust} onChange={(e) => set('trust', e.target.value)}>{TRUST.map((r) => <option key={r} value={r}>{TRUST_LABEL[r]}</option>)}</select></Field>
        <Field label="Trust-Wert"><input value={f.score} onChange={(e) => set('score', e.target.value)} /></Field>
        <Field label="Empfangsmodus"><select value={f.mode} onChange={(e) => set('mode', e.target.value)}>{MODES.map((r) => <option key={r} value={r}>{MODE_LABEL[r]}</option>)}</select></Field>
      </div>
      <label className="check"><input type="checkbox" checked={f.send} onChange={(e) => set('send', e.target.checked)} /> Senden an den Peer</label>
      <label className="check"><input type="checkbox" checked={f.canary} onChange={(e) => set('canary', e.target.checked)} /> Canary-Teilmenge (nur Sub-Master: erhält neue Community-Decisions zuerst als observe)</label>
      <Field label="Annahme-Policy (JSON)"><textarea rows={5} value={f.accept} onChange={(e) => set('accept', e.target.value)} spellCheck={false} /></Field>
      <Field label="Weiterleitungs-Policy (JSON)"><textarea rows={5} value={f.forward} onChange={(e) => set('forward', e.target.value)} spellCheck={false} /></Field>
      <Field label="Rate-Limits (JSON)"><textarea rows={5} value={f.rates} onChange={(e) => set('rates', e.target.value)} spellCheck={false} /></Field>
      {jsonErr && <div className="notice error" role="alert">{jsonErr}</div>}
      <ErrorView error={upd.error} />
      {upd.isSuccess && <Notice kind="ok">Gespeichert.</Notice>}
      {warnings.map((w) => <Notice key={w} kind="warn">Warnung: {w}</Notice>)}
      <button type="button" className="primary" disabled={upd.isPending} onClick={submit}>Speichern</button>
      <button type="button" onClick={onDone}>Schließen</button>
    </div>
  );
}

function DisputeForm({ peerId }: { peerId: string }) {
  const api = useApi();
  const [target, setTarget] = useState('');
  const [id, setId] = useState('');
  const [reason, setReason] = useState('');
  const send = useMutation({
    mutationFn: () => api.disputePeer(peerId, { target: target.trim(), community_decision_id: id.trim(), reason: reason.trim() || undefined }),
  });
  return (
    <div className="card">
      <h4>Einspruch (Dispute) an {peerId} senden</h4>
      <form onSubmit={(e) => { e.preventDefault(); send.mutate(); }}>
        <div className="grid">
          <Field label="Ziel (IP oder CIDR)"><input value={target} onChange={(e) => setTarget(e.target.value)} /></Field>
          <Field label="Community-Decision-ID (32 Hex-Zeichen)"><input value={id} onChange={(e) => setId(e.target.value)} spellCheck={false} /></Field>
        </div>
        <Field label="Begründung (höchstens 256 Zeichen)"><textarea rows={2} maxLength={256} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
        <button type="submit" className="primary" disabled={!target.trim() || !/^[0-9a-fA-F]{32}$/.test(id.trim()) || send.isPending}>Einspruch senden</button>
      </form>
      <ErrorView error={send.error} />
      {send.isSuccess && <Notice kind="ok">Einspruch gesendet.</Notice>}
    </div>
  );
}

export function Peers() {
  const api = useApi();
  const canWrite = canMaster(useMe().data, 'admin');
  const qc = useQueryClient();
  const list = useQuery({ queryKey: ['peers'], queryFn: () => api.peers(), refetchInterval: 15_000 });
  const [editing, setEditing] = useState<string | null>(null);
  const [disputing, setDisputing] = useState<string | null>(null);
  const [withdrawn, setWithdrawn] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ['peers'] });
  const enable = useMutation({ mutationFn: (a: { id: string; enabled: boolean }) => api.peerEnabled(a.id, a.enabled), onSettled: refresh });
  const withdraw = useMutation({
    mutationFn: (id: string) => api.withdrawPeer(id),
    onSuccess: (r, id) => setWithdrawn(`${id}: ${r.withdrawn} Decisions zurückgezogen`),
    onSettled: refresh,
  });
  const remove = useMutation({ mutationFn: (id: string) => api.removePeer(id), onSettled: refresh });
  return (
    <>
      <PageHeader title="Peers" />
      {!canWrite && <p className="muted">Schreibende Aktionen erfordern admin mit Geltungsbereich master.</p>}
      {canWrite && <ImportForm />}
      {canWrite && <JoinForm />}
      <Loading q={list} />
      <ErrorView error={enable.error ?? withdraw.error ?? remove.error} />
      {withdrawn && <Notice kind="ok">{withdrawn}</Notice>}
      {list.data?.length === 0 && <Notice>Keine Peers.</Notice>}
      {list.data?.map((p) => (
        <section key={p.peer_id} className="card">
          <h3>{p.peer_id} <span className={`badge ${p.enabled ? 'active' : 'suspended'}`}>{p.enabled ? 'aktiv' : 'deaktiviert'}</span> {p.connected && <span className="badge ok">verbunden</span>}</h3>
          {p.warnings?.map((w) => <Notice key={w} kind="warn">{w}</Notice>)}
          <dl>
            <dt>Endpoint</dt><dd>{p.endpoint} ({p.tls_server_name})</dd>
            <dt>Rolle / Vertrauen / Modus</dt><dd>{ROLE_LABEL[p.role] ?? p.role} / {TRUST_LABEL[p.trust_level] ?? p.trust_level} ({p.trust_score}) / empfangen: {MODE_LABEL[p.receive_mode] ?? p.receive_mode}, senden: {p.send_enabled ? 'ja' : 'nein'}</dd>
            <dt>Betreiber</dt><dd>{p.operator_id ?? '–'}</dd>
            {p.role === 'downstream_submaster' && <><dt>Canary</dt><dd>{p.canary ? 'ja' : 'nein'}</dd></>}
            <dt>Decisions aktiv (durchgesetzt / beobachtet)</dt><dd>{p.active_applied} / {p.active_observed}</dd>
          </dl>
          <Fingerprints p={p} />
          {canWrite && (
          <div className="actions">
            <button type="button" onClick={() => setEditing(editing === p.peer_id ? null : p.peer_id)}>Bearbeiten</button>
            <ConfirmButton label={p.enabled ? 'Deaktivieren' : 'Aktivieren'} confirmLabel="Ja" danger={p.enabled} onConfirm={() => enable.mutate({ id: p.peer_id, enabled: !p.enabled })} />
            {p.role === 'upstream_community' && (
              <button type="button" onClick={() => setDisputing(disputing === p.peer_id ? null : p.peer_id)}>Einspruch (Dispute) senden</button>
            )}
            <ConfirmButton label="Decisions zurückziehen" confirmLabel="Ja, zurückziehen" danger onConfirm={() => withdraw.mutate(p.peer_id)} />
            <ConfirmButton label="Peer entfernen" confirmLabel="Ja, entfernen (Schlüssel wird gesperrt)" danger onConfirm={() => remove.mutate(p.peer_id)} />
          </div>
          )}
          {canWrite && disputing === p.peer_id && <DisputeForm peerId={p.peer_id} />}
          {canWrite && editing === p.peer_id && <PeerEditor key={JSON.stringify(p)} peer={p} onDone={() => setEditing(null)} />}
        </section>
      ))}
    </>
  );
}
