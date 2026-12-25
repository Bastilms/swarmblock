import type { ApiClient } from './client';
import type * as T from './types';

const z = (zone: string) => `/zones/${encodeURIComponent(zone)}`;
const e = encodeURIComponent;

export function endpoints(c: ApiClient) {
  return {
    health: () => c.request<T.Health>('GET', '/health'),
    me: () => c.request<T.Me>('GET', '/me'),
    zones: () => c.request<T.ZoneView[]>('GET', '/zones'),
    createZone: (zone_id: string, policy?: T.ZonePolicy) =>
      c.request<T.ZoneView>('POST', '/zones', { body: { zone_id, policy } }),
    policy: (zone: string) => c.request<T.ZonePolicy>('GET', `${z(zone)}/policy`),
    putPolicy: (zone: string, policy: T.ZonePolicy) =>
      c.request<T.ZonePolicy>('PUT', `${z(zone)}/policy`, { body: policy }),
    zoneDryRun: (zone: string, enabled: boolean, until_ms?: number) =>
      c.request('PUT', `${z(zone)}/dry-run`, { body: { enabled, until_ms } }),
    masterDryRunStatus: () => c.request<T.MasterDryRunStatus>('GET', '/master/dry-run'),
    masterDryRun: (enabled: boolean, until_ms?: number) =>
      c.request('PUT', '/master/dry-run', { body: { enabled, until_ms } }),
    stats: (zone: string) => c.request<T.StatsView>('GET', `${z(zone)}/stats`),

    zoneSeries: (zone: string, range: T.SeriesView['range'], client?: string) =>
      c.request<T.SeriesView>('GET', `${z(zone)}/series`, { query: { range, client } }),
    peerSeries: (range: T.SeriesView['range']) => c.request<T.SeriesView>('GET', '/peer-series', { query: { range } }),

    clients: (zone: string) => c.request<T.ClientView[]>('GET', `${z(zone)}/clients`),
    approveClient: (zone: string, id: string, trust?: number, expectedAddress?: string) =>
      c.request<T.AdjustCounts>('POST', `${z(zone)}/clients/${e(id)}/approve`, {
        body: { trust, expected_address: expectedAddress } satisfies T.ApproveClientRequest,
      }),
    confirmClientAddress: (zone: string, id: string, address: string) =>
      c.request<T.AdjustCounts>('POST', `${z(zone)}/clients/${e(id)}/protect-address`, {
        body: { address } satisfies T.ConfirmClientAddressRequest,
      }),
    suspendClient: (zone: string, id: string) => c.request('POST', `${z(zone)}/clients/${e(id)}/suspend`),
    unsuspendClient: (zone: string, id: string) => c.request('POST', `${z(zone)}/clients/${e(id)}/unsuspend`),
    removeClient: (zone: string, id: string) => c.request('DELETE', `${z(zone)}/clients/${e(id)}`),
    clientDryRun: (zone: string, id: string, enabled: boolean, until_ms?: number) =>
      c.request('PUT', `${z(zone)}/clients/${e(id)}/dry-run`, { body: { enabled, until_ms } }),
    enrollmentToken: (zone: string, kind: string, ttl_secs: number) =>
      c.request<T.EnrollmentTokenResponse>('POST', `${z(zone)}/enrollment-tokens`, { body: { kind, ttl_secs } }),

    decisions: (zone: string, f: T.DecisionFilter, after_version?: number, limit = 50) =>
      c.request<T.DecisionPage>('GET', `${z(zone)}/decisions`, { query: { ...f, after_version, limit } }),
    block: (zone: string, target: string, ttl_secs: number, reason: string) =>
      c.request<T.BlockResponse>('POST', `${z(zone)}/decisions/block`, { body: { target, ttl_secs, reason } }),
    allow: (zone: string, target: string, ttl_secs: number, reason: string) =>
      c.request('POST', `${z(zone)}/decisions/allow`, { body: { target, ttl_secs, reason } }),
    removeDecision: (zone: string, id: string) => c.request('DELETE', `${z(zone)}/decisions/${e(id)}`),

    allowlist: (zone: string | null) =>
      c.request<T.AllowlistBody>('GET', zone ? `${z(zone)}/allowlist` : '/allowlist/global'),
    putAllowlist: (zone: string | null, entries: string[], reason?: string) =>
      c.request<T.AllowlistBody>('PUT', zone ? `${z(zone)}/allowlist` : '/allowlist/global', {
        body: { entries, reason: reason || undefined } satisfies T.AllowlistBody,
      }),

    knownServices: () => c.request<T.KnownServiceView[]>('GET', '/known-services'),
    confirmKnownService: (name: string, hash: string) =>
      c.request<T.KnownServiceView>('POST', `/known-services/${e(name)}/confirm`, { body: { hash } }),

    audit: (f: T.AuditFilter = {}, before_id?: number, limit = 50) =>
      c.request<T.AuditPage>('GET', '/audit', { query: { ...f, before_id, limit } }),

    users: () => c.request<T.UserView[]>('GET', '/users'),
    createUser: (b: T.CreateUser) => c.request<T.CreatedUser>('POST', '/users', { body: b }),
    deleteUser: (name: string) => c.request('DELETE', `/users/${e(name)}`),
    setUserDisabled: (name: string, disabled: boolean) =>
      c.request('PUT', `/users/${e(name)}/disabled`, { body: { disabled } }),
    resetTOTP: (name: string) => c.request<T.TOTPReset>('POST', `/users/${e(name)}/totp-reset`),

    apiTokens: () => c.request<T.ApiTokenView[]>('GET', '/api-tokens'),
    createApiToken: (b: T.CreateApiToken) => c.request<T.CreatedApiToken>('POST', '/api-tokens', { body: b }),
    revokeApiToken: (id: string) => c.request('DELETE', `/api-tokens/${e(id)}`),

    scenarios: () => c.request<T.ScenarioPackageView>('GET', '/scenarios'),
    putScenarios: (source: string) => c.request<T.ScenarioPackageView>('PUT', '/scenarios', { body: { source } }),

    peers: () => c.request<T.PeerView[]>('GET', '/peers'),
    peer: (id: string) => c.request<T.PeerView>('GET', `/peers/${e(id)}`),
    previewPeer: (offer: T.SignedOffer) => c.request<T.PeerPreview>('POST', '/peers/preview', { body: { offer } }),
    importPeer: (b: T.ImportPeerRequest) => c.request<T.PeerView>('POST', '/peers', { body: b }),
    updatePeer: (id: string, b: T.UpdatePeerRequest) => c.request<T.PeerView>('PUT', `/peers/${e(id)}`, { body: b }),
    peerEnabled: (id: string, enabled: boolean) => c.request('PUT', `/peers/${e(id)}/enabled`, { body: { enabled } }),
    withdrawPeer: (id: string) => c.request<{ withdrawn: number }>('POST', `/peers/${e(id)}/withdraw`),
    removePeer: (id: string, keepKey: boolean) =>
      c.request('DELETE', `/peers/${e(id)}`, { query: keepKey ? { keep_key: true } : undefined }),
    ownPeerOffer: () => c.request<T.SignedOffer>('GET', '/master/peer-offer'),
    community: () => c.request<T.CommunityStatusView>('GET', '/community'),
    withdrawCommunityDecision: (id: string, b: T.CommunityWithdrawRequest) =>
      c.request('POST', `/community/decisions/${e(id)}/withdraw`, { body: b }),

    accessAccounts: (after?: string, limit = 100) =>
      c.request<T.AccessAccountView[]>('GET', '/access/accounts', { query: { after, limit } }),
    createAccessAccount: (b: T.CreateAccessAccount) =>
      c.request<T.AccessAccountView>('POST', '/access/accounts', { body: b }),
    accessAccount: (id: string) => c.request<T.AccessAccountDetailView>('GET', `/access/accounts/${e(id)}`),
    accessAccountStats: (id: string) => c.request<T.AccountStats>('GET', `/access/accounts/${e(id)}/stats`),
    removeAccessAccount: (id: string, ban: boolean) =>
      c.request('DELETE', `/access/accounts/${e(id)}`, { query: ban ? { ban: true } : undefined }),
    issueAccessToken: (id: string) => c.request<T.AccessTokenResponse>('POST', `/access/accounts/${e(id)}/tokens`),
    invalidateAccessTokens: (id: string) =>
      c.request<{ invalidated: number }>('DELETE', `/access/accounts/${e(id)}/tokens`),
    suspendAccessAccount: (id: string) => c.request('POST', `/access/accounts/${e(id)}/suspend`),
    resumeAccessAccount: (id: string) => c.request('POST', `/access/accounts/${e(id)}/resume`),
    revokeAccessKey: (id: string, keyId: string) =>
      c.request('DELETE', `/access/accounts/${e(id)}/keys/${e(keyId)}`),
    communityJoin: (b: T.JoinRequest) => c.request<T.JoinResponse>('POST', '/community/join', { body: b }),
    communityLeave: () => c.request('DELETE', '/community/join'),
  };
}

export type Api = ReturnType<typeof endpoints>;
