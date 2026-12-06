import type { AccountTenant } from '@/lib/api-helpers'
import { consoleRank, type ConsoleRolesPayload } from './consoleRoles'
import type { SpKeyState } from './samlSp'
import type { OrgSettings } from '@/lib/orgPolicy'
import type { SsoApp } from '@/lib/ssoApp'
import type { ClaimSpec, PreviewRequest, PreviewResponse, TemplateResponse } from '@/lib/jwtTemplate'

const BASE = ''

/**
 * Error from a call to the server. `message` is the server's `error` text (or `HTTP <status>`),
 * `body` the parsed JSON body when there was one, and `retryAfter` the seconds of a
 * `Retry-After` header (429s).
 */
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public body?: unknown,
    public retryAfter?: number,
  ) {
    super(message)
  }
}

/** Build an `ApiError` from a failed response. Never throws. */
export async function errorFromResponse(res: Response): Promise<ApiError> {
  const text = await res.text().catch(() => '')
  let body: unknown = undefined
  try { body = text ? JSON.parse(text) : undefined } catch { body = undefined }
  const b = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>
  const nested = b.error && typeof b.error === 'object' ? (b.error as Record<string, unknown>) : null
  // A coded answer (`{"error": "<code>", "message": "<text>"}`, server `ApiError::coded`) keeps its code in
  // `body.error` and its words in `message`; the older shape has only `{"error": "<text>"}`.
  const coded = typeof b.error === 'string' && typeof b.message === 'string' && b.message
  const message =
    coded ||
    (typeof b.error === 'string' && b.error) ||
    (nested && typeof nested.message === 'string' && nested.message) ||
    (typeof b.message === 'string' && b.message) ||
    (typeof b.error_description === 'string' && b.error_description) ||
    (!body && text && text.length < 300 ? text : '') ||
    `HTTP ${res.status}`
  const ra = res.headers.get('retry-after')
  const retryAfter = ra && /^\d+$/.test(ra.trim()) ? parseInt(ra, 10) : undefined
  return new ApiError(res.status, message, body, retryAfter)
}

// ── Browser session ───────────────────────────────────────────────────────────
// The web app holds no token. After sign-in it exchanges the token pair once (`startWebSession`) for an
// `HttpOnly` `__Host-lullaby_session` cookie, which the page cannot read; every later call rides on that
// cookie with no `Authorization` header. `npm run dev` (Vite on another origin, no `Secure` context) is
// therefore unsupported for signed-in pages: use a build served by the Rust server, or the mock harness.

/** Keys the pre-cookie web app kept its tokens under. Only `migrateLegacyTokens` still touches them. */
const LEGACY_ACCESS_KEY = 'access_token'
const LEGACY_REFRESH_KEY = 'refresh_token'

// The exchange is single use: the same refresh token sent twice revokes the session. One in flight, shared.
let exchangeInFlight: Promise<void> | null = null

/**
 * POST /web/session: trade the tokens of a fresh sign-in for the session cookie (204, nothing to read).
 * Throws `ApiError` when the server refuses (`401 invalid_session`, `403 origin_refused`). Only a session the hosted
 * sign-in created (no client) becomes a cookie; any OAuth client's session is `invalid_session`
 * (server 647938a). A second call while one is running gets that same promise, so React StrictMode double effects
 * cannot spend a token twice.
 */
export function startWebSession(accessToken: string, refreshToken: string): Promise<void> {
  if (exchangeInFlight) return exchangeInFlight
  exchangeInFlight = (async () => {
    const res = await fetch(`${BASE}/web/session`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refreshToken, access_token: accessToken }),
    })
    if (!res.ok) throw await errorFromResponse(res)
  })().finally(() => { exchangeInFlight = null })
  return exchangeInFlight
}

/** DELETE /web/session: the server revokes the session and clears the cookie. Never throws. */
async function endWebSession(): Promise<void> {
  await fetch(`${BASE}/web/session`, { method: 'DELETE', credentials: 'same-origin' }).catch(() => undefined)
}

let legacyMigration: Promise<void> | null = null

/**
 * One-time move of a session from the old `localStorage` tokens to the cookie. Runs once per page load,
 * before the first profile call; the tokens are deleted whatever the outcome (a refused exchange means the
 * old session is gone, and the person signs in again). The server no longer waives the access token for this
 * (`migrate` was removed in 647938a), so an expired one is refused and the person signs in once. Delete this
 * function and its call in `AuthProvider` once old sessions have expired.
 */
export function migrateLegacyTokens(): Promise<void> {
  legacyMigration ??= (async () => {
    let refresh: string | null = null
    let access = ''
    try {
      refresh = localStorage.getItem(LEGACY_REFRESH_KEY)
      access = localStorage.getItem(LEGACY_ACCESS_KEY) ?? ''
    } catch { return /* no storage: nothing to move */ }
    try {
      if (refresh && access) await startWebSession(access, refresh)
    } catch { /* refused: the profile call then says signed out */ } finally {
      try {
        localStorage.removeItem(LEGACY_ACCESS_KEY)
        localStorage.removeItem(LEGACY_REFRESH_KEY)
      } catch { /* private browsing */ }
    }
  })()
  return legacyMigration
}

// ── Session end (session gone, account suspended) ────────────────────────────

export type SignedOutReason = 'expired' | 'suspended'
export const SIGNED_OUT_EVENT = 'lullaby:signed-out'
/** An admin route said `admin_mfa_required`: the administrator has no second factor and must set one up. */
export const ADMIN_MFA_EVENT = 'lullaby:admin-mfa-required'

/**
 * Why the console wants a new sign-in (the detail of `SIGN_IN_AGAIN_EVENT`):
 * - `second_factor`: `403 admin_mfa_sign_in_required`, the administrator has a second factor but this session's
 *   sign-in did not use it (its `amr` has one factor class, or none; server e6d1a75 and 8a4ad81);
 * - `console_session`: `401 console_session_required`, the console was called without a hosted sign-in session.
 */
export type SignInAgainReason = 'second_factor' | 'console_session'
export const SIGN_IN_AGAIN_EVENT = 'lullaby:sign-in-again'

function askToSignInAgain(reason: SignInAgainReason) {
  try {
    window.dispatchEvent(new CustomEvent<SignInAgainReason>(SIGN_IN_AGAIN_EVENT, { detail: reason }))
  } catch { /* no window */ }
}

/** Tell the app (AuthProvider listens) that the session is over. */
function endSession(reason: SignedOutReason) {
  try {
    window.dispatchEvent(new CustomEvent<SignedOutReason>(SIGNED_OUT_EVENT, { detail: reason }))
  } catch { /* no window */ }
}

// A 401 on an authenticated call usually means the session is gone, but some routes also answer 401 for a wrong
// code or password. One shared GET /profile settles which: only a 401 there ends the session.
let sessionCheck: Promise<boolean> | null = null
function sessionStillValid(): Promise<boolean> {
  sessionCheck ??= fetch(`${BASE}/profile`, { credentials: 'same-origin' })
    .then((res) => res.status !== 401)
    .catch(() => true)
    .finally(() => { sessionCheck = null })
  return sessionCheck
}

/**
 * `fetch` with the session cookie (no `Authorization` header). A 401 that `GET /profile` confirms ends the
 * session, and so does `403 account_suspended`. A console refusal that a new sign-in fixes
 * (`admin_mfa_sign_in_required`, `console_session_required`) raises `SIGN_IN_AGAIN_EVENT`. The response is returned
 * as is.
 */
export async function authedFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(`${BASE}${path}`, { ...init, credentials: 'same-origin' })
  if (res.status === 401 && path !== '/profile') {
    const body = await res.clone().json().catch(() => null) as { error?: unknown } | null
    if (body?.error === 'console_session_required') askToSignInAgain('console_session')
    else if (!await sessionStillValid()) endSession('expired')
  } else if (res.status === 403) {
    const copy = res.clone()
    const body = await copy.json().catch(() => null) as { error?: unknown } | null
    if (body?.error === 'account_suspended') endSession('suspended')
    else if (body?.error === 'admin_mfa_required') {
      try { window.dispatchEvent(new Event(ADMIN_MFA_EVENT)) } catch { /* no window */ }
    } else if (body?.error === 'admin_mfa_sign_in_required') askToSignInAgain('second_factor')
  }
  return res
}

/** JSON request. Throws `ApiError` on a non-2xx; a 204 or an empty body resolves to `undefined`. */
async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  if (options.body !== undefined && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const res = await authedFetch(path, { ...options, headers })
  if (!res.ok) throw await errorFromResponse(res)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  if (!text) return undefined as T
  try {
    return JSON.parse(text) as T
  } catch {
    throw new ApiError(res.status, "The server sent an answer this page can't read.")
  }
}

const json = (body: unknown) => (body === undefined ? undefined : JSON.stringify(body))
const get = <T>(path: string) => request<T>(path)
const post = <T>(path: string, body?: unknown, headers?: Record<string, string>) =>
  request<T>(path, { method: 'POST', body: json(body), headers })
const put = <T>(path: string, body?: unknown, headers?: Record<string, string>) =>
  request<T>(path, { method: 'PUT', body: json(body), headers })
const del = <T>(path: string, body?: unknown, headers?: Record<string, string>) =>
  request<T>(path, { method: 'DELETE', body: json(body), headers })

/** A list the server may send bare or wrapped as `{ [key]: [...] }`. */
function listOf<T>(data: unknown, key: string): T[] {
  if (Array.isArray(data)) return data as T[]
  const inner = data && typeof data === 'object' ? (data as Record<string, unknown>)[key] : undefined
  return Array.isArray(inner) ? (inner as T[]) : []
}

function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

const enc = encodeURIComponent
/** The step-up proof header (`X-Lullaby-Step-Up`, see `lib/api/console.ts`), or none. Kept here so this file does not import that one. */
const proofHeader = (proof?: string) => (proof ? { 'X-Lullaby-Step-Up': proof } : undefined)

/** A write to the SSO draft: the step-up proof when acting by power, and the draft's version in `If-Match` once there is a draft. */
const draftHeaders = (proof?: string, draftVersion?: number): Record<string, string> => ({
  ...(proof ? { 'X-Lullaby-Step-Up': proof } : {}),
  ...(draftVersion ? { 'If-Match': `"${draftVersion}"` } : {}),
})

/** The server writes roles with `{:?}` lowercased (`superadmin`); the UI uses `super_admin`. */
export function normalizeRole(role: string | undefined | null): string {
  const r = (role || 'user').toLowerCase()
  return r === 'superadmin' ? 'super_admin' : r
}

/** Admin power: Admin or Owner. Read-only and Support are console roles below it (`consoleRank` in `lib/consoleRoles.ts`). */
export const isAdminRole = (role: string | undefined | null) => consoleRank(role) >= 3

function joinLocation(city?: string | null, country?: string | null): string | undefined {
  return [city, country].filter(Boolean).join(', ') || undefined
}

// ── Auth ──────────────────────────────────────────────────────────────────────
interface LoginResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  requires_mfa?: boolean
  mfa_token?: string
  mfa_methods?: string[]
}

export const authApi = {
  login: async (email: string, password: string) => {
    const res = await post<LoginResponse>('/login', { email, password })
    if (res.access_token) await startWebSession(res.access_token, res.refresh_token)
    return res
  },
  /** DELETE /web/session: ends the session on the server and clears the cookie. */
  logout: endWebSession,
  profile: async () => {
    const p = await get<Profile>('/profile')
    return { ...p, role: normalizeRole(p.role) }
  },
  updateProfile: (data: { name?: string; avatar_url?: string; recovery_email?: string }) => put('/profile', data),
  changePassword: (current: string, next: string) =>
    put('/password', { current_password: current, new_password: next }),
  /** POST /email/resend: send the verification link for the account address again. */
  resendVerification: () => post<{ message: string }>('/email/resend'),
  /** POST /account/reauth/otp: a code for a passwordless account to prove it is the owner. */
  reauthOtp: () => post<ReauthOtp>('/account/reauth/otp'),
}

// ── Admin ─────────────────────────────────────────────────────────────────────

interface RawAdminUser {
  id: string
  email: string
  email_verified: boolean
  name?: string | null
  phone?: string | null
  status: string
  role: string
  created_at: string
  last_login?: string | null
  last_login_at?: string | null
  has_2fa?: boolean
  failed_login_attempts?: number
  locked_until?: string | null
}

const toAdminUser = (u: RawAdminUser): AdminUser => ({
  id: u.id,
  email: u.email,
  email_verified: u.email_verified,
  name: u.name || undefined,
  phone: u.phone || undefined,
  status: u.status,
  role: normalizeRole(u.role),
  created_at: u.created_at,
  last_login: u.last_login_at || u.last_login || undefined,
  mfa_enabled: !!u.has_2fa,
  failed_login_attempts: u.failed_login_attempts ?? 0,
  locked_until: u.locked_until || undefined,
})

interface RawImpersonationLog {
  id: string
  admin_id: string
  admin_email?: string | null
  admin?: { email?: string | null } | null
  target_user_id: string
  target_user_email?: string | null
  target_email?: string | null
  target_user?: { email?: string | null } | null
  reason?: string | null
  started_at?: string
  created_at?: string
  expires_at?: string
  ended_at?: string | null
  end_reason?: string | null
  ip_address?: string | null
}

const toImpersonationLog = (l: RawImpersonationLog): ImpersonationLog => ({
  id: l.id,
  admin_id: l.admin_id,
  admin_email: l.admin_email || l.admin?.email || undefined,
  target_user_id: l.target_user_id,
  target_user_email: l.target_user_email || l.target_email || l.target_user?.email || undefined,
  reason: l.reason || undefined,
  started_at: l.started_at || l.created_at || '',
  expires_at: l.expires_at,
  ended_at: l.ended_at || undefined,
  end_reason: l.end_reason || undefined,
  ip_address: l.ip_address || undefined,
})

export const adminApi = {
  stats: () => get<AdminStats>('/admin/stats'),
  /** GET /admin/console-roles: the roles and the minimum role of every capability, from the server's route table. */
  consoleRoles: () => get<ConsoleRolesPayload>('/admin/console-roles'),
  enhancedStats: () => get<EnhancedStats>('/admin/stats/enhanced'),
  /** GET /admin/users with server-side search, filters, sort and limit/offset paging. */
  users: async (q: UserQuery = {}): Promise<PaginatedUsers> => {
    const data = await get<{ users?: RawAdminUser[]; total?: number; limit?: number; offset?: number }>(
      `/admin/users${qs({ limit: q.limit, offset: q.offset, q: q.q, status: q.status, role: q.role, mfa: q.mfa, sort: q.sort })}`,
    )
    const users = listOf<RawAdminUser>(data, 'users').map(toAdminUser)
    return {
      users,
      total: data?.total ?? users.length,
      limit: data?.limit ?? q.limit ?? users.length,
      offset: data?.offset ?? q.offset ?? 0,
    }
  },
  getUser: async (id: string) => toAdminUser(await get<RawAdminUser>(`/admin/users/${enc(id)}`)),
  /** DELETE /admin/users/:id. `proof` is the step-up proof for `console_user_delete` (`stepUpHeaders`). */
  deleteUser: (id: string, proof?: string) =>
    del<AdminActionResult>(`/admin/users/${enc(id)}`, undefined, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
  /** PUT /admin/users/:id/status. Suspending needs a `console_user_ban` proof; activating needs none. */
  updateStatus: (id: string, status: 'active' | 'suspended', reason?: string, proof?: string) =>
    put<AdminActionResult>(`/admin/users/${enc(id)}/status`, { status, reason: reason || undefined }, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
  /** PUT /admin/users/:id/role needs a `console_role_change` proof (`stepUpHeaders`). */
  updateRole: (id: string, role: string, proof?: string) =>
    put<AdminActionResult>(`/admin/users/${enc(id)}/role`, { role }, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
  /**
   * POST /admin/users/bulk-status: 1 to 100 accounts in one request. A suspension needs a reason (at most 500
   * characters) and one `console_user_ban` proof for the whole batch; reactivating needs none. One account's refusal
   * does not stop the others: read `results`.
   */
  bulkStatus: (userIds: string[], status: 'active' | 'suspended', reason?: string, proof?: string) =>
    post<BulkStatusResponse>('/admin/users/bulk-status', { user_ids: userIds, status, reason: reason?.trim() || undefined }, proofHeader(proof)),
  unlockUser: (id: string) => post<AdminActionResult>(`/admin/users/${enc(id)}/unlock`),
  /** POST /admin/impersonate/:id. `reason` must be at least 10 characters; 1-60 minutes. Needs a `console_impersonation_start` proof. */
  impersonate: (id: string, reason: string, durationMinutes: number, proof?: string) =>
    post<ImpersonateResult>(`/admin/impersonate/${enc(id)}`, { reason, duration_minutes: durationMinutes }, proofHeader(proof)),
  /** Ending or revoking an impersonation needs a `console_impersonation_end` proof. */
  endImpersonation: (sessionId: string, proof?: string) =>
    del<{ message: string; session_id: string; duration_seconds: number }>(
      `/admin/impersonate/sessions/${enc(sessionId)}`, undefined, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
  revokeImpersonation: (sessionId: string, reason?: string, proof?: string) =>
    post<{ message: string }>(`/admin/impersonate/sessions/${enc(sessionId)}/revoke`, { reason: reason || undefined }, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
  impersonationLogs: async () =>
    listOf<RawImpersonationLog>(await get<unknown>('/admin/impersonation-logs'), 'logs').map(toImpersonationLog),
  /** GET /admin/audit: the legacy audit rows of one user (the caller's when `userId` is absent). */
  auditLogs: async (userId?: string, limit = 100) =>
    listOf<AuditLog>(await get<unknown>(`/admin/audit${qs({ user_id: userId, limit })}`), 'logs'),
  // Global session management
  sessions: async (q: { limit?: number; offset?: number; user_id?: string } = {}) => {
    const data = await get<{ sessions?: AdminSession[]; total?: number }>(`/admin/sessions${qs(q)}`)
    const sessions = listOf<AdminSession>(data, 'sessions')
    return { sessions, total: data?.total ?? sessions.length }
  },
  revokeSession: (id: string) => del<{ message: string }>(`/admin/sessions/${enc(id)}`),
  // Security events
  securityEvents: async (q: { limit?: number; offset?: number; severity?: string; user_id?: string } = {}) => {
    const data = await get<unknown>(`/admin/security/events${qs(q)}`)
    const events = listOf<SecurityEvent>(data, 'events')
    const total = data && typeof data === 'object' && !Array.isArray(data)
      ? (data as { total?: number }).total
      : undefined
    return { events, total }
  },
  // Organizations (platform view)
  organizations: async (q: { limit?: number; offset?: number; q?: string } = {}) => {
    const data = await get<{ organizations?: AdminOrganization[]; total?: number }>(`/admin/organizations${qs(q)}`)
    const organizations = listOf<AdminOrganization>(data, 'organizations')
    return { organizations, total: data?.total ?? organizations.length }
  },
  // Health
  health: () => get<DetailedHealth>('/health/detailed'),
  // Webhooks
  webhooks: () => get<Webhook[]>('/admin/webhooks'),
  /** Needs a `console_webhook_change` proof. */
  createWebhook: (data: Partial<Webhook>, proof?: string) => post('/admin/webhooks', data, proofHeader(proof)),
  /** Needs a `console_webhook_change` proof. */
  deleteWebhook: (id: string, proof?: string) => del(`/admin/webhooks/${enc(id)}`, undefined, proofHeader(proof)),
  webhookDeliveries: (id: string) => get<WebhookDelivery[]>(`/admin/webhooks/${enc(id)}/deliveries`),
  testWebhook: (id: string) => post<{ success: boolean; status_code: number }>(`/admin/webhooks/${enc(id)}/test`),
  // LDAP (read-only config: set in config.toml / env on the server)
  ldapConfig: () => get<LdapConfig>('/admin/ldap/config'),
  /** POST /admin/ldap/test. With a login and password it also tries to authenticate that user. */
  testLdap: (testLogin?: string, testPassword?: string) =>
    post<LdapTestResult>('/admin/ldap/test', {
      test_login: testLogin || undefined,
      test_password: testLogin ? testPassword || undefined : undefined,
    }),
  ldapStatus: () => get<LdapStatus>('/admin/ldap/status'),
  // Retention schedule
  retention: () => get<RetentionSchedule>('/admin/retention'),
  /** Needs a `console_retention_change` proof. */
  setRetention: (dataClass: string, body: { retain_days: number; legal_basis?: string; notes?: string }, proof?: string) =>
    put<RetentionPolicyView>(`/admin/retention/${enc(dataClass)}`, body, proofHeader(proof)),
}

// ── Sessions ──────────────────────────────────────────────────────────────────

interface RawSession {
  id: string
  app_source?: string | null
  device_name?: string | null
  device_type?: string | null
  os?: string | null
  browser?: string | null
  ip_address?: string | null
  location?: string | null
  city?: string | null
  country?: string | null
  created_at: string
  last_used?: string
  last_used_at?: string
  is_current?: boolean
}

const toSession = (s: RawSession): Session => ({
  id: s.id,
  app_source: s.app_source || undefined,
  device_name: s.device_name || undefined,
  device_type: s.device_type || undefined,
  os: s.os || undefined,
  browser: s.browser || undefined,
  ip_address: s.ip_address || '',
  location: s.location || joinLocation(s.city, s.country),
  created_at: s.created_at,
  last_used: s.last_used || s.last_used_at || s.created_at,
  is_current: !!s.is_current,
})

export const sessionApi = {
  list: async () => listOf<RawSession>(await get<unknown>('/sessions'), 'sessions').map(toSession),
  revoke: (id: string) => del(`/sessions/${enc(id)}`),
  revokeAll: () => post<{ revoked_count: number }>('/sessions/revoke-all'),
}

// ── 2FA ───────────────────────────────────────────────────────────────────────
export const mfaApi = {
  /**
   * With TOTP already on, the server needs a current code (or backup code) to replace it. With TOTP off on an account
   * that has a passkey, it needs a `factor_enrol` step-up proof instead (server 39550c8; 403 `step_up_required`).
   */
  totpSetup: (code?: string, proof?: string) =>
    post<{ qr_uri: string; secret: string }>('/2fa/totp/setup', code ? { code } : {}, proofHeader(proof)),
  totpEnable: (code: string) => post<{ enabled: boolean; backup_codes: string[] }>('/2fa/totp/enable', { code }),
  /** DELETE /2fa/totp needs a current TOTP code or an unused backup code. */
  totpDisable: (code: string) => del('/2fa/totp', { code }),
  totpStatus: () => get<{ enabled: boolean; has_backup_codes?: boolean }>('/2fa/totp/status'),
  /** On an account that already has a passkey or TOTP, needs a `factor_enrol` step-up proof (server 39550c8). */
  passkeyRegisterStart: (proof?: string) => post<any>('/2fa/passkey/register/start', undefined, proofHeader(proof)),
  passkeyRegisterFinish: (data: any) => post('/2fa/passkey/register/finish', data),
  passkeys: async () => listOf<RawPasskey>(await get<unknown>('/2fa/passkeys'), 'passkeys').map(toPasskey),
  /** Needs a `passkey_change` step-up proof (403 `step_up_required` with `purpose` without it). */
  deletePasskey: (id: string, proof: string) => del(`/2fa/passkeys/${enc(id)}`, undefined, proofHeader(proof)),
  backupCount: () => get<{ count: number }>('/2fa/backup/count'),
  /**
   * Needs an `mfa_change` step-up proof, or a current authenticator code or an unused backup code in the body (403
   * `step_up_required` without either).
   */
  regenerateBackup: (proof?: string, code?: string) =>
    post<{ codes: string[] }>('/2fa/backup/regenerate', code ? { code } : undefined, proofHeader(proof)),
}

/** One organization sign-in linked to the account (`GET /account/sso-links`). */
export interface SsoLinkRow {
  organization_id: string
  organization_name: string
  linked_at: string
  /** `proof`, `email_code`, `provisioned`, `directory`, `migrated` or `carried`. */
  linked_via: string
}

export const ssoLinksApi = {
  list: async () => listOf<SsoLinkRow>(await get<unknown>('/account/sso-links'), 'links'),
  /** DELETE /account/sso-links/:org_id needs a `sso_link_remove` proof minted for the same organization. */
  remove: (organizationId: string, proof: string) =>
    del(`/account/sso-links/${enc(organizationId)}`, undefined, proofHeader(proof)),
}

interface RawPasskey {
  id: string
  name: string
  created_at: number | string
  last_used_at?: number | string | null
  aaguid?: string
  platform?: string | null
}

/** The server sends passkey times as Unix seconds. */
const unixOrIso = (v: number | string | null | undefined): string | undefined =>
  v === null || v === undefined ? undefined : typeof v === 'number' ? new Date(v * 1000).toISOString() : v

const toPasskey = (p: RawPasskey): Passkey => ({
  id: p.id,
  name: p.name,
  created_at: unixOrIso(p.created_at) || '',
  last_used: unixOrIso(p.last_used_at),
  aaguid: p.aaguid,
  platform: p.platform || undefined,
})

// ── Clients (OAuth Apps) ──────────────────────────────────────────────────────

interface RawClient {
  client_id: string
  name: string
  redirect_uris: string[]
  scopes: string[]
  client_type?: string
  created_at?: string
  logo_url?: string | null
  description?: string | null
  privacy_policy_url?: string | null
  terms_url?: string | null
  first_party?: boolean
  client_secret?: string | null
  passwordless_sign_up?: boolean
  post_logout_redirect_uris?: string[]
}

const toClient = (c: RawClient): OAuthClient => ({
  client_id: c.client_id,
  client_name: c.name,
  redirect_uris: c.redirect_uris ?? [],
  scopes: c.scopes ?? [],
  client_type: c.client_type === 'confidential' ? 'confidential' : 'public',
  created_at: c.created_at,
  logo_uri: c.logo_url || undefined,
  description: c.description || undefined,
  privacy_policy_url: c.privacy_policy_url || undefined,
  terms_url: c.terms_url || undefined,
  first_party: !!c.first_party,
  passwordless_sign_up: !!c.passwordless_sign_up,
  post_logout_redirect_uris: c.post_logout_redirect_uris ?? [],
})

export const clientApi = {
  list: async () => listOf<RawClient>(await get<unknown>('/clients'), 'clients').map(toClient),
  get: async (id: string) => toClient(await get<RawClient>(`/clients/${enc(id)}`)),
  /** POST /clients. A confidential client gets its secret in this answer only. A first-party one needs a `console_client_change` proof. */
  create: async (input: ClientInput & { client_id: string }, proof?: string) => {
    const res = await post<RawClient>('/clients', input, proofHeader(proof))
    return { client: toClient(res), clientSecret: res.client_secret || null }
  },
  /** PUT /clients/:id: the same fields as create, without the id. Needs a `console_client_change` proof. */
  update: async (id: string, input: ClientInput, proof?: string) => toClient(await put<RawClient>(`/clients/${enc(id)}`, input, proofHeader(proof))),
  /** DELETE /clients/:id needs a `console_client_delete` proof. */
  delete: (id: string, proof?: string) => del(`/clients/${enc(id)}`, undefined, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
  branding: (id: string) => get<ClientBranding>(`/clients/${enc(id)}/branding`),
  /** POST /admin/clients/:id/rotate-secret needs a `console_secret_rotate` proof. */
  rotateSecret: (id: string, proof?: string) =>
    post<RotateSecretResponse>(`/admin/clients/${enc(id)}/rotate-secret`, undefined, proof ? { 'X-Lullaby-Step-Up': proof } : undefined),
}

/** JWT templates: an application's own claims in its access tokens. Writes need a `console_client_change` proof. */
export const jwtTemplateApi = {
  get: (clientId: string) => get<TemplateResponse>(`/admin/clients/${enc(clientId)}/jwt-template`),
  /** `expectedVersion` is the `version` that was read (0 for none). A 409 `template_version_mismatch` says it changed. */
  put: (clientId: string, claims: Record<string, ClaimSpec>, expectedVersion: number, proof?: string) =>
    put<TemplateResponse>(`/admin/clients/${enc(clientId)}/jwt-template`, { claims, expected_version: expectedVersion }, proofHeader(proof)),
  delete: (clientId: string, expectedVersion: number, proof?: string) =>
    del<{ deleted: true }>(`/admin/clients/${enc(clientId)}/jwt-template?expected_version=${expectedVersion}`, undefined, proofHeader(proof)),
  /** Renders a draft (or the saved template) for a person without saving. Audited on the server. */
  preview: (clientId: string, body: PreviewRequest) =>
    post<PreviewResponse>(`/admin/clients/${enc(clientId)}/jwt-template/preview`, body),
}

// ── Account Management ────────────────────────────────────────────────────────

interface RawActivity {
  id: string
  event_type: string
  description: string
  ip_address?: string
  user_agent?: string
  timestamp: string
  details?: string | null
  icon?: string
  severity?: string
  location?: string
  device?: string
}

const toActivity = (e: RawActivity): AccountActivity => ({
  id: e.id,
  action: e.event_type,
  description: e.description,
  ip_address: e.ip_address || '',
  user_agent: e.user_agent || undefined,
  location: e.location,
  device: e.device,
  details: e.details || undefined,
  created_at: e.timestamp,
  severity: e.severity === 'critical' || e.severity === 'warning' ? e.severity : 'info',
})

interface RawDevice {
  id: string
  device_name: string
  browser: string
  os: string
  ip_address: string
  trusted_at: string
  last_used: string
}

export const accountApi = {
  /**
   * POST /account/email/change. A password account sends its password; a passwordless one the
   * `request_id` and code from `emailChangeOtp`.
   */
  requestEmailChange: (newEmail: string, proof: { password?: string; request_id?: string; otp?: string }) =>
    post<{ message: string }>('/account/email/change', { new_email: newEmail, ...proof }),
  /**
   * POST /account/email/change/otp: a code to the verified email (preferred) or phone of a passwordless
   * account. `phone_hint` is the older name of `destination_hint` (masked destination on either channel).
   */
  emailChangeOtp: () => post<{ request_id: string; phone_hint: string; channel?: 'sms' | 'email'; destination_hint?: string; message: string }>('/account/email/change/otp'),
  confirmEmailChange: (token: string) => post<{ message: string }>(`/account/email/change/${enc(token)}`),
  exportData: () => get<AccountExport>('/account/export'),
  /** POST /phone/password: the first password of a passwordless account, with the re-auth code. */
  setPhonePassword: (password: string, requestId: string, otp: string) =>
    post<{ message: string; warnings?: string[] }>('/phone/password', { password, request_id: requestId, otp }),
  activity: async (q: { limit?: number; before?: string } = {}) => {
    const data = await get<{ events?: RawActivity[]; next_cursor?: string | null }>(`/account/activity${qs(q)}`)
    return {
      events: listOf<RawActivity>(data, 'events').map(toActivity),
      nextCursor: data && !Array.isArray(data) ? data.next_cursor || null : null,
    }
  },
  devices: async (): Promise<TrustedDevice[]> =>
    listOf<RawDevice>(await get<unknown>('/account/devices'), 'devices').map((d) => ({ ...d })),
  removeDevice: (deviceId: string) => del(`/account/devices/${enc(deviceId)}`),
  revokeAllDevices: () => post<{ revoked_count: number }>('/account/devices/revoke-all'),
}

// ── Account deletion (a proof, then DELETE /account with it) ──────────────────

export const deletionApi = {
  methods: () => get<DeletionMethods>('/v1/security/deletion-methods'),
  /** POST /v1/security/deletion-password: the password, exchanged for a single-use proof. */
  password: (password: string) =>
    post<DeletionProof>('/v1/security/deletion-password', { scope: 'account', action: 'request', password }),
  /** POST /v1/security/deletion-otp (needs an Idempotency-Key; a new one per send). */
  sendCode: (channel?: 'sms' | 'email') =>
    post<DeletionChallenge>(
      '/v1/security/deletion-otp',
      { scope: 'account', action: 'request', channel },
      { 'Idempotency-Key': crypto.randomUUID() },
    ),
  verifyCode: (challengeId: string, code: string) =>
    post<DeletionProof>(`/v1/security/deletion-otp/${enc(challengeId)}/verify`, { code }),
  /** DELETE /account: spends the proof and erases the account now. */
  deleteAccount: (proofToken: string) => del<{ erasure_job_id: string }>('/account', { proof_token: proofToken }),
}

// ── Security ──────────────────────────────────────────────────────────────────

interface RawLoginEntry {
  id: string
  success: boolean
  failure_reason?: string | null
  ip_address: string
  user_agent: string
  country?: string | null
  city?: string | null
  timestamp?: string
  created_at?: string
  two_factor_used?: string | null
  method?: string | null
  device_name?: string | null
}

export const securityApi = {
  loginHistory: async () =>
    listOf<RawLoginEntry>(await get<unknown>('/security/login-history'), 'entries').map((e): LoginHistoryEntry => ({
      id: e.id,
      ip_address: e.ip_address,
      user_agent: e.user_agent,
      device_name: e.device_name || undefined,
      location: joinLocation(e.city, e.country),
      method: e.method || undefined,
      two_factor_used: e.two_factor_used || undefined,
      success: e.success,
      failure_reason: e.failure_reason || undefined,
      created_at: e.created_at || e.timestamp || '',
    })),
  securityScore: () => get<SecurityScore>('/security-score'),
}

// ── Credentials (Section 18: Account Integrity) ──────────────────────────────
export const credentialsApi = {
  list: async () => listOf<Credential>(await get<unknown>('/credentials'), 'credentials'),
  add: (credentialType: 'email' | 'phone', identifier: string, proof: { password?: string; request_id?: string; otp?: string }) =>
    post<Credential>('/credentials', { credential_type: credentialType, identifier, ...proof }),
  remove: (id: string) => del(`/credentials/${enc(id)}`),
  setPrimary: (id: string) => put(`/credentials/${enc(id)}/primary`),
}

// ── Recovery Contacts (Section 18: Account Integrity) ────────────────────────
export const recoveryApi = {
  listContacts: async () => listOf<RecoveryContact>(await get<unknown>('/recovery/contacts'), 'contacts'),
  addContact: (input: { contact_phone: string; contact_name: string; relationship: string }) =>
    post<RecoveryContact>('/recovery/contacts', input),
  removeContact: (id: string) => del(`/recovery/contacts/${enc(id)}`),
}

// ── Account Merge (Section 18: Account Integrity) ────────────────────────────
export const mergeApi = {
  /** Needs an `account_merge` step-up proof: the server answers `403 step_up_required` without one. */
  initiate: (donorIdentifier: string, identifierType: 'phone' | 'email', proof?: string) =>
    post<MergeRequest>('/merge/initiate', { donor_identifier: donorIdentifier, identifier_type: identifierType }, proofHeader(proof)),
  confirm: (mergeId: string, otp: string) => post<MergeResult>('/merge/confirm', { merge_id: mergeId, otp }),
}

// ── Connected Apps ────────────────────────────────────────────────────────────

interface RawConnectedApp {
  client_id: string
  client_name: string
  scopes: string[]
  authorized_at: string
  last_used?: string | null
  logo_url?: string | null
  description?: string | null
  first_party?: boolean
}

export const appsApi = {
  list: async () =>
    listOf<RawConnectedApp>(await get<unknown>('/apps'), 'apps').map((a): ConnectedApp => ({
      client_id: a.client_id,
      client_name: a.client_name,
      logo_uri: a.logo_url || undefined,
      description: a.description || undefined,
      first_party: !!a.first_party,
      scopes: a.scopes ?? [],
      authorized_at: a.authorized_at,
      last_used: a.last_used || undefined,
    })),
  revoke: (clientId: string) => del(`/apps/${enc(clientId)}`),
}

// ── API Keys ──────────────────────────────────────────────────────────────────

interface RawApiKey {
  id: string
  name: string
  key_prefix?: string
  prefix?: string
  scopes?: string[]
  created_at: string
  last_used?: string | null
  expires_at?: string | null
}

export const apiKeysApi = {
  list: async () =>
    listOf<RawApiKey>(await get<unknown>('/account/api-keys'), 'api_keys').map((k): ApiKey => ({
      id: k.id,
      name: k.name,
      prefix: k.key_prefix || k.prefix || '',
      scopes: k.scopes ?? [],
      created_at: k.created_at,
      last_used: k.last_used || undefined,
      expires_at: k.expires_at || undefined,
    })),
  /** The full key is in this answer only. */
  create: (name: string, expiresInDays = 0) =>
    post<{ id: string; name: string; key: string; created_at: string; expires_at?: string | null }>(
      '/account/api-keys', { name, expires_in_days: expiresInDays },
    ),
  revoke: (id: string) => del(`/account/api-keys/${enc(id)}`),
}

// ── Scopes ────────────────────────────────────────────────────────────────────
export const scopesApi = {
  list: () => get<ScopeInfo[]>('/scopes'),
}

// ── Organizations ─────────────────────────────────────────────────────────────
export const orgApi = {
  list: () => get<Organization[]>('/organizations'),
  get: (id: string) => get<Organization>(`/organizations/${enc(id)}`),
  create: (data: { name: string; slug: string }) => post<Organization>('/organizations', data),
  update: (id: string, data: { name?: string; settings?: OrgSettings }) => put<Organization>(`/organizations/${enc(id)}`, data),
  delete: (id: string) => del(`/organizations/${enc(id)}`),
  /**
   * POST /organizations/:id/members by user id. Never as `owner` (refused). A caller without platform-admin power gets
   * 202 `{"result":"invited"}` whatever the id names; `orgsApi.addMember` reads both answers.
   */
  addMember: (id: string, userId: string, role: 'admin' | 'member') =>
    post(`/organizations/${enc(id)}/members`, { user_id: userId, role }),
  /**
   * PUT /organizations/:id/members/:user_id. The body is the bare role string (`"admin"`). Only the owner or a platform
   * admin; `owner` is refused (400 "use transfer-ownership").
   */
  updateMemberRole: (id: string, userId: string, role: 'admin' | 'member') =>
    put(`/organizations/${enc(id)}/members/${enc(userId)}`, role),
  removeMember: (id: string, userId: string) => del(`/organizations/${enc(id)}/members/${enc(userId)}`),
  ssoConfig: (id: string) => get<SsoConfig>(`/organizations/${enc(id)}/sso`),
  /** A platform admin acting by that power (not the owner or an org Owner/Admin) needs a `console_org_sso_change` proof. */
  configureSaml: (id: string, data: SamlConfigureInput, proof?: string, draftVersion?: number) =>
    post<SamlConfigureResult>(`/organizations/${enc(id)}/sso/saml`, data, draftHeaders(proof, draftVersion)),
  /** Make the connection's SP key and certificate (idempotent). `409 secrets_master_key_required` when this server cannot hold one. */
  prepareSaml: (id: string) => post<{ created: boolean; sp_key: SpKeyState; metadata_url: string }>(`/organizations/${enc(id)}/sso/saml/prepare`),
  /** Publish a next SP key (owner: an anchored `sso_sp_key_change` proof; platform admin by power: `console_org_sp_key_change`). */
  rotateSpKey: (id: string, proof?: string) =>
    post<SpKeyChangeResult>(`/organizations/${enc(id)}/sso/saml/sp-key/rotate`, undefined, proofHeader(proof)),
  /** Make the next key the signing key; the old one decrypts for seven days. `409 retired_key_pending` while one is held. */
  promoteSpKey: (id: string, proof?: string) =>
    post<SpKeyChangeResult>(`/organizations/${enc(id)}/sso/saml/sp-key/promote`, undefined, proofHeader(proof)),
  /** Drop a next key that was not promoted. */
  cancelNextSpKey: (id: string, proof?: string) =>
    del<SpKeyChangeResult>(`/organizations/${enc(id)}/sso/saml/sp-key/next`, undefined, proofHeader(proof)),
  /** Wipe every SP key now and make a new one. */
  revokeSpKey: (id: string, proof?: string) =>
    post<SpKeyChangeResult>(`/organizations/${enc(id)}/sso/saml/sp-key/revoke`, undefined, proofHeader(proof)),
  refreshSamlMetadata: (id: string, draftVersion?: number) =>
    post<SamlConfigureResult>(`/organizations/${enc(id)}/sso/saml/refresh-metadata`, undefined, draftHeaders(undefined, draftVersion)),
  /** As `configureSaml`: a `console_org_sso_change` proof when acting by platform-admin power. */
  configureOidc: (id: string, data: OidcConfigureInput, proof?: string, draftVersion?: number) =>
    post<OidcConfigureResult>(`/organizations/${enc(id)}/sso/oidc`, data, draftHeaders(proof, draftVersion)),
  /** GET /organizations/:id/sso/draft: the pending draft of the connection, or null. Owners, admins and platform admins. */
  ssoDraft: async (id: string) => (await get<{ draft: SsoDraft | null }>(`/organizations/${enc(id)}/sso/draft`)).draft,
  /**
   * POST /organizations/:id/sso/draft/approve: publish the draft at `version` (the interim route until approval by an
   * owner lands). A platform admin acting by power sends a `console_org_sso_change` proof.
   */
  publishSsoDraft: (id: string, version: number, proof?: string) =>
    post<{ version: number }>(`/organizations/${enc(id)}/sso/draft/approve`, undefined, draftHeaders(proof, version)),
  /** DELETE /organizations/:id/sso/draft (204) at `version`. */
  discardSsoDraft: (id: string, version: number, proof?: string) =>
    del<void>(`/organizations/${enc(id)}/sso/draft`, undefined, draftHeaders(proof, version)),
  /** DELETE /organizations/:id/sso (204): SSO off. As `configureSaml`: a `console_org_sso_change` proof when acting by power. */
  removeSso: (id: string, proof?: string) => del<void>(`/organizations/${enc(id)}/sso`, undefined, proofHeader(proof)),
  refreshOidcDiscovery: (id: string) =>
    post<OidcConfigureResult>(`/organizations/${enc(id)}/sso/oidc/refresh`),
  domains: async (id: string) => listOf<Domain>(await get<unknown>(`/organizations/${enc(id)}/domains`), 'domains'),
  addDomain: (id: string, domain: string, verificationMethod: DomainMethod = 'dns_text') =>
    post<Domain>(`/organizations/${enc(id)}/domains`, { domain, verification_method: verificationMethod }),
  verifyDomain: (id: string, domainId: string) =>
    post<DomainCheck>(`/organizations/${enc(id)}/domains/${enc(domainId)}/verify`),
}

// ── Groups ────────────────────────────────────────────────────────────────────
export const groupApi = {
  list: async () => listOf<Group>(await get<unknown>('/groups'), 'groups'),
  get: (id: string) => get<Group>(`/groups/${enc(id)}`),
  create: (data: { name: string; description?: string }) => post<Group>('/groups', data),
  update: (id: string, data: { name?: string; description?: string }) => put<Group>(`/groups/${enc(id)}`, data),
  delete: (id: string) => del(`/groups/${enc(id)}`),
  members: async (id: string) => listOf<GroupMember>(await get<unknown>(`/groups/${enc(id)}/members`), 'members'),
  addMember: (id: string, userId: string, role?: GroupRole) =>
    post<GroupMember>(`/groups/${enc(id)}/members`, { user_id: userId, role }),
  updateMemberRole: (id: string, userId: string, role: GroupRole) =>
    put(`/groups/${enc(id)}/members/${enc(userId)}`, { role }),
  removeMember: (id: string, userId: string) => del(`/groups/${enc(id)}/members/${enc(userId)}`),
}

// ── Types ─────────────────────────────────────────────────────────────────────

/** GET /profile: the signed-in account. `role` is normalised (`super_admin`). */
export interface Profile {
  id: string
  email: string
  email_verified: boolean
  name?: string | null
  avatar_url?: string | null
  created_at: string
  phone?: string | null
  phone_verified?: boolean
  password_set?: boolean
  has_totp?: boolean
  has_passkeys?: boolean
  passkey_count?: number
  recovery_email?: string | null
  recovery_email_verified?: boolean
  role: string
  /** Active memberships (at most 20), the same objects as the access token's `lullaby.tenants`. */
  tenants?: AccountTenant[]
  tenants_truncated?: boolean
  active_org?: { id: string; org_type: string; role: string } | null
  /** The app an IdP-initiated sign-in belongs to, on a session bound to an organization whose SAML connection names one. */
  sso_app?: SsoApp | null
}

/** The signed-in user (same as `Profile`). */
export type User = Profile

export interface ReauthOtp {
  request_id: string
  channel: 'sms' | 'email'
  destination_hint: string
  message: string
}

/** One row of GET /admin/users, mapped (`has_2fa` is `mfa_enabled`, role normalised). */
export interface AdminUser {
  id: string
  email: string
  email_verified: boolean
  name?: string
  phone?: string
  status: string
  role: string
  created_at: string
  last_login?: string
  mfa_enabled: boolean
  failed_login_attempts: number
  locked_until?: string
}

export interface UserQuery {
  limit?: number
  offset?: number
  /** Free-text search: email, name or phone. */
  q?: string
  status?: string
  role?: string
  mfa?: string
  sort?: string
}

export interface PaginatedUsers {
  users: AdminUser[]
  total: number
  limit: number
  offset: number
}

export interface AdminActionResult {
  message: string
  user_id: string
  /** The role-change route adds the target's role as the server writes it (`superadmin` for the Owner). */
  role?: string
}

/** Why one account in a bulk status change was not changed (`admin.rs` `BulkStatusResult`). */
export type BulkStatusError = 'not_found' | 'own_account' | 'super_admin_required' | 'account_erased' | 'last_owner' | 'internal_error'

/** Answer of POST /admin/users/bulk-status: one row per distinct id, in the order sent. */
export interface BulkStatusResponse {
  status: 'suspended' | 'active'
  updated: number
  failed: number
  results: { user_id: string; outcome: 'updated' | 'failed'; error?: BulkStatusError | string }[]
}

/** The largest batch POST /admin/users/bulk-status takes. */
export const MAX_BULK_STATUS_USERS = 100

export interface ImpersonateResult {
  session_id: string
  access_token: string
  token_type: string
  expires_in: number
  expires_at: string
  target_user: { id: string; name?: string | null; phone?: string | null; email: string }
  is_impersonation: boolean
}

export interface AdminStats {
  total_users: number
  active_users: number
  suspended_users: number
  users_with_2fa: number
  verified_emails: number
  admins: number
}

export interface EnhancedStats {
  total_users: number
  active_users: number
  suspended_users: number
  phone_users: number
  verified_emails: number
  admins: number
  active_sessions: number
  users_with_2fa: number
  users_with_totp: number
  users_with_passkeys: number
  /** Percent, 0-100. */
  mfa_adoption_rate: number
  logins_today: number
  failed_logins_today: number
  registrations_today: number
  registrations_this_week: number
  registrations_this_month: number
  total_apps: number
  total_orgs: number
  total_groups: number
  top_browsers: { name: string; count: number }[]
}

export interface AdminSession {
  id: string
  user_id: string
  /** Sent by newer servers; absent otherwise. */
  user_email?: string | null
  user_agent?: string | null
  ip_address?: string | null
  device_name?: string | null
  device_type?: string | null
  os?: string | null
  browser?: string | null
  country?: string | null
  city?: string | null
  created_at: string
  expires_at: string
}

export interface SecurityEvent {
  id: string
  user_id: string
  user_email?: string | null
  action: string
  ip_address: string
  details?: string | null
  severity: 'info' | 'warning' | 'critical' | string
  timestamp: string
}

export interface AdminOrganization {
  id: string
  name: string
  slug: string
  kind: string
  member_count: number
  has_sso: boolean
  domains: string[]
  created_at: string
}

export interface DetailedHealth {
  status: string
  version: string
  uptime_secs: number
  components: {
    database: { status: string; latency_ms?: number }
    cache: { status: string; latency_ms?: number }
  }
}

/** One signed-in session of the caller (GET /sessions, mapped). */
export interface Session {
  id: string
  app_source?: string
  device_name?: string
  device_type?: string
  os?: string
  browser?: string
  ip_address: string
  /** "City, Country", either alone, or absent. */
  location?: string
  created_at: string
  last_used: string
  is_current: boolean
}

/** GET /admin/audit row (legacy audit log). */
export interface AuditLog {
  id: string
  user_id: string
  action: string
  ip_address: string
  details?: string | null
  timestamp: string
}

export interface Passkey {
  id: string
  name: string
  created_at: string
  last_used?: string
  aaguid?: string
  platform?: string
}

/** An OAuth client, mapped from the server's `name`/`logo_url`. */
export interface OAuthClient {
  client_id: string
  client_name: string
  redirect_uris: string[]
  scopes: string[]
  client_type: 'public' | 'confidential'
  created_at?: string
  logo_uri?: string
  description?: string
  privacy_policy_url?: string
  terms_url?: string
  first_party: boolean
  /** An email code sent for this app may create the account. */
  passwordless_sign_up: boolean
  /** Where `/oauth/end-session` may send the browser after signing out. */
  post_logout_redirect_uris: string[]
}

/** Body of POST /clients (plus `client_id`) and PUT /clients/:id. */
export interface ClientInput {
  name: string
  redirect_uris: string[]
  scopes: string[]
  client_type?: 'public' | 'confidential'
  logo_url?: string
  description?: string
  privacy_policy_url?: string
  terms_url?: string
  first_party?: boolean
  passwordless_sign_up?: boolean
  post_logout_redirect_uris?: string[]
}

export interface ClientBranding {
  logo_uri?: string
  primary_color?: string
  client_name: string
}

export interface RotateSecretResponse {
  client_id: string
  client_secret: string
  message: string
}

/** GET /organizations/:id (and the list of the caller's organizations). */
export interface Organization {
  id: string
  name: string
  slug: string
  domains?: string[]
  has_sso?: boolean
  created_at: string
  is_mfa_required?: boolean
  kind?: string
  parent_id?: string | null
  /** How members sign in. Changed with `orgApi.update({ settings })` by an owner or a platform admin. */
  settings?: OrgSettings
}

export interface SsoConfig {
  type: 'saml' | 'oidc' | null
  enabled: boolean
  /** SAML: this service's metadata URL (what the IdP imports). */
  metadata_url?: string
  issuer?: string
  /** SAML: this service's entity id and ACS URL, for the IdP administrator. */
  entity_id?: string
  acs_url?: string
  /** SAML: where the IdP sends single-logout requests. */
  slo_url?: string
  /** SAML: where Lullaby sends logout responses (the IdP's), when it is set. */
  idp_slo_url?: string | null
  idp_entity_id?: string
  idp_sso_url?: string
  /** SAML: where the IdP metadata was fetched from; absent when it was pasted or typed. */
  idp_metadata_url?: string | null
  metadata_fetched_at?: string | null
  /** SAML: earliest expiry of the IdP signing certificates (ISO 8601). */
  certificate_expires_at?: string | null
  allow_idp_initiated?: boolean
  idp_initiated_client_id?: string | null
  /** SAML: AuthnRequests are signed with this connection's SP key. */
  sign_requests?: boolean
  /** SAML: the service-provider key's public side (fingerprint, expiry). Sent to owners and admins. */
  sp_key?: SpKeyState
  /** SAML: plain-word notes about what a save left out or turned on by itself. */
  notes?: string[]
  /** OIDC: the client at the IdP. The secret is never returned; `secret_set` says there is one. */
  client_id?: string
  secret_set?: boolean
  scopes?: string[]
  claim_mapping?: OidcClaimMapping
  /** OIDC: the redirect URI to register with the IdP. */
  callback_url?: string
  /** OIDC: `document` (discovered) or `manual` (endpoints given by hand). */
  discovery?: 'document' | 'manual'
}

/** Names of the ID token claims that hold each value. */
export interface OidcClaimMapping {
  email: string
  name?: string | null
  picture?: string | null
  groups?: string | null
}

/** `client_secret` is required unless the issuer and client id are those already saved. */
export interface OidcConfigureInput {
  issuer: string
  client_id: string
  client_secret?: string
  scopes?: string[]
  claim_mapping?: OidcClaimMapping
}

/** The pending draft of an organization's SSO connection (`GET .../sso/draft`). It is not live until it is published. */
export interface SsoDraft {
  version: number
  base_version: number
  status: string
  config: SsoConfig
  /** The fields that differ from the live connection; a secret is named, never shown. */
  diff: { field: string; old?: unknown; new?: unknown; secret?: boolean }[]
  /** Last written or submitted through a setup link (an outside IT contact): no user is behind it. */
  via_setup_link?: boolean
}

/** What a configure or refresh answers: the settings as saved, and the draft they are in. */
export type OidcConfigureResult = SsoConfig & { message: string; draft?: { version: number } }

/** One of `metadata_url`, `metadata_xml` or the manual IdP fields. */
export interface SamlConfigureInput {
  metadata_url?: string
  metadata_xml?: string
  idp_entity_id?: string
  idp_sso_url?: string
  idp_slo_url?: string
  idp_certificate?: string
  allow_idp_initiated?: boolean
  idp_initiated_client_id?: string
  /** An explicit value wins over what the IdP's metadata asks for. */
  sign_requests?: boolean
}

/** What a key life-cycle step answers: where the IdP reads the metadata, and the key's public state afterwards. */
export interface SpKeyChangeResult {
  metadata_url: string
  sp_key: SpKeyState
  /** Revoke: how many keys were wiped. */
  wiped?: number
  /** Promote: when the old key's private half is wiped. */
  retired_key_wiped_after?: string
}

export type SamlConfigureResult = SsoConfig & { message: string; draft?: { version: number } }

export type DomainMethod = 'dns_text' | 'dns_cname' | 'http_file'

export interface Domain {
  id: string
  domain: string
  verified: boolean
  verified_at?: string
  verification_method: DomainMethod
  verification_token: string
  instructions: string
  /** The CNAME target to publish, for a `dns_cname` domain on a server with a CNAME zone. */
  cname_target?: string
  created_at?: string
}

/** Answer of the verify call: verified, or still pending with a reason code in `detail`. */
export interface DomainCheck {
  verified: boolean
  domain: string
  status: 'verified' | 'pending_verification'
  verified_at?: string
  checked_at?: string
  detail?: string
}

export interface Group {
  id: string
  name: string
  description?: string | null
  avatar_url?: string | null
  created_at: string
  updated_at?: string
  created_by?: string
}

export type GroupRole = 'owner' | 'admin' | 'member'

export interface GroupMember {
  id: string
  group_id: string
  user_id: string
  role: GroupRole
  joined_at: string
}

export interface Webhook {
  id: string
  url: string
  events: string[]
  enabled: boolean
  created_at: string
}

export interface WebhookDelivery {
  id: string
  webhook_id: string
  event: string
  status_code: number
  success: boolean
  response_body?: string
  created_at: string
}

/** One impersonation session (GET /admin/impersonation-logs, mapped). */
export interface ImpersonationLog {
  id: string
  admin_id: string
  admin_email?: string
  target_user_id: string
  target_user_email?: string
  reason?: string
  started_at: string
  expires_at?: string
  ended_at?: string
  end_reason?: string
  ip_address?: string
}

/** GET /admin/ldap/config: read-only; the server's config.toml and env set it. */
export interface LdapConfig {
  enabled: boolean
  url: string
  base_dn: string
  bind_dn: string
  user_search_base: string
  user_search_filter: string
  attr_email: string
  attr_display_name: string
  group_search_base: string
  group_search_filter: string
  attr_group_name: string
  role_mappings: Record<string, string>
  danger_accept_invalid_certs: boolean
}

export interface LdapStatus {
  connected: boolean
  last_sync?: string | null
  user_count?: number | null
  group_count?: number | null
  error?: string | null
}

export interface LdapTestResult {
  success: boolean
  message: string
  status: LdapStatus
  test_user?: {
    dn: string
    email: string
    display_name?: string | null
    groups: string[]
    mapped_role?: string | null
  } | null
}

export interface RetentionPolicyView {
  data_class: string
  /** 0 keeps the data forever. */
  retain_days: number
  legal_basis: string
  notes?: string | null
  updated_at: string
  updated_by?: string | null
  /** The smallest non-zero value this class accepts; null when there is none. */
  minimum_days: number | null
}

export interface RetentionSchedule {
  policies: RetentionPolicyView[]
  min_log_retention_days: number
}

export interface AccountExport {
  [key: string]: unknown
}

export interface AccountActivity {
  id: string
  action: string
  description: string
  ip_address: string
  user_agent?: string
  location?: string
  device?: string
  details?: string
  created_at: string
  severity: 'info' | 'warning' | 'critical'
}

export interface TrustedDevice {
  id: string
  device_name: string
  browser: string
  os: string
  ip_address: string
  trusted_at: string
  last_used: string
}

export interface LoginHistoryEntry {
  id: string
  ip_address: string
  user_agent: string
  device_name?: string
  location?: string
  method?: string
  two_factor_used?: string
  success: boolean
  failure_reason?: string
  created_at: string
}

export interface ConnectedApp {
  client_id: string
  client_name: string
  logo_uri?: string
  description?: string
  first_party: boolean
  scopes: string[]
  authorized_at: string
  last_used?: string
}

export interface ScopeInfo {
  name: string
  description: string
  category: string
}

export interface ApiKey {
  id: string
  name: string
  prefix: string
  scopes: string[]
  created_at: string
  last_used?: string
  expires_at?: string
}

// ── Section 18: Account Integrity Types ──────────────────────────────────────

export interface Credential {
  id: string
  credential_type: 'email' | 'phone' | 'passkey' | string
  identifier: string
  is_verified: boolean
  is_primary: boolean
  created_at: string
}

export interface SecurityScore {
  score: number
  recommendations: string[]
}

export interface RecoveryContact {
  id: string
  contact_phone: string
  contact_name: string
  relationship: string
  is_active: boolean
  created_at: string
}

export interface MergeRequest {
  merge_id: string
  donor_id: string
  survivor_id: string
  credentials_to_move: number
  /** Where the donor's code went (the server does not say which address). */
  code_channel?: 'email' | 'sms'
  message: string
}

export interface MergeResult {
  merge_id: string
  credentials_moved: number
  donor_deactivated: boolean
  message: string
}

export interface DeletionMethods {
  password: boolean
  sms_hint: string | null
  email_hint: string | null
}

export interface DeletionChallenge {
  challenge_id: string
  channel: 'sms' | 'email'
  destination_hint: string
  other_channel: 'sms' | 'email' | null
  expires_in: number
}

export interface DeletionProof {
  proof_token: string
  scope: string
  action: string
  expires_in: number
}
