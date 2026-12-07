/**
 * Shared API helpers for auth flows.
 */

import { beginSsoFlow, withoutLoginHint, type OAuthParams } from '@/lib/oauth'
import { errorCode, serverText } from '@/lib/errors'
import { ApiError, authApi, authedFetch, errorFromResponse } from '@/lib/api'
import type {
  AppBrandingView, BrandAsset, BrandPreviewAnswer, BrandSettings, DeploymentBrandingView, Texts,
} from '@/lib/brandEditor'
import { consoleErrorText, stepUpHeaders } from '@/lib/api/console'
import type { EnvironmentInfo } from '@/lib/environment'
import type { CustomRole, MemberCustomRole } from '@/lib/customRoles'
import type { GlobalRole, OrgScope, TemplateRole } from '@/lib/accessCatalog'
import type {
  CreateBody as OrgWebhookCreateBody, CreatedOrgWebhook, OrgWebhook, OrgWebhookList, UpdateBody as OrgWebhookUpdateBody,
} from '@/lib/orgWebhooks'
import type { OutboxStatus, ReconcileReport } from '@/lib/permissionsSync'
import type { RevokeBody, SigningKeyRow, SigningKeysResponse } from '@/lib/signingKeys'
import type { CreateBody, CreatedManagementKey, ManagementKeyList } from '@/lib/managementKeys'
import type { OrgBrandingView, OrgBrandSettings } from '@/lib/orgBranding'
import { getLocale } from '@/lib/i18n'
import type { CreateBody as LogStreamCreate, ListAnswer as LogStreamList, UpdateBody as LogStreamUpdate, WriteAnswer as LogStreamWrite } from '@/lib/logStreams'
import type {
  Channel as MessagingChannel, ChannelView as MessagingChannelView, MessagingView, SaveBody as MessagingSaveBody,
  TestAnswer as MessagingTestAnswer,
} from '@/lib/messaging'
import type {
  ApiKeyRow, CreateAppBody, CreateKeyBody, CreatedApiKey, CreatedCredential, DeveloperScope, MachineAppRow,
} from '@/lib/developerCredentials'

/**
 * Generic POST with JSON body for the sign-in flows. Throws `ApiError` (status, the server's
 * message, the parsed body and any Retry-After seconds) on failure; an empty answer resolves to
 * `undefined`. `bearer` is sent as the Authorization header (the MFA enrollment token uses it).
 */
export async function apiPost<T>(path: string, body: unknown, bearer?: string): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      // The language picked on the hosted pages: the codes and links mailed from here are written in it.
      'Accept-Language': getLocale(),
      ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
    },
    body: JSON.stringify(body),
  })
  if (!res.ok) throw await errorFromResponse(res)
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

/** A current legal notice the signed-in person has not accepted (`GET /account/legal/pending`). */
export interface PendingTerms {
  notice_id: string
  version: number
  title: string | null
  body_url: string
}

/**
 * The terms this client must show before the person continues, or null when nothing is
 * required or the check could not run. Fail soft: an outage of this check never blocks
 * sign-in; the app asks again on its own next screen.
 */
export async function fetchRequiredTerms(bearer: string, clientId: string): Promise<PendingTerms | null> {
  if (!clientId) return null
  try {
    const res = await fetch(`/account/legal/pending?client_id=${encodeURIComponent(clientId)}`, {
      headers: { Authorization: `Bearer ${bearer}` },
    })
    if (!res.ok) return null
    const data = (await res.json()) as { required: boolean; pending: PendingTerms[] }
    return data.required && data.pending.length > 0 ? data.pending[0] : null
  } catch {
    return null
  }
}

/** Record acceptance of the current terms (`account` consent) for the signed-in person. */
export async function acceptTerms(bearer: string): Promise<void> {
  await apiPost('/account/consents', { purpose: 'account', channel: 'web' }, bearer)
}

// ── Types ───────────────────────────────────────────────────────────

/** The organization an address on an SSO domain belongs to (`/identify` for a caller that sent `supports: ["sso"]`). */
export interface IdentifySso {
  org_slug: string
  org_name: string
  /** The organization requires single sign-on: the page sends the person straight there. */
  required: boolean
}

export interface IdentifyResponse {
  status: 'new_user' | 'existing_user' | 'sso'
  /** Only with `status: 'sso'`. */
  sso?: IdentifySso
  first_name?: string
  methods: string[]
  otp_channels: string[]
  default_channel: string
  is_email?: boolean
  passkey_available?: boolean
  password_set?: boolean
  passkey_hint?: string
  /** With `new_user` for an email: the client lets an email code create the account. */
  passwordless_sign_up?: boolean
}

export interface OtpSendResponse {
  request_id: string
  message: string
}

export interface PhoneOtpVerifyResponse {
  user_id: string
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  is_new_user: boolean
}

export interface EmailOtpVerifyResponse {
  user_id: string
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  is_new_user: boolean
}

export interface LoginResponse {
  access_token?: string
  refresh_token?: string
  token_type?: string
  expires_in?: number
  requires_mfa?: boolean
  mfa_token?: string
  mfa_methods?: string[]
  /** With `requires_mfa`: no factor yet and the policy is mandatory; `mfa_token` only enrolls one. */
  enrollment_required?: boolean
  /** Tokens issued, and the policy suggests adding a second factor. */
  mfa_prompt?: boolean
  /**
   * With `requires_mfa` on a password sign-in: why a step was forced beyond the usual rules (`new_country`,
   * `untrusted_device`, `inactivity`, `geo_velocity`, `recent_failures`, `password_breached`). An open set: treat an
   * unknown value as "a step is required". Never present on a code, link or passkey sign-in.
   */
  reason?: string
  /**
   * No tokens, and a new password is owed: either the password was a starting one an administrator set (answered by
   * `/login`), or it was right but is in a known breach (answered by `/login/mfa` after the second factor, only to a
   * caller that sent `supports: ['password_change']`). Set a new one with `completePasswordChange` and
   * `password_change_token` (single use, 5 minutes), then sign in with it.
   */
  password_change_required?: boolean
  password_change_token?: string
}

/** What this page can show beyond the basics, sent on both password sign-ins (`supports` in the body). */
export const PASSWORD_SIGN_IN_SUPPORTS = ['password_change']

export interface PasskeyLoginResponse {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

export interface RegisterResponse {
  id: string
  email: string
  message: string
}

// ── Reset, recovery and identify (captcha-gated start requests) ─────

/** `POST /password/reset/request`: always needs a token while Turnstile is on (a native client is exempt). */
export async function requestPasswordReset(email: string, captchaToken?: string, clientId?: string): Promise<void> {
  await apiPost('/password/reset/request', {
    email,
    captcha_token: captchaToken || undefined,
    client_id: clientId || undefined,
  })
}

/** `POST /reset-password/initiate`: the SMS reset; always needs a token while Turnstile is on. */
export async function initiatePhoneReset(phone: string, captchaToken?: string, clientId?: string): Promise<{ request_id: string }> {
  return apiPost<{ request_id: string }>('/reset-password/initiate', {
    phone,
    captcha_token: captchaToken || undefined,
    client_id: clientId || undefined,
  })
}

/** `POST /recovery/initiate`: needs a token only once this client has asked about many identifiers (`captcha_required`). */
export async function startRecovery(identifier: string, captchaToken?: string, clientId?: string): Promise<{ attempt_id: string }> {
  return apiPost<{ attempt_id: string }>('/recovery/initiate', {
    identifier,
    captcha_token: captchaToken || undefined,
    client_id: clientId || undefined,
  })
}

/** `POST /recovery/send`: a code costs a message, so it always needs a token while Turnstile is on. */
export async function sendRecoveryCode(attemptId: string, rung: string, captchaToken?: string, clientId?: string): Promise<void> {
  await apiPost('/recovery/send', {
    attempt_id: attemptId,
    rung,
    captcha_token: captchaToken || undefined,
    client_id: clientId || undefined,
  })
}

/** `POST /identify`: needs a token only once this client has asked about many identifiers (`captcha_required`). */
export async function identifyAccount<T>(
  identifier: string,
  supports?: string[],
  captchaToken?: string,
  clientId?: string,
): Promise<T> {
  return apiPost<T>('/identify', {
    identifier,
    supports,
    captcha_token: captchaToken || undefined,
    client_id: clientId || undefined,
  })
}

/** Whether the server asked for the security check (`403 captcha_required`). */
export function isCaptchaRequired(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403 && errorCode(err) === 'captcha_required'
}

// ── OTP Helpers ─────────────────────────────────────────────────────

/**
 * Send OTP — routes to phone or email endpoint based on identifier type.
 * `captchaToken` is the Turnstile token when the sign-in experience enables it.
 */
export async function sendOtp(
  identifier: string,
  isEmail: boolean,
  captchaToken?: string,
  clientId?: string,
): Promise<OtpSendResponse> {
  if (isEmail) {
    // The OAuth client of the sign-in: a client with passwordless sign-up gets a code for a new address too.
    return apiPost<OtpSendResponse>('/email/otp/send', {
      email: identifier,
      captcha_token: captchaToken || undefined,
      client_id: clientId || undefined,
    })
  }
  // /otp/send (not the legacy /phone/otp/request) so the captcha gate applies to phone codes too.
  return apiPost<OtpSendResponse>('/otp/send', {
    identifier,
    captcha_token: captchaToken || undefined,
  })
}

/** Verify OTP — routes to phone or email endpoint */
export async function verifyOtp(
  identifier: string,
  code: string,
  requestId: string,
  isEmail: boolean,
  clientId?: string,
): Promise<OtpVerifyResult> {
  const res = isEmail
    ? await apiPost<EmailOtpVerifyResponse | LoginResponse>('/email/otp/verify', {
      email: identifier,
      code,
      client_id: clientId || undefined,
    })
    : await apiPost<PhoneOtpVerifyResponse | LoginResponse>('/phone/otp/verify', {
      request_id: requestId,
      phone: identifier,
      otp: code,
      client_id: clientId || undefined,
    })
  // An account with an authenticator app (or none under a mandatory policy) gets the same
  // challenge as after a password; `/login/mfa` finishes it.
  if ('requires_mfa' in res && res.requires_mfa) return { mfa: res }
  const tokens = res as PhoneOtpVerifyResponse
  return {
    userId: tokens.user_id, accessToken: tokens.access_token, refreshToken: tokens.refresh_token, isNewUser: tokens.is_new_user,
  }
}

/** Set the signed-in person's name (`PUT /profile`) with the access token of the sign-in that just happened. */
export async function saveProfileName(accessToken: string, name: string): Promise<void> {
  const res = await fetch('/profile', {
    method: 'PUT',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${accessToken}` },
    body: JSON.stringify({ name }),
  })
  if (!res.ok) throw await errorFromResponse(res)
}

/**
 * What the identify step does next for an address: an unknown email with a passwordless-sign-up client goes to the
 * email code (which creates the account), any other unknown email to sign-up, or is refused.
 */
export function newEmailNext(res: Pick<IdentifyResponse, 'passwordless_sign_up'>, showRegister: boolean): 'code' | 'register' | 'none' {
  if (res.passwordless_sign_up) return 'code'
  return showRegister ? 'register' : 'none'
}

/** A code sign-in: tokens, or the second-factor challenge still owed. */
export type OtpVerifyResult =
  | { mfa?: undefined; userId: string; accessToken: string; refreshToken: string; isNewUser: boolean }
  | { mfa: LoginResponse }

/** Login with password — routes to email or phone endpoint */
export async function loginWithPassword(
  identifier: string,
  password: string,
  isEmail: boolean,
  clientId?: string,
  captchaToken?: string,
): Promise<LoginResponse> {
  if (isEmail) {
    return apiPost<LoginResponse>('/login', {
      email: identifier,
      password,
      client_id: clientId || undefined,
      captcha_token: captchaToken || undefined,
      supports: PASSWORD_SIGN_IN_SUPPORTS,
    })
  }
  // Phone + password normally returns PhoneOtpVerifyResponse, but accounts
  // with 2FA return the same MFA challenge shape as email password login.
  const res = await apiPost<PhoneOtpVerifyResponse & LoginResponse>('/login/phone', {
    phone: identifier,
    password,
    client_id: clientId || undefined,
    captcha_token: captchaToken || undefined,
    supports: PASSWORD_SIGN_IN_SUPPORTS,
  })
  if (res.requires_mfa || res.password_change_required) return res
  return {
    access_token: res.access_token,
    refresh_token: res.refresh_token,
    token_type: res.token_type,
    expires_in: res.expires_in,
  }
}

/**
 * POST /login/password-change: replace a starting password at first sign-in, or a password found in a breach after the
 * second factor. No tokens: the caller signs in again with
 * the new password (and the second-factor rules apply as usual). `400` with the server's text for a spent or expired
 * token, a password the policy refuses (rules joined with `;`) or the starting password itself; a refused password
 * leaves the token usable.
 */
export async function completePasswordChange(
  passwordChangeToken: string,
  newPassword: string,
): Promise<{ message: string; warnings?: string[] }> {
  return apiPost('/login/password-change', { password_change_token: passwordChangeToken, new_password: newPassword })
}

/** The change token is gone (spent, expired after 5 minutes, or the account changed): sign in again from the start. */
export function isPasswordChangeTokenExpired(err: unknown): boolean {
  return errorCode(err) === 'password_change_expired'
}

/** Verify MFA (TOTP or backup code) */
export async function verifyMfa(
  mfaToken: string,
  code: string,
  method: 'totp' | 'backup',
  clientId?: string,
  trustDevice?: boolean,
  deviceFingerprint?: string,
): Promise<LoginResponse> {
  return apiPost<LoginResponse>('/login/mfa', {
    mfa_token: mfaToken,
    code,
    method,
    trust_device: trustDevice || false,
    device_fingerprint: deviceFingerprint || undefined,
    client_id: clientId || undefined,
  })
}

/**
 * Second-step factors the admin allows users to enrol (`totp`, `webauthn`, `backup_code`).
 * Null when GET /sign-in-experience does not say (the public view may omit `mfa`) or fails.
 */
export async function fetchMfaFactors(): Promise<string[] | null> {
  try {
    const res = await fetch('/sign-in-experience')
    if (!res.ok) return null
    const body = await res.json()
    if (Array.isArray(body?.mfa_factors)) return body.mfa_factors
    return Array.isArray(body?.mfa?.factors) ? body.mfa.factors : null
  } catch {
    return null
  }
}

// ── Captcha (Cloudflare Turnstile) ──────────────────────────────────

export interface CaptchaConfig {
  siteKey: string
}

/** Subset of the Turnstile JS API the login page uses. */
export interface TurnstileApi {
  render(container: HTMLElement, options: {
    sitekey: string
    theme?: 'auto' | 'light' | 'dark'
    size?: 'normal' | 'flexible' | 'compact'
    callback?: (token: string) => void
    'expired-callback'?: () => void
    'error-callback'?: () => void
  }): string
  reset(widgetId: string): void
  remove(widgetId: string): void
}

declare global {
  interface Window {
    turnstile?: TurnstileApi
  }
}

const TURNSTILE_SRC = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
let turnstileLoad: Promise<TurnstileApi> | null = null

export interface PublicSignInExperience {
  captcha?: { provider?: string; site_key?: string }
  sign_in?: { identifier?: string; magic_link?: boolean }[]
  /** What the service calls itself (`[branding] product_name`). */
  product_name?: string
  /** Whether the directory (LDAP) sign-in is switched on. */
  ldap_sign_in?: boolean
  /** Whether to offer "Sign in with SSO" (an organization has it configured, or the console says always). */
  sso_button?: boolean
  /** The page's client lets an email code create the account: no separate "Create account". */
  passwordless_sign_up?: boolean
}

// One read of the public sign-in experience serves the captcha and the magic-link checks. A
// failed read is not kept, so the next caller tries again.
let publicExperience: Promise<PublicSignInExperience | null> | null = null

export function loadPublicSignInExperience(): Promise<PublicSignInExperience | null> {
  if (publicExperience) return publicExperience
  // With the authorize request's client, so the answer says whether that client signs people up by email code.
  const clientId = new URLSearchParams(window.location.search).get('client_id')
  const read = fetch(`/sign-in-experience${clientId ? `?client_id=${encodeURIComponent(clientId)}` : ''}`)
    .then((res) => (res.ok ? (res.json() as Promise<PublicSignInExperience>) : null))
    .catch(() => null)
    .then((exp) => {
      if (!exp) publicExperience = null
      return exp
    })
  publicExperience = read
  return read
}

/**
 * The captcha the hosted login must show, from the public sign-in experience. Null when the
 * provider is `none` (nothing is loaded or rendered), or when the read fails.
 */
export async function fetchCaptchaConfig(): Promise<CaptchaConfig | null> {
  const captcha = (await loadPublicSignInExperience())?.captcha
  if (captcha?.provider === 'turnstile' && typeof captcha.site_key === 'string' && captcha.site_key) {
    return { siteKey: captcha.site_key }
  }
  return null
}

/** Whether the public sign-in experience offers the emailed sign-in link for the email method. */
export async function fetchMagicLinkEnabled(): Promise<boolean> {
  const methods = (await loadPublicSignInExperience())?.sign_in
  return Array.isArray(methods) && methods.some((m) => m?.identifier === 'email' && m.magic_link === true)
}

/** Load the Turnstile script once. A failed load can be retried by calling again. */
export function loadTurnstile(): Promise<TurnstileApi> {
  if (window.turnstile) return Promise.resolve(window.turnstile)
  if (turnstileLoad) return turnstileLoad
  turnstileLoad = new Promise<TurnstileApi>((resolve, reject) => {
    const script = document.createElement('script')
    script.src = TURNSTILE_SRC
    script.async = true
    script.onload = () => {
      if (window.turnstile) resolve(window.turnstile)
      else { turnstileLoad = null; reject(new Error('Turnstile unavailable')) }
    }
    script.onerror = () => { turnstileLoad = null; reject(new Error('Turnstile failed to load')) }
    document.head.appendChild(script)
  })
  return turnstileLoad
}

/** LDAP login */
export async function loginLdap(
  login: string,
  password: string,
  clientId?: string,
): Promise<LoginResponse> {
  return apiPost<LoginResponse>('/login/ldap', {
    login,
    password,
    client_id: clientId || undefined,
  })
}

/** Register with email + password */
/**
 * Sign-up is code first (`/register/email/*`): the server sends a code to the address and creates the account only after
 * it is entered, so nobody can open an account under someone else's email. `POST /register` is closed (security audit,
 * 30 Oct 2026).
 */
export interface SignupStarted {
  signup_token: string
  request_id: string
}

export async function startEmailSignup(email: string, captchaToken?: string, clientId?: string): Promise<SignupStarted> {
  return apiPost<SignupStarted>('/register/email/start', {
    email,
    captcha_token: captchaToken || undefined,
    client_id: clientId || undefined,
  })
}

/**
 * Enter the code, set the password, create the account: the tokens of the new account (with `mfa_prompt` when the
 * global policy asks for a second factor), or, when the address's organization requires MFA, the enrolment challenge,
 * `requires_mfa` with `enrollment_required`.
 */
export async function finishEmailSignup(
  signupToken: string,
  code: string,
  password: string,
  name?: string,
  clientId?: string,
): Promise<LoginResponse> {
  await apiPost('/register/email/verify', { signup_token: signupToken, code })
  await apiPost('/register/email/password', { signup_token: signupToken, password })
  return apiPost<LoginResponse>('/register/email/complete', {
    signup_token: signupToken,
    name: name || undefined,
    client_id: clientId || undefined,
  })
}

// ── Error Helpers ───────────────────────────────────────────────────

/** What a slug must look like to be put in a path: the same shape the server's organization slugs have. */
const SLUG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]*$/

/**
 * The organization slug in an `sso_required` refusal (`403 {"error":"sso_required","org_slug","sso_url"}`, sent
 * after the first factor is proven), or null when the error is not that refusal. Only the slug is read: `sso_url`
 * is never followed, so a crafted one cannot send the browser anywhere but this service's own `/sso/<slug>/...`.
 */
export function ssoRequiredSlug(err: unknown): string | null {
  if (!(err instanceof ApiError) || err.status !== 403 || errorCode(err) !== 'sso_required') return null
  const b = (err.body && typeof err.body === 'object' ? err.body : {}) as Record<string, unknown>
  const slug = typeof b.org_slug === 'string' ? b.org_slug : ''
  return SLUG_PATTERN.test(slug) ? slug : null
}

/**
 * Where an organization that enforces single sign-on wants this sign-in to go, or null when the error is not that
 * refusal. The path is rebuilt from the slug. It carries only the `flow_id` of the parked sign-in
 * ([`beginSsoFlow`]): the server ignores a client or redirect URI on this URL, and the app's request comes back
 * through the handoff instead.
 */
export function ssoLoginUrl(err: unknown, flowId?: string): string | null {
  const slug = ssoRequiredSlug(err)
  if (!slug) return null
  const q = flowId ? `?${new URLSearchParams({ flow_id: flowId }).toString()}` : ''
  return `/sso/${encodeURIComponent(slug)}/login${q}`
}

/**
 * Send the browser to the organization's single sign-on when the error says to. The sign-in's OAuth request is
 * parked first, so the page that picks up the sign-in can finish it.
 */
export function redirectIfSsoRequired(err: unknown, oauth?: OAuthParams, returnTo?: string | null): boolean {
  if (!ssoRequiredSlug(err)) return false
  const url = ssoLoginUrl(err, beginSsoFlow(oauth ?? null, returnTo ?? null))
  if (!url) return false
  window.location.href = url
  return true
}

/**
 * `POST /sso/:slug/start`: begin a sign-in at the organization's IdP. The address (a hint to the IdP) is in the body,
 * so it never enters an access log. Resolves to the IdP's URL; the browser binding cookie is set by the answer.
 * Refusals are coded (`sso_unavailable`, `sso_busy`, `sso_not_configured`, ...).
 */
export async function startSso(slug: string, flowId: string, loginHint?: string): Promise<string> {
  if (!SLUG_PATTERN.test(slug)) throw new Error('Enter a valid organization identifier')
  const res = await apiPost<{ redirect?: string }>(`/sso/${encodeURIComponent(slug)}/start`, {
    flow_id: flowId,
    login_hint: loginHint || undefined,
  })
  const target = typeof res?.redirect === 'string' ? res.redirect : ''
  let url: URL
  try {
    url = new URL(target)
  } catch {
    throw new Error('Single sign-on did not start. Try again.')
  }
  // The IdP's own address, over https (http only for a local IdP in development): never `javascript:` or `data:`.
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('Single sign-on did not start. Try again.')
  return url.toString()
}

/** The answer of `POST /sso/handoff` (design §A.1 step 4). */
export interface SsoHandoff {
  access_token: string
  /** Only when the handoff was spent as a web session (`use: 'web_session'`, or `auto` choosing it). */
  refresh_token?: string
  token_type: string
  expires_in: number
  /** `sp`: the person started here. `idp`: they started at the organization's portal. */
  initiated: 'sp' | 'idp'
  /** The `flow_id` the page sent at the start; null when the IdP started the sign-in. */
  flow_id: string | null
  /** `org_name` is empty for a social or upstream sign-in handed over for consent or terms. */
  account: { email_masked: string; org_name: string }
  /** Continuing ends the browser's own session of another account. */
  replaces_other_account: boolean
}

/**
 * Take the finished sign-in (single use). `400 invalid_handoff` for anything wrong. With `use: 'auto'` the server
 * chooses from the spent row: an access token only (`authorize`) when `flowId`, the tab's parked OAuth request,
 * is the one this sign-in started with, else the refresh-token pair for a web session; `409 handoff_other_tab` when
 * the sign-in belongs to a different request.
 */
export function consumeSsoHandoff(
  handoff: string,
  use: 'authorize' | 'web_session' | 'auto',
  flowId?: string,
): Promise<SsoHandoff> {
  return apiPost<SsoHandoff>('/sso/handoff', flowId ? { handoff, use, flow_id: flowId } : { handoff, use })
}

/** First-link proof: a discoverable passkey challenge for the pending link. */
export function linkPasskeyOptions(pending: string): Promise<unknown> {
  return apiPost<unknown>('/sso/link/passkey-options', { pending })
}

/** Ask for the e-mail code. The answer is the same whether or not one was sent. */
export function linkEmailCode(pending: string): Promise<void> {
  return apiPost<unknown>('/sso/link/email-code', { pending }).then(() => undefined)
}

/** Prove the account. `passkey`: the assertion; `totp` and `email_code`: the six-digit code. Resolves to the handoff secret. */
export async function linkVerify(pending: string, method: 'passkey' | 'totp' | 'email_code', proof: unknown): Promise<string> {
  const res = await apiPost<{ handoff?: string }>('/sso/link/verify', { pending, method, proof })
  if (typeof res?.handoff !== 'string' || !res.handoff) throw new Error('Single sign-on did not finish. Try again.')
  return res.handoff
}

/**
 * A sign-in's forced-enrolment token on an account that already has a passkey or an authenticator app (server 39550c8:
 * `403 {"error":"existing_factor_sign_in_required","message":…}`). The person signs in with that factor and adds the
 * new one from Security, with a step-up proof.
 */
export function isExistingFactorRefusal(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403 && errorCode(err) === 'existing_factor_sign_in_required'
}

// ── Magic link ──────────────────────────────────────────────────────

export interface MagicLinkVerifyResponse {
  user_id: string
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
  is_new_user: boolean
  session_id: string
}

/** Email a sign-in link. Always `{ sent: true }`, whether or not the address has an account. */
export function sendMagicLink(
  email: string,
  clientId?: string,
  captchaToken?: string,
): Promise<{ sent: boolean }> {
  return apiPost<{ sent: boolean }>('/magic-link/send', {
    email,
    client_id: clientId || undefined,
    captcha_token: captchaToken || undefined,
  })
}

/**
 * Exchange the token from the emailed link for a session. Single use. An account with an
 * authenticator app gets the `requires_mfa` challenge instead of tokens.
 */
export function verifyMagicLink(token: string, clientId?: string): Promise<MagicLinkVerifyResponse | LoginResponse> {
  return apiPost<MagicLinkVerifyResponse | LoginResponse>('/magic-link/verify', {
    token,
    client_id: clientId || undefined,
  })
}

// The link opens in a new tab, so the OAuth request that started the sign-in is parked in
// localStorage for as long as the link lives (15 minutes) and picked up by the /magic page.
const OAUTH_STATE_KEY = 'lullaby_magic_link_oauth'
const OAUTH_STATE_TTL_MS = 15 * 60 * 1000

/** Park the OAuth request before sending a link, so the link can finish it. */
export function rememberOAuthState(oauth: OAuthParams): void {
  try {
    // Without the login hint: the stored copy outlives the page and must not hold the address.
    localStorage.setItem(OAUTH_STATE_KEY, JSON.stringify({ at: Date.now(), oauth: withoutLoginHint(oauth) }))
  } catch { /* private browsing: the link then lands on the account page */ }
}

/** The parked OAuth request, if there is a fresh one. */
export function recallOAuthState(): OAuthParams | null {
  try {
    const raw = localStorage.getItem(OAUTH_STATE_KEY)
    if (!raw) return null
    const saved = JSON.parse(raw) as { at?: number; oauth?: OAuthParams }
    if (!saved.oauth || typeof saved.at !== 'number' || Date.now() - saved.at > OAUTH_STATE_TTL_MS) {
      localStorage.removeItem(OAUTH_STATE_KEY)
      return null
    }
    return saved.oauth
  } catch {
    return null
  }
}

export function forgetOAuthState(): void {
  try { localStorage.removeItem(OAUTH_STATE_KEY) } catch { /* ignore */ }
}

// ── Admin: shared request helper ────────────────────────────────────

/**
 * Error from an admin call. `message` is the server's text, `status` the HTTP status, `body` the parsed JSON body (a
 * coded refusal's `error` code and its extra fields, such as the contrast gate's `problems`).
 */
export class AdminApiError extends ApiError {
  constructor(status: number, message: string, body?: unknown) {
    super(status, message, body)
  }

  /** The code of a coded refusal (`{"error": "<code>", "message": …}`), else null. */
  get code(): string | null {
    const b = this.body as Record<string, unknown> | undefined
    return b && typeof b.error === 'string' && typeof b.message === 'string' ? b.error : null
  }
}

async function adminFetch(method: string, path: string, body?: unknown, headers?: Record<string, string>): Promise<Response> {
  const res = await authedFetch(path, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) {
    const e = await errorFromResponse(res)
    throw new AdminApiError(e.status, e.message, e.body)
  }
  return res
}

/** JSON request; a 204 (or empty body) resolves to undefined. */
async function adminJson<T>(method: string, path: string, body?: unknown, headers?: Record<string, string>): Promise<T> {
  const res = await adminFetch(method, path, body, headers)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

/** Server error codes that read badly as they are. Everything else is shown as sent. */
export function adminErrorText(err: unknown): string {
  const msg = err instanceof Error ? err.message : 'Something went wrong. Try again.'
  const code = errorCode(err)
  const refusal = consoleErrorText(err) ?? serverText(code)
  if (refusal) return refusal
  switch (code) {
    case 'captcha_not_configured':
      return "Can't turn on Turnstile: TURNSTILE_SECRET isn't set on the server."
    case 'invalid_sign_in_experience':
      return 'The server did not accept this configuration.'
    default:
      return msg
  }
}

// ── Admin: sign-in experience ───────────────────────────────────────

export type MfaPolicy = 'no_prompt' | 'prompt_only_at_sign_in' | 'prompt_at_sign_in_and_sign_up' | 'mandatory'
export type BreachCheckMode = 'enforce' | 'warn' | 'off'

export interface SignInMethodRow {
  identifier: string
  verification_code: boolean
  password: boolean
  is_password_primary: boolean
  magic_link: boolean
}

export interface PasswordPolicyRow {
  min_length: number
  max_length: number
  require_uppercase: boolean
  require_lowercase: boolean
  require_digit: boolean
  require_special: boolean
  password_history_count: number
  max_age_days: number
  expiry_warning_days: number
  reject_breached: boolean
  breach_check_mode: BreachCheckMode
}

/** Signals that force the MFA step for a user who has a factor. All off by default. */
export interface AdaptiveMfaRow {
  new_country: boolean
  untrusted_device: boolean
  /** 1 to 365; absent = off. */
  inactivity_days?: number
  geo_velocity: boolean
}

export interface SignInExperienceRow {
  sign_in: SignInMethodRow[]
  sign_up: { identifiers: string[]; password: boolean; verify: boolean }
  social: string[]
  mfa: { factors: string[]; policy: MfaPolicy; adaptive: AdaptiveMfaRow }
  passkey_sign_in: boolean
  password_policy: PasswordPolicyRow
  captcha: { provider: 'none' | 'turnstile' | string; site_key?: string | null; exempt_native_clients: boolean }
  /** "Sign in with SSO" on the login page: null automatic (an organization has SSO), true always, false never. */
  show_sso_button?: boolean | null
  /** Days a phone number may go unused before a code to it alone stops reaching its login; null is off. */
  stale_phone_days?: number | null
}

export const getSignInExperience = () =>
  adminJson<SignInExperienceRow>('GET', '/admin/sign-in-experience')

/** PUT the whole object. The server answers with what it stored. Needs a `console_sign_in_experience_change` proof. */
export const putSignInExperience = (exp: SignInExperienceRow, proof?: string) =>
  adminJson<SignInExperienceRow>('PUT', '/admin/sign-in-experience', exp, stepUpHeaders(proof))

/** PUT /admin/organizations/:id/mfa-required. Needs a `console_org_mfa_change` proof. */
export const setOrgMfaRequired = (orgId: string, required: boolean, proof?: string) =>
  adminJson<{ organization_id: string; is_mfa_required: boolean }>(
    'PUT', `/admin/organizations/${encodeURIComponent(orgId)}/mfa-required`, { required }, stepUpHeaders(proof),
  )

// ── Admin: upstream providers ───────────────────────────────────────

export interface UpstreamProviderView {
  id: string
  display_name: string
  kind: string
  issuer: string
  client_id: string
  client_secret_ref: string | null
  client_secret_configured: boolean
  scopes: string[]
  use_pkce: boolean
  auto_link: boolean
  auto_onboarding: boolean
  trust_email: boolean
  allowed_domains: string[] | null
  enabled: boolean
  redirect_uri: string
  created_at: string
  updated_at: string
}

/** Body of PUT /admin/upstream-providers/:id (the server rejects unknown fields). */
export interface UpstreamProviderInput {
  display_name: string
  issuer: string
  client_id: string
  client_secret_ref: string | null
  scopes: string[]
  use_pkce: boolean
  auto_link: boolean
  auto_onboarding: boolean
  trust_email: boolean
  allowed_domains: string[] | null
  enabled: boolean
}

export const listUpstreamProviders = () =>
  adminJson<UpstreamProviderView[]>('GET', '/admin/upstream-providers')
/** Adds or changes a provider. Needs a `console_upstream_change` proof. */
export const putUpstreamProvider = (id: string, body: UpstreamProviderInput, proof?: string) =>
  adminJson<UpstreamProviderView>('PUT', `/admin/upstream-providers/${encodeURIComponent(id)}`, body, stepUpHeaders(proof))
/** Needs a `console_upstream_change` proof. */
export const deleteUpstreamProvider = (id: string, proof?: string) =>
  adminJson<void>('DELETE', `/admin/upstream-providers/${encodeURIComponent(id)}`, undefined, stepUpHeaders(proof))

// ── Admin: webhooks v2 ──────────────────────────────────────────────

export interface HookEventInfo {
  event: string
  description: string
}

/** The server's event catalogue with a line each. */
export const listHookEvents = () => adminJson<HookEventInfo[]>('GET', '/admin/webhooks/events')

export interface HookSubscription {
  id: string
  /** For a role below Admin only `scheme://host`: the path and query can carry a token. */
  url: string
  /** True when `url` was cut down to `scheme://host` for the signed-in role. */
  url_masked?: boolean
  /** Empty means every event. */
  events: string[]
  include_pii: boolean
  enabled: boolean
  description: string | null
  created_at: string
  updated_at: string
  /** Set for an organization's own webhook; absent or null for a platform webhook. */
  organization_id?: string | null
  /** The owning organization's name (console list only). */
  organization_name?: string | null
  /** Set while the webhook is suspended (by an administrator, or by the worker after 50 failed deliveries in a row). */
  suspended_at?: string | null
  /** An administrator's user id, or `system`. */
  suspended_by?: string | null
}

export interface HookDelivery {
  id: string
  webhook_id: string
  event_type: string
  status: 'pending' | 'delivered' | 'failed' | string
  attempts: number
  status_code: number | null
  response_body: string | null
  last_error: string | null
  next_attempt_at: string | null
  last_attempt_at: string | null
  created_at: string
  delivered_at: string | null
  audit_id: string | null
  replay_of: string | null
}

export interface HookInput {
  url: string
  events: string[]
  include_pii: boolean
  enabled: boolean
  description?: string
}

export const listHooks = () => adminJson<HookSubscription[]>('GET', '/admin/webhooks')
/** Needs a `console_webhook_change` proof. */
export const createHook = (body: HookInput, proof?: string) =>
  adminJson<HookSubscription & { secret: string }>('POST', '/admin/webhooks', body, stepUpHeaders(proof))
/** Whether an update needs a `console_webhook_change` proof: it sends a URL or turns personal data on. */
export const hookUpdateNeedsProof = (body: Partial<HookInput>) => body.url !== undefined || body.include_pii === true
/** PUT is the server's alias of PATCH; only the fields sent change. See `hookUpdateNeedsProof`. */
export const updateHook = (id: string, body: Partial<HookInput>, proof?: string) =>
  adminJson<HookSubscription>('PUT', `/admin/webhooks/${id}`, body, stepUpHeaders(proof))
/**
 * Suspend an organization's webhook (`suspended: true`, no proof) or lift the suspension (`false`, a `console_webhook_change`
 * proof). The one change a platform administrator makes to an organization's webhook.
 */
export const suspendOrgHook = (id: string, suspended: boolean, proof?: string) =>
  adminJson<HookSubscription>('PUT', `/admin/webhooks/${id}`, { suspended }, suspended ? undefined : stepUpHeaders(proof))
/** Needs a `console_webhook_change` proof. */
export const deleteHook = (id: string, proof?: string) => adminJson<void>('DELETE', `/admin/webhooks/${id}`, undefined, stepUpHeaders(proof))
/** Needs a `console_secret_rotate` step-up proof (`stepUpHeaders`). */
export const rotateHookSecret = (id: string, proof?: string) =>
  adminJson<{ id: string; secret: string }>('POST', `/admin/webhooks/${id}/rotate-secret`, undefined, proof ? { 'X-Lullaby-Step-Up': proof } : undefined)
export const testHook = (id: string) =>
  adminJson<{ status: string; delivery: HookDelivery }>('POST', `/admin/webhooks/${id}/test`)
export const listHookDeliveries = (id: string, cursor?: string | null, limit = 25) =>
  adminJson<{ deliveries: HookDelivery[]; next_cursor: string | null }>(
    'GET', `/admin/webhooks/${id}/deliveries${qs({ cursor, limit })}`,
  )
export const replayHookDelivery = (id: string, deliveryId: string) =>
  adminJson<{ delivery_id: string; replay_of: string; status: string }>(
    'POST', `/admin/webhooks/${id}/deliveries/${deliveryId}/replay`,
  )

// ── Admin: audit events ─────────────────────────────────────────────

export interface AuditEventFilters {
  key_prefix?: string
  /** `configuration`: settings writes only (sign-in experience, retention, keys, webhooks, ...). */
  type?: string
  actor_id?: string
  target_id?: string
  organization_id?: string
  /** RFC 3339 */
  since?: string
  /** RFC 3339 */
  until?: string
}

export interface AuditEventRow {
  id: string
  key: string
  timestamp: string
  user_id: string
  action: string
  actor: { type: string; id: string; name?: string } | null
  targets: { type: string; id: string; name?: string }[]
  context: {
    ip?: string
    user_agent?: string
    request_id?: string
    client_id?: string
    session_id?: string
    location?: unknown
  }
  organization_id: string | null
  result: string | null
  error: string | null
  metadata: unknown
  details: string | null
  hash: string | null
  prev_hash: string | null
}

export interface ChainReportRow {
  ok: boolean
  checked: number
  unchained: number
  first_break: { id: string; timestamp: string; reason: string } | null
  head_matches: boolean | null
  first_hash: string | null
  last_hash: string | null
  truncated: boolean
}

export const listAuditEvents = (f: AuditEventFilters, cursor?: string | null, limit = 50) =>
  adminJson<{ events: AuditEventRow[]; next_cursor: string | null }>(
    'GET', `/admin/audit/events${qs({ ...f, cursor, limit })}`,
  )

export const verifyAuditChain = (from?: string, to?: string) =>
  adminJson<ChainReportRow>('GET', `/admin/audit/verify${qs({ from, to })}`)

/**
 * Download the export for the current filters (up to 10,000 rows, newest first). The file is
 * fetched with the session cookie and saved from a blob.
 * Resolves with `true` when more rows match than the file holds.
 */
export async function downloadAuditExport(f: AuditEventFilters, format: 'csv' | 'json'): Promise<boolean> {
  const res = await adminFetch('GET', `/admin/audit/export/v2${qs({ ...f, format })}`)
  const more = !!res.headers.get('x-next-cursor')
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `audit-events.${format}`
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
  return more
}

// ── Admin: secrets at rest ──────────────────────────────────────────

export interface SecretsStoreCounts {
  store: string
  total: number
  plaintext: number
  other_kid: number
  /** Signing keys only: a value that should be a sealed blob and is not. Never sealed by a rotation. */
  untrusted?: number
}

export interface SecretsStatusRow {
  enabled: boolean
  active_kid: string | null
  kids: string[]
  stores: SecretsStoreCounts[]
  stragglers: number
  safe_to_drop_old_keys: boolean
  key_versions: { kid: string; activated_at: string; retired_at: string | null }[]
}

export interface SecretsRotationRow {
  active_kid: string
  stores: { store: string; rotated: number; failed: number; skipped: number }[]
  rotated: number
  failed: number
  status: SecretsStatusRow
}

/** Which deployment this is, and where the other one is. */
export const getEnvironment = () => adminJson<EnvironmentInfo>('GET', '/admin/environment')

export const getSecretsStatus = () => adminJson<SecretsStatusRow>('GET', '/admin/secrets/status')
/** Needs a `console_secret_rotate` step-up proof. */
export const rotateSecrets = (proof?: string) =>
  adminJson<SecretsRotationRow>('POST', '/admin/secrets/rotate', undefined, proof ? { 'X-Lullaby-Step-Up': proof } : undefined)

// ── Admin: signing keys ────────────────────────────────

export const getSigningKeys = () => adminJson<SigningKeysResponse>('GET', '/admin/signing-keys')
/** Needs a `console_signing_key_rotate` step-up proof and the Owner role. */
export const rotateSigningKey = (proof?: string) =>
  adminJson<SigningKeyRow>('POST', '/admin/signing-keys/rotate', undefined, stepUpHeaders(proof))
/** Needs a `console_signing_key_revoke` step-up proof and the Owner role. */
export const revokeSigningKey = (kid: string, body: RevokeBody, proof?: string) =>
  adminJson<{ revoked: string; activated: string | null; replacement_generated: boolean }>(
    'POST', `/admin/signing-keys/${encodeURIComponent(kid)}/revoke`, body, stepUpHeaders(proof),
  )

// ── Admin: an organization's branding ────────────────────

export const getAdminOrgBranding = (orgId: string) =>
  adminJson<OrgBrandingView>('GET', `/admin/organizations/${encodeURIComponent(orgId)}/branding`)
/** Needs a `console_branding_change` step-up proof. */
export const saveAdminOrgBranding = (orgId: string, settings: OrgBrandSettings, proof?: string) =>
  adminJson<OrgBrandingView>('PUT', `/admin/organizations/${encodeURIComponent(orgId)}/branding`, { settings }, stepUpHeaders(proof))
/** Needs a `console_branding_change` step-up proof. */
export const resetAdminOrgBranding = (orgId: string, proof?: string) =>
  adminJson<OrgBrandingView>('DELETE', `/admin/organizations/${encodeURIComponent(orgId)}/branding`, undefined, stepUpHeaders(proof))

// ── Admin: management keys (Owner) ────────────────────────

export const getManagementKeys = () => adminJson<ManagementKeyList>('GET', '/admin/management-keys')
/** Needs a `console_management_key_change` step-up proof. The answer carries the secret, once. */
export const createManagementKey = (body: CreateBody, proof?: string) =>
  adminJson<CreatedManagementKey>('POST', '/admin/management-keys', body, stepUpHeaders(proof))
export const revokeManagementKey = (id: string) =>
  adminJson<void>('DELETE', `/admin/management-keys/${encodeURIComponent(id)}`)

// ── Admin: permissions sync, the optional OpenFGA mirror ───────────────────────

export const getAuthzOutbox = () => adminJson<OutboxStatus>('GET', '/admin/authz/outbox')
/** `GET /admin/authz/reconcile/runs/:id` (`latest` for the newest); 404 `reconcile_run_not_found` when there is none. */
export const getReconcileRun = (id: number | 'latest') =>
  adminJson<ReconcileReport>('GET', `/admin/authz/reconcile/runs/${id}`)
/** Needs a `console_authz_repair` step-up proof. A failed row goes back to pending (204); 404 when it is no longer failed. */
export const retryAuthzOutboxRow = (id: number, proof?: string) =>
  adminJson<void>('POST', `/admin/authz/outbox/${id}/retry`, undefined, stepUpHeaders(proof))
/** Needs a `console_authz_repair` step-up proof. `dry_run: true` reads OpenFGA and changes nothing (202). */
export const startAuthzReconcile = (dryRun: boolean, proof?: string) =>
  adminJson<{ mode: string }>('POST', '/admin/authz/reconcile', { dry_run: dryRun }, stepUpHeaders(proof))

// ── Admin: developer scope registry ────────────────────

/** Every scope, retired ones included. Platform administrators only. */
export const listDeveloperScopes = () => adminJson<{ scopes: DeveloperScope[] }>('GET', '/admin/developer-scopes')
/** Both writes need a `console_developer_scope_change` step-up proof (`stepUpHeaders`). */
export const createDeveloperScope = (body: { name: string; description: string }, proof?: string) =>
  adminJson<{ scope: DeveloperScope }>('POST', '/admin/developer-scopes', body, stepUpHeaders(proof))
export const updateDeveloperScope = (name: string, body: { description?: string; retired?: boolean }, proof?: string) =>
  adminJson<{ scope: DeveloperScope }>('PUT', `/admin/developer-scopes/${encodeURIComponent(name)}`, body, stepUpHeaders(proof))

// ── Admin: access catalog (global roles, organization scopes, the role template) ──

/** Every write needs a `console_access_catalog_change` step-up proof (`stepUpHeaders`). */
export const listGlobalRoles = () => adminJson<{ roles: GlobalRole[] }>('GET', '/admin/global-roles')
export const createGlobalRole = (body: { name: string; display_name?: string; description?: string }, proof?: string) =>
  adminJson<{ role: GlobalRole }>('POST', '/admin/global-roles', body, stepUpHeaders(proof))
export const updateGlobalRole = (name: string, body: { display_name?: string; description?: string | null }, proof?: string) =>
  adminJson<{ role: GlobalRole }>('PUT', `/admin/global-roles/${encodeURIComponent(name)}`, body, stepUpHeaders(proof))
export const deleteGlobalRole = (name: string, proof?: string) =>
  adminJson<void>('DELETE', `/admin/global-roles/${encodeURIComponent(name)}`, undefined, stepUpHeaders(proof))

export const listOrgScopes = () => adminJson<{ scopes: OrgScope[] }>('GET', '/admin/organization-scopes')
export const createOrgScope = (body: { name: string; description: string }, proof?: string) =>
  adminJson<{ scope: OrgScope }>('POST', '/admin/organization-scopes', body, stepUpHeaders(proof))
export const updateOrgScope = (name: string, body: { description: string }, proof?: string) =>
  adminJson<{ scope: OrgScope }>('PUT', `/admin/organization-scopes/${encodeURIComponent(name)}`, body, stepUpHeaders(proof))
export const deleteOrgScope = (name: string, proof?: string) =>
  adminJson<void>('DELETE', `/admin/organization-scopes/${encodeURIComponent(name)}`, undefined, stepUpHeaders(proof))

export const listTemplateRoles = () => adminJson<{ roles: TemplateRole[] }>('GET', '/admin/organization-roles')
export const createTemplateRole = (
  body: { name: string; display_name: string; description?: string; scopes: string[] }, proof?: string,
) => adminJson<{ role: TemplateRole }>('POST', '/admin/organization-roles', body, stepUpHeaders(proof))
export const updateTemplateRole = (
  name: string, body: { display_name?: string; description?: string | null; scopes?: string[] }, proof?: string,
) => adminJson<{ role: TemplateRole; added: string[]; removed: string[] }>(
  'PUT', `/admin/organization-roles/${encodeURIComponent(name)}`, body, stepUpHeaders(proof),
)
export const deleteTemplateRole = (name: string, proof?: string) =>
  adminJson<void>('DELETE', `/admin/organization-roles/${encodeURIComponent(name)}`, undefined, stepUpHeaders(proof))

// ── Admin: log streams ────────────────────────────────

export const getLogStreams = () => adminJson<LogStreamList>('GET', '/admin/log-streams')
/** Every write below needs a `console_log_stream_change` step-up proof and the Owner role. */
export const createLogStream = (body: LogStreamCreate, proof?: string) =>
  adminJson<LogStreamWrite>('POST', '/admin/log-streams', body, stepUpHeaders(proof))
export const updateLogStream = (id: string, body: LogStreamUpdate, proof?: string) =>
  adminJson<LogStreamWrite>('PATCH', `/admin/log-streams/${encodeURIComponent(id)}`, body, stepUpHeaders(proof))
export const deleteLogStream = (id: string, proof?: string) =>
  adminJson<void>('DELETE', `/admin/log-streams/${encodeURIComponent(id)}`, undefined, stepUpHeaders(proof))
/** Sends one marked event to the receiver and says whether it took it (`error` is a fixed-form reason). */
export const testLogStream = (id: string, proof?: string) =>
  adminJson<{ ok: boolean; error?: string }>('POST', `/admin/log-streams/${encodeURIComponent(id)}/test`, undefined, stepUpHeaders(proof))

// ── Admin: email and SMS providers ────────────────────────────────

export const getMessaging = () => adminJson<MessagingView>('GET', '/admin/messaging')
/** Saving or removing a channel's provider needs a `console_messaging_change` step-up proof. */
export const saveMessaging = (channel: MessagingChannel, body: MessagingSaveBody, proof?: string) =>
  adminJson<MessagingChannelView>('PUT', `/admin/messaging/${channel}`, body, stepUpHeaders(proof))
export const resetMessaging = (channel: MessagingChannel, proof?: string) =>
  adminJson<MessagingChannelView>('DELETE', `/admin/messaging/${channel}`, undefined, stepUpHeaders(proof))
/** One fixed test message through the provider in use; five an hour per administrator. */
export const testMessaging = (channel: MessagingChannel, to: string) =>
  adminJson<MessagingTestAnswer>('POST', `/admin/messaging/${channel}/test`, { to })

// ── Admin: branding ─────────────────────────────────────────────────

export const getBranding = () => adminJson<DeploymentBrandingView>('GET', '/admin/branding')
/** Saving or resetting a brand needs a `console_branding_change` step-up proof. */
export const saveBranding = (body: { settings: BrandSettings; texts?: Texts }, proof?: string) =>
  adminJson<DeploymentBrandingView>('PUT', '/admin/branding', body, stepUpHeaders(proof))
export const resetBranding = (proof?: string) =>
  adminJson<DeploymentBrandingView>('DELETE', '/admin/branding', undefined, stepUpHeaders(proof))
export const getAppBranding = (clientId: string) =>
  adminJson<AppBrandingView>('GET', `/admin/clients/${encodeURIComponent(clientId)}/branding`)
export const saveAppBranding = (clientId: string, settings: BrandSettings, proof?: string) =>
  adminJson<AppBrandingView>('PUT', `/admin/clients/${encodeURIComponent(clientId)}/branding`, { settings }, stepUpHeaders(proof))
export const resetAppBranding = (clientId: string, proof?: string) =>
  adminJson<AppBrandingView>('DELETE', `/admin/clients/${encodeURIComponent(clientId)}/branding`, undefined, stepUpHeaders(proof))
/** What the deployment's brand would be with `settings`, resolved by the server and not saved. */
export const previewBranding = (settings: BrandSettings) =>
  adminJson<BrandPreviewAnswer>('POST', '/admin/branding/preview', { settings })
/** What the app's brand would be with `settings` over the deployment's, resolved by the server and not saved. */
export const previewAppBranding = (clientId: string, settings: BrandSettings) =>
  adminJson<BrandPreviewAnswer>('POST', `/admin/clients/${encodeURIComponent(clientId)}/branding/preview`, { settings })
export const listBrandAssets = () => adminJson<{ assets: BrandAsset[] }>('GET', '/admin/branding/assets')
/** Upload a logo, icon, image or font: the file's bytes as the body; the server reads its type from them. */
export async function uploadBrandAsset(file: Blob): Promise<BrandAsset> {
  const res = await authedFetch('/admin/branding/assets', {
    method: 'POST',
    headers: { 'Content-Type': file.type || 'application/octet-stream' },
    body: file,
  })
  if (!res.ok) {
    const e = await errorFromResponse(res)
    throw new AdminApiError(e.status, e.message, e.body)
  }
  return (await res.json()) as BrandAsset
}
export const deleteBrandAsset = (id: string) => adminJson<void>('DELETE', `/admin/branding/assets/${id}`)

// ── Account organizations (organizations v2) ────────────────────────
// Used by /invite/:token and /account/organizations*. Calls carry the session cookie and
// throw `ApiError` (status + the server's message) like the rest of the account pages.

export type AccountOrgKind = 'organization' | 'department' | 'team'

export interface AccountOrgBrief {
  id: string
  name: string
  slug: string
  domains: string[]
  has_sso: boolean
  created_at: string
}

export interface AccountOrgSummary {
  id: string
  name: string
  slug: string
  kind: AccountOrgKind
  status: string
  parent_id: string | null
}

export interface AccountOrgTreeNode extends AccountOrgSummary {
  children: AccountOrgTreeNode[]
}

export interface AccountOrgTree {
  ancestors: AccountOrgSummary[]
  tree: AccountOrgTreeNode
}

export interface AccountOrgRole {
  id: string
  name: string
  display_name: string
}

export interface AccountOrgScopes {
  scopes: { name: string; description?: string }[]
  roles: (AccountOrgRole & { scopes: string[] })[]
  /** What the caller holds in this organization (own and inherited). */
  my_scopes: string[]
  /** The organization's own custom roles, apart from the template `roles`. */
  custom_roles?: CustomRole[]
}

export interface AccountOrgMember {
  id: string
  user_id: string
  /** Legacy role: owner, admin or member. */
  role: string
  joined_at: string
  has_sso_identity: boolean
  status: 'active' | 'invited' | 'suspended'
  roles: string[]
  /** Custom roles the member holds, beside `roles` and never inside it. */
  custom_roles?: MemberCustomRole[]
  /** Display name; absent when the user has none. */
  name?: string
  /** `a***@domain`. The server never sends the full address here. */
  email_masked?: string
  /** `***1234` (last four digits); absent when the user has no phone. */
  phone_masked?: string
  /** The full address and number, only for platform admins. */
  email?: string
  phone?: string
}

export interface AccountOrgInvitation {
  id: string
  organization_id: string
  identifier: string
  kind: 'email' | 'phone'
  roles: string[]
  /** Custom roles the invitation names. */
  custom_role_ids?: string[]
  status: 'pending' | 'accepted' | 'expired' | 'revoked'
  created_at: string
  expires_at: string
  /** Only on the response that created the invitation. */
  token?: string
  delivery?: 'sent' | 'failed'
}

export interface AccountOrgJit {
  email_domains: { domain: string; verified: boolean }[]
  roles: AccountOrgRole[]
}

export interface AccountOrgAuditEvent {
  id: string
  key: string
  timestamp: string
  user_id: string
  actor?: { type: string; id: string; name?: string } | null
  targets: { type: string; id: string; name?: string }[]
  result?: string | null
  details?: string | null
}

export interface AccountOrgAuditPage {
  events: AccountOrgAuditEvent[]
  next_cursor: string | null
}

/** One entry of `lullaby.tenants` (the access token's claim, and `tenants` of `GET /profile`). */
export interface AccountTenant {
  id: string
  kind: string
  slug: string
  roles: string[]
  scopes?: string[]
}

async function orgRequest(method: string, path: string, body?: unknown, extra?: Record<string, string>): Promise<Response> {
  const res = await authedFetch(path, {
    method,
    headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...extra },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) throw await errorFromResponse(res)
  return res
}

/** JSON answer; a 204 or an empty body resolves to `undefined`. */
async function orgJson<T>(method: string, path: string, body?: unknown, extra?: Record<string, string>): Promise<T> {
  const res = await orgRequest(method, path, body, extra)
  if (res.status === 204) return undefined as T
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

const orgPath = (id: string, rest = '') => `/organizations/${encodeURIComponent(id)}${rest}`

/**
 * An organization's API keys and machine apps. Creates need an `org_credential_create` step-up proof (pass
 * it as `proof`); revoking and disabling need none. Server: `handlers/org_credentials.rs`.
 */
export const orgDevelopers = {
  scopes: (id: string) => orgJson<{ scopes: DeveloperScope[] }>('GET', orgPath(id, '/developer/scopes')),
  keys: (id: string) => orgJson<{ api_keys: ApiKeyRow[] }>('GET', orgPath(id, '/api-keys')),
  createKey: (id: string, body: CreateKeyBody, proof?: string) =>
    orgJson<CreatedApiKey>('POST', orgPath(id, '/api-keys'), body, stepUpHeaders(proof)),
  revokeKey: async (id: string, keyId: string) => {
    await orgRequest('DELETE', orgPath(id, `/api-keys/${encodeURIComponent(keyId)}`))
  },
  apps: (id: string) => orgJson<{ machine_apps: MachineAppRow[] }>('GET', orgPath(id, '/machine-apps')),
  createApp: (id: string, body: CreateAppBody, proof?: string) =>
    orgJson<{ machine_app: MachineAppRow }>('POST', orgPath(id, '/machine-apps'), body, stepUpHeaders(proof)),
  disableApp: async (id: string, clientId: string) => {
    await orgRequest('DELETE', orgPath(id, `/machine-apps/${encodeURIComponent(clientId)}`))
  },
  createCredential: (id: string, clientId: string, expiresInDays: number, proof?: string) =>
    orgJson<CreatedCredential>(
      'POST', orgPath(id, `/machine-apps/${encodeURIComponent(clientId)}/credentials`), { expires_in_days: expiresInDays }, stepUpHeaders(proof),
    ),
  revokeCredential: async (id: string, clientId: string, credentialId: string) => {
    await orgRequest('DELETE', orgPath(id, `/machine-apps/${encodeURIComponent(clientId)}/credentials/${encodeURIComponent(credentialId)}`))
  },
}

/**
 * An organization's own webhooks. Every write needs an `org_webhook_change` step-up proof anchored for the organization
 * (pass it as `proof`); reads need none. Server: `handlers/org_webhooks.rs`.
 */
export const orgWebhooks = {
  list: (id: string) => orgJson<OrgWebhookList>('GET', orgPath(id, '/webhooks')),
  create: (id: string, body: OrgWebhookCreateBody, proof?: string) =>
    orgJson<CreatedOrgWebhook>('POST', orgPath(id, '/webhooks'), body, stepUpHeaders(proof)),
  update: (id: string, hookId: string, body: OrgWebhookUpdateBody, proof?: string) =>
    orgJson<OrgWebhook>('PATCH', orgPath(id, `/webhooks/${encodeURIComponent(hookId)}`), body, stepUpHeaders(proof)),
  remove: async (id: string, hookId: string, proof?: string) => {
    await orgRequest('DELETE', orgPath(id, `/webhooks/${encodeURIComponent(hookId)}`), undefined, stepUpHeaders(proof))
  },
  rotateSecret: (id: string, hookId: string, proof?: string) =>
    orgJson<{ id: string; secret: string }>('POST', orgPath(id, `/webhooks/${encodeURIComponent(hookId)}/rotate-secret`), undefined, stepUpHeaders(proof)),
  test: (id: string, hookId: string, proof?: string) =>
    orgJson<{ status: string; delivery: HookDelivery }>('POST', orgPath(id, `/webhooks/${encodeURIComponent(hookId)}/test`), undefined, stepUpHeaders(proof)),
  deliveries: (id: string, hookId: string, cursor?: string | null, limit = 25) =>
    orgJson<{ deliveries: HookDelivery[]; next_cursor: string | null }>(
      'GET', orgPath(id, `/webhooks/${encodeURIComponent(hookId)}/deliveries${qs({ cursor, limit })}`),
    ),
  replay: (id: string, hookId: string, deliveryId: string, proof?: string) =>
    orgJson<{ delivery_id: string; replay_of: string; status: string }>(
      'POST', orgPath(id, `/webhooks/${encodeURIComponent(hookId)}/deliveries/${encodeURIComponent(deliveryId)}/replay`), undefined, stepUpHeaders(proof),
    ),
}

export const accountOrgs = {
  /** The organization's branding (members holding `org:settings:write`). */
  branding: (id: string) => orgJson<OrgBrandingView>('GET', orgPath(id, '/branding')),
  saveBranding: (id: string, settings: OrgBrandSettings) =>
    orgJson<OrgBrandingView>('PUT', orgPath(id, '/branding'), { settings }),
  resetBranding: (id: string) => orgJson<OrgBrandingView>('DELETE', orgPath(id, '/branding')),
  /** The organization itself; the Security tab reads `is_mfa_required` from it. */
  get: (id: string) => orgJson<{ id: string; name: string; slug?: string; has_sso?: boolean; is_mfa_required: boolean; public_metadata?: Record<string, unknown> }>('GET', orgPath(id)),
  list: () => orgJson<AccountOrgBrief[]>('GET', '/organizations'),
  scopes: (id: string) => orgJson<AccountOrgScopes>('GET', orgPath(id, '/scopes')),
  tree: (id: string) => orgJson<AccountOrgTree>('GET', orgPath(id, '/tree')),
  createChild: (id: string, body: { name: string; slug: string; kind: AccountOrgKind }) =>
    orgJson<AccountOrgSummary>('POST', orgPath(id, '/children'), body),
  members: (id: string) => orgJson<AccountOrgMember[]>('GET', orgPath(id, '/members')),
  /**
   * Replaces the member's template roles (`roleNames`) and custom roles (`customRoleIds`); at least one of either kind.
   * Giving or taking away a custom role that holds an administrative scope needs a `console_org_role_change` proof.
   */
  setMemberRoles: (id: string, userId: string, roleNames: string[], customRoleIds: string[] = [], proof?: string) =>
    orgJson<{ roles: AccountOrgRole[]; custom_roles?: CustomRole[] }>(
      'PUT',
      orgPath(id, `/members/${encodeURIComponent(userId)}/roles`),
      { role_names: roleNames, custom_role_ids: customRoleIds },
      stepUpHeaders(proof),
    ),
  removeMember: async (id: string, userId: string) => {
    await orgRequest('DELETE', orgPath(id, `/members/${encodeURIComponent(userId)}`))
  },
  invitations: (id: string) => orgJson<AccountOrgInvitation[]>('GET', orgPath(id, '/invitations')),
  invite: (id: string, body: { identifier: string; kind: 'email' | 'phone'; roles: string[] }) =>
    orgJson<AccountOrgInvitation>('POST', orgPath(id, '/invitations'), body),
  revokeInvitation: async (id: string, invitationId: string) => {
    await orgRequest('DELETE', orgPath(id, `/invitations/${encodeURIComponent(invitationId)}`))
  },
  acceptInvitation: (token: string) =>
    orgJson<{ organization_id: string; roles: AccountOrgRole[] }>('POST', `/organizations/invitations/${encodeURIComponent(token)}/accept`),
  jit: (id: string) => orgJson<AccountOrgJit>('GET', orgPath(id, '/jit')),
  setJit: (id: string, body: { email_domains: string[]; role_names: string[] }) =>
    orgJson<AccountOrgJit>('PUT', orgPath(id, '/jit'), body),
  audit: (id: string, cursor?: string | null, limit = 50) => {
    const q = new URLSearchParams({ limit: String(limit) })
    if (cursor) q.set('cursor', cursor)
    return orgJson<AccountOrgAuditPage>('GET', orgPath(id, `/audit?${q}`))
  },
  /** Downloads up to 10,000 events as a file. */
  exportAudit: async (id: string, format: 'csv' | 'json') => {
    const res = await orgRequest('GET', orgPath(id, `/audit/export?format=${format}`))
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `organization-audit.${format}`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  },
  /** Global admins only. Needs a `console_org_mfa_change` proof (the same call as `setOrgMfaRequired`). */
  setMfaRequired: (id: string, required: boolean, proof?: string) => setOrgMfaRequired(id, required, proof),
  /**
   * Switch the active organization. The server stores it on the session and answers with the new
   * `active_org` only; there is no token to keep.
   */
  switchOrg: (id: string) =>
    orgJson<{ active_org: { org_id: string; org_type: string; role: string; permissions: string[] } }>(
      'POST', '/switch-org', { org_id: id },
    ),
}

/** The signed-in person's active memberships (at most 20) and active organization, from `GET /profile`. */
export async function fetchTenants(): Promise<{ tenants: AccountTenant[]; truncated: boolean; activeOrg: string | null }> {
  const p = await authApi.profile()
  return { tenants: p.tenants ?? [], truncated: !!p.tenants_truncated, activeOrg: p.active_org?.id ?? null }
}

// An invitation link opened while signed out: the token waits in sessionStorage across the
// sign-in. The sign-in page sends the user back with `pendingInvitePath()`.
const PENDING_INVITE_KEY = 'lullaby:pending_invite'

export function rememberPendingInvite(token: string): void {
  try { sessionStorage.setItem(PENDING_INVITE_KEY, token) } catch { /* ignore */ }
}

export function recallPendingInvite(): string | null {
  try { return sessionStorage.getItem(PENDING_INVITE_KEY) } catch { return null }
}

export function forgetPendingInvite(): void {
  try { sessionStorage.removeItem(PENDING_INVITE_KEY) } catch { /* ignore */ }
}

/** `/invite/<token>` while an invitation waits for sign-in, else `null`. */
export function pendingInvitePath(): string | null {
  const token = recallPendingInvite()
  return token ? `/invite/${encodeURIComponent(token)}` : null
}
