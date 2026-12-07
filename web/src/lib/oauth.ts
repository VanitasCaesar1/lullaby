/**
 * OAuth 2.0 flow helpers for Universal Login.
 * Parses URL params and completes the authorization code exchange.
 */

import { holdHandoff, shouldHandOff } from './app-handoff'
import { errorFromResponse } from './api'

export interface OAuthParams {
  clientId: string
  redirectUri: string
  state: string
  codeChallenge: string
  codeChallengeMethod: string
  scope: string
  responseType: string
  loginHint: string
  /** `sign-up` opens the hosted page on sign-up when the app allows it; anything else is sign-in. */
  screenHint: string
  prompt: string
  nonce: string
}

/** Parse OAuth params from a query string (the current URL's by default). */
export function getOAuthParams(search: string = window.location.search): OAuthParams {
  const params = new URLSearchParams(search)
  return {
    clientId: params.get('client_id') || '',
    redirectUri: params.get('redirect_uri') || '',
    state: params.get('state') || '',
    codeChallenge: params.get('code_challenge') || '',
    codeChallengeMethod: params.get('code_challenge_method') || '',
    scope: params.get('scope') || 'openid profile',
    responseType: params.get('response_type') || 'code',
    loginHint: params.get('login_hint') || '',
    screenHint: params.get('screen_hint') === 'sign-up' ? 'sign-up' : '',
    prompt: params.get('prompt') || '',
    nonce: params.get('nonce') || '',
  }
}

/**
 * The same request without its `login_hint`. The hint is an address the person may not want in a browser history, a
 * referrer or a stored copy: the page keeps it in state only, and what it parks or builds a link from carries none.
 */
export function withoutLoginHint(oauth: OAuthParams): OAuthParams {
  return oauth.loginHint ? { ...oauth, loginHint: '' } : oauth
}

/** Replace the current address with one that has no `login_hint`, keeping the history entry's state. */
export function scrubLoginHint(): void {
  try {
    const url = new URL(window.location.href)
    if (!url.searchParams.has('login_hint')) return
    url.searchParams.delete('login_hint')
    window.history.replaceState(window.history.state, '', `${url.pathname}${url.search}${url.hash}`)
  } catch { /* an address that cannot be rewritten stays as it is */ }
}

/**
 * The query string that [`getOAuthParams`] reads back into `oauth` (`?` not included). Empty fields are left out.
 * `login_hint` is never written: a link built from the request must not carry the address.
 */
export function oauthToSearch(oauth: OAuthParams): string {
  const params = new URLSearchParams()
  const set = (key: string, value: string) => { if (value) params.set(key, value) }
  set('client_id', oauth.clientId)
  set('redirect_uri', oauth.redirectUri)
  set('state', oauth.state)
  set('code_challenge', oauth.codeChallenge)
  set('code_challenge_method', oauth.codeChallengeMethod)
  set('scope', oauth.scope)
  set('response_type', oauth.responseType)
  set('screen_hint', oauth.screenHint)
  set('prompt', oauth.prompt)
  set('nonce', oauth.nonce)
  return params.toString()
}

// ── SSO flow: the OAuth request across the hop through an organization's IdP ────────
// The sign-in leaves this site for the IdP and comes back to /sign-in/sso, a new page load. The page parks its OAuth
// parameters in sessionStorage (this tab only: another tab's sign-in cannot finish this one) under a `flow_id` it
// also sends to `POST /sso/:slug/start`; the handoff the page picks up carries the same `flow_id` back. Design
// §A.1 steps 1 and 5. The parked request is dropped when it is used, when the sign-in ends in an error, and after
// ten minutes (a login state's life).

const SSO_FLOW_KEY = 'lullaby_sso_flow'
/** As long as a login state lives on the server. */
export const SSO_FLOW_TTL_MS = 10 * 60 * 1000
/** What the server accepts as a `flow_id`: 16 to 64 of `A-Za-z0-9_-`. */
const FLOW_ID_PATTERN = /^[A-Za-z0-9_-]{16,64}$/

export interface SsoFlow {
  /** 32 base64url characters. */
  flowId: string
  /** The OAuth request the sign-in belongs to, or null for a sign-in to the account pages. */
  oauth: OAuthParams | null
  /** The page to open after a sign-in to the account pages (`return_to`), if there is one. */
  returnTo: string | null
}

/** A key-value store with the parts of `Storage` this module uses (the tests pass a fake). */
export type FlowStore = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

function browserStore(): FlowStore | null {
  try {
    return typeof sessionStorage === 'undefined' ? null : sessionStorage
  } catch {
    return null
  }
}

/** A new `flow_id`: 24 random bytes as 32 base64url characters. */
export function newFlowId(random: Pick<Crypto, 'getRandomValues'> = crypto): string {
  const bytes = random.getRandomValues(new Uint8Array(24))
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/**
 * Park the sign-in's parameters and return its `flow_id`. An OAuth request is kept only when it is a whole one
 * (`isOAuthFlow`); anything else is a sign-in to the account pages. Storage that cannot be written (private
 * browsing) still returns an id, and the page then finishes as a sign-in to the account pages.
 */
export function beginSsoFlow(
  oauth: OAuthParams | null,
  returnTo: string | null = null,
  store: FlowStore | null = browserStore(),
  now: number = Date.now(),
): string {
  const flowId = newFlowId()
  // Parked without the login hint: no stored copy of the request carries the address.
  const parked = oauth && isOAuthFlow(oauth) ? withoutLoginHint(oauth) : null
  try {
    store?.setItem(SSO_FLOW_KEY, JSON.stringify({ at: now, flowId, oauth: parked, returnTo }))
  } catch { /* the id still goes to the server; the page finishes without an OAuth request */ }
  return flowId
}

/** The parked sign-in, or null when there is none, it is older than ten minutes or it is not ours. */
export function readSsoFlow(store: FlowStore | null = browserStore(), now: number = Date.now()): SsoFlow | null {
  let raw: string | null = null
  try {
    raw = store?.getItem(SSO_FLOW_KEY) ?? null
  } catch {
    return null
  }
  if (!raw) return null
  try {
    const saved = JSON.parse(raw) as { at?: unknown; flowId?: unknown; oauth?: unknown; returnTo?: unknown }
    if (typeof saved.at !== 'number' || now - saved.at > SSO_FLOW_TTL_MS || now < saved.at - 60_000) {
      endSsoFlow(store)
      return null
    }
    if (typeof saved.flowId !== 'string' || !FLOW_ID_PATTERN.test(saved.flowId)) {
      endSsoFlow(store)
      return null
    }
    const oauth = saved.oauth && typeof saved.oauth === 'object' ? (saved.oauth as Record<string, unknown>) : null
    // Rebuilt through the one parser, so a tampered value is a string like any other and never a different type.
    const rebuilt = oauth ? getOAuthParams(`?${oauthToSearch(oauth as unknown as OAuthParams)}`) : null
    return {
      flowId: saved.flowId,
      oauth: rebuilt && isOAuthFlow(rebuilt) ? rebuilt : null,
      returnTo: typeof saved.returnTo === 'string' ? saved.returnTo : null,
    }
  } catch {
    endSsoFlow(store)
    return null
  }
}

/** Drop the parked sign-in. */
export function endSsoFlow(store: FlowStore | null = browserStore()): void {
  try { store?.removeItem(SSO_FLOW_KEY) } catch { /* ignore */ }
}

// ── Consent hand-off ────────────────────────────────────────────────────────────
// A third-party app's sign-in never becomes a site cookie (server 647938a: POST /web/session converts only a
// hosted sign-in, client_id NULL). The consent page posts /authorize/consent with that sign-in's
// access token as a bearer instead. The token is held here, in this module's memory only (never localStorage,
// sessionStorage or a cookie), and the sign-in page reaches the consent page by in-app navigation, so the token is
// gone on a reload or a new tab. It is bound to the exact consent URL it was minted for: the page uses it only
// when its query (client, redirect URI, scope, state, PKCE challenge and method, nonce) is the same string.

let consentHandoff: { search: string; accessToken: string } | null = null

/** The query string of a same-origin path, `?` included (`''` when it has none). */
function searchOf(path: string): string {
  const at = path.indexOf('?')
  return at < 0 ? '' : path.slice(at)
}

/** Hold the sign-in's access token for the consent page at `consentPath` (`/authorize/consent?...`). */
export function holdConsentToken(consentPath: string, accessToken: string): void {
  consentHandoff = { search: searchOf(consentPath), accessToken }
}

/** The held access token when it was minted for the consent request in `search`, else null. Does not clear it. */
export function heldConsentToken(search: string): string | null {
  return consentHandoff && consentHandoff.search === search ? consentHandoff.accessToken : null
}

/** Drop the held token (after the decision is sent, or when the server refuses it). */
export function dropConsentToken(): void {
  consentHandoff = null
}

type Navigate = (path: string, options?: { replace?: boolean }) => void

/**
 * Leave the sign-in for the outcome `completeOAuthFlow` returned. The consent page is opened in the app
 * (`navigate`), carrying the sign-in's access token in memory; every other outcome goes to the app
 * (`leaveForApp`).
 */
export function followOAuthResult(redirectUrl: string, accessToken: string, navigate: Navigate): void {
  if (redirectUrl.startsWith('/authorize/consent?')) {
    holdConsentToken(redirectUrl, accessToken)
    navigate(redirectUrl)
    return
  }
  leaveForApp(redirectUrl, getOAuthParams().clientId, navigate)
}

/**
 * Go to the app's redirect URI. A desktop app's own link ends on /signed-in instead, which says the sign-in worked
 * and opens the app with a click (lib/app-handoff.ts); it replaces the sign-in step in history, and only the
 * client id rides in its address.
 */
export function leaveForApp(redirectUrl: string, clientId: string, navigate: Navigate): void {
  if (shouldHandOff(redirectUrl, navigator.userAgent)) {
    holdHandoff({ url: redirectUrl, clientId, at: Date.now() })
    navigate(`/signed-in?client_id=${encodeURIComponent(clientId)}`, { replace: true })
    return
  }
  window.location.href = redirectUrl
}

/** Whether this is an OAuth flow (has client_id + redirect_uri) */
export function isOAuthFlow(oauth: OAuthParams): boolean {
  return !!(oauth.clientId && oauth.redirectUri)
}

/**
 * Complete the OAuth flow by exchanging the access token for an auth code.
 * Returns the redirect URL on success, or throws an `ApiError` (read it with `describeError`).
 */
export async function completeOAuthFlow(accessToken: string, oauth: OAuthParams): Promise<string> {
  const params = new URLSearchParams()
  params.set('client_id', oauth.clientId)
  params.set('redirect_uri', oauth.redirectUri)
  params.set('response_type', oauth.responseType)
  params.set('scope', oauth.scope)
  if (oauth.state) params.set('state', oauth.state)
  if (oauth.codeChallenge) params.set('code_challenge', oauth.codeChallenge)
  if (oauth.codeChallengeMethod) params.set('code_challenge_method', oauth.codeChallengeMethod)
  if (oauth.nonce) params.set('nonce', oauth.nonce)
  // `prompt=consent` makes the server ask for consent again. `login` is already met by this sign-in.
  if (oauth.prompt.split(/\s+/).includes('consent')) params.set('prompt', 'consent')

  const res = await fetch('/authorize', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Authorization: `Bearer ${accessToken}`,
    },
    body: params.toString(),
  })

  // Read a copy: a refusal's body is read again by `errorFromResponse`.
  const data = await res.clone().json().catch(() => null)

  if (res.ok && data?.redirect_uri) {
    return data.redirect_uri
  }

  if (data?.error === 'consent_required') {
    // Third-party app needs consent
    return `/authorize/consent?${params.toString()}`
  }

  // An `ApiError` keeps the code, so `describeError` can say it in the page's language.
  throw await errorFromResponse(res)
}
