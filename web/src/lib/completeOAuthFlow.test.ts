import { afterEach, describe, expect, it, vi } from 'vitest'

import { completeOAuthFlow, type OAuthParams } from './oauth'

const APP: OAuthParams = {
  clientId: 'acme-web',
  redirectUri: 'https://app.example.test/auth/callback',
  state: 'st-1',
  codeChallenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  codeChallengeMethod: 'S256',
  scope: 'openid',
  responseType: 'code',
  loginHint: '',
  screenHint: '',
  prompt: '',
  nonce: '',
}

/** Answer `POST /authorize` with `status` and `body`; return the form it was sent. */
async function post(oauth: OAuthParams, status: number, body: object): Promise<{ form: URLSearchParams; result: string }> {
  const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }))
  vi.stubGlobal('fetch', fetchMock)
  const result = await completeOAuthFlow('tok', oauth)
  return { form: new URLSearchParams(fetchMock.mock.calls[0][1].body as string), result }
}

describe('completeOAuthFlow and prompt', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends prompt=consent so the server asks for consent again', async () => {
    const { form } = await post({ ...APP, prompt: 'consent' }, 200, { redirect_uri: 'https://app.example.test/cb?code=c' })
    expect(form.get('prompt')).toBe('consent')
  })

  it('sends only consent from a list: login was met by this sign-in', async () => {
    const { form } = await post({ ...APP, prompt: 'login consent' }, 200, { redirect_uri: 'https://app.example.test/cb?code=c' })
    expect(form.get('prompt')).toBe('consent')
  })

  it('sends no prompt for login alone or none', async () => {
    for (const prompt of ['login', '']) {
      const { form } = await post({ ...APP, prompt }, 200, { redirect_uri: 'https://app.example.test/cb?code=c' })
      expect(form.has('prompt')).toBe(false)
    }
  })

  it('opens the consent page when the server answers consent_required', async () => {
    const { result } = await post({ ...APP, prompt: 'consent' }, 403, { error: 'consent_required' })
    expect(result.startsWith('/authorize/consent?')).toBe(true)
  })
})
