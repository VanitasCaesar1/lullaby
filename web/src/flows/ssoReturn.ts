/**
 * `sso-return`: where an organization's sign-in comes back to (`/sign-in/sso`). The fragment says what happened: `#h=`
 * a finished sign-in to pick up, `#e=` a refusal with a public code, and `#p=` (which belongs on the confirm page) is
 * passed on. The secret leaves the address bar as soon as it is read and is spent on one call the server answers once.
 *
 * A sign-in through Google, Apple or an upstream provider that owes the app's consent or terms comes here too, with the
 * app's request in the address (`?client_id=...`) and no organization: it is spent as `authorize` only, and the request
 * is the one in the address.
 *
 * The server chooses on the handoff it spends (`use: "auto"`):
 * - an access token and no refresh token: this tab's own sign-in; the app's request, parked in this tab, is completed
 *   with it (another tab's sign-in answers `409 handoff_other_tab` and never finishes this one);
 * - a refresh-token pair: a web session. A sign-in the person started here ends at once; one that started at the
 *   organization's portal waits for a click (`sso-return/confirm`), and says when it would replace another account.
 */
import { SsoReturnConfirmStep } from '@/pages/auth/steps/SsoReturnConfirmStep'
import { SsoReturnStep } from '@/pages/auth/steps/SsoReturnStep'
import { consumeSsoHandoff } from '@/lib/api-helpers'
import { errorCode } from '@/lib/errors'
import { endSsoFlow, isOAuthFlow, readSsoFlow } from '@/lib/oauth'
import { tr } from '@/lib/i18n'
import { parseSsoHash, ssoErrorText } from '@/lib/ssoErrors'
import { LOST, signInDefaults, TO_CHANGE_PASSWORD } from './shared'
import type { FlowDefinition, StepCall } from './types'

/** The refusal for a sign-in that belongs to another tab or window. */
const anotherTab = () => new Error(`${tr('sso.another_tab', "Sign-in finished in another tab")}. ${tr('sso.another_tab_body', "This sign-in belongs to another tab or window. Go back to it, or sign in again here.")}`)

const finish: StepCall = async (ctx, _input, env) => {
  const hash = parseSsoHash(window.location.hash)
  // Out of the address bar and the history entry at once; the router's own entry state stays.
  window.history.replaceState(window.history.state, '', `${window.location.pathname}${window.location.search}`)
  const flow = readSsoFlow()

  if (hash.kind === 'error') {
    endSsoFlow()
    throw new Error(ssoErrorText(hash.code))
  }
  if (hash.kind === 'proof') {
    // The first-link proof belongs on the confirm page.
    env.navigate(`/sign-in/sso-confirm#p=${hash.secret}`, { replace: true })
    return { outcome: 'method:confirm' }
  }
  if (hash.kind === 'none') throw new Error(ssoErrorText('invalid_handoff'))

  // A social or upstream sign-in handed over by the callback: the app's request is in the address, and no flow was
  // parked here (the person never left this site for an organization's IdP). The server spends it only as `authorize`.
  if (isOAuthFlow(ctx.oauth)) {
    endSsoFlow()
    let handoff
    try {
      handoff = await consumeSsoHandoff(hash.secret, 'authorize')
    } catch (err) {
      const code = errorCode(err) ?? ''
      throw new Error(ssoErrorText(/^[a-z_]{1,64}$/.test(code) ? code : 'sso_failed'))
    }
    return { outcome: 'ok', tokens: { access: handoff.access_token, refresh: '' }, oauth: ctx.oauth, data: { loginMethod: 'password' } }
  }

  // The server chooses from the row it spends: an access token only when it is the one this tab's parked OAuth request
  // started, else the pair for a web session.
  let handoff
  try {
    handoff = await consumeSsoHandoff(hash.secret, 'auto', flow?.oauth ? flow.flowId : undefined)
  } catch (err) {
    endSsoFlow()
    const code = errorCode(err) ?? ''
    if (code === 'handoff_other_tab') throw anotherTab()
    throw new Error(ssoErrorText(/^[a-z_]{1,64}$/.test(code) ? code : 'sso_failed'))
  }
  const tokens = { access: handoff.access_token, refresh: handoff.refresh_token ?? '' }
  const common = { returnTo: flow?.returnTo ?? undefined, parked: 'sso' as const, loginMethod: 'password' as const }

  if (!handoff.refresh_token) {
    if (!flow?.oauth || handoff.initiated !== 'sp' || handoff.flow_id !== flow.flowId) {
      endSsoFlow()
      throw anotherTab()
    }
    return { outcome: 'ok', tokens, oauth: flow.oauth, data: common }
  }
  // A sign-in this tab did not start, for a request this tab knows nothing about.
  if (handoff.flow_id && flow && handoff.flow_id !== flow.flowId) {
    endSsoFlow()
    throw anotherTab()
  }
  if (handoff.initiated === 'idp') {
    return {
      outcome: 'method:confirm-portal',
      tokens,
      data: {
        ...common,
        portal: {
          email: handoff.account.email_masked,
          org: handoff.account.org_name,
          replacesOther: handoff.replaces_other_account,
          access: tokens.access,
          refresh: tokens.refresh,
        },
      },
    }
  }
  return { outcome: 'ok', tokens, data: common }
}

export const ssoReturnFlow: FlowDefinition = {
  id: 'sso-return',
  page: 'sign-in',
  start: 'sso-return/finish',
  defaults: signInDefaults(TO_CHANGE_PASSWORD),
  steps: [
    {
      id: 'sso-return/finish',
      component: SsoReturnStep,
      enter: finish,
      routes: ['POST /sso/handoff'],
      on: {
        'method:confirm': { end: 'redirected' },
        'method:confirm-portal': { step: 'sso-return/confirm' },
      },
      // The secret is spent and gone from the address: a refresh finds none and says so.
      resumable: false,
      lostState: { goTo: 'sso-return/finish' },
      exceptions: import.meta.env.PROD ? undefined : {
        '#p= (a first-link proof)': 'Passed on to the confirm page; ends `redirected`.',
        handoff_other_tab: 'Stays with "Sign-in finished in another tab" and a way to sign in again here.',
        invalid_handoff: 'Stays with the page\'s words for the code and a way to sign in again.',
      },
    },
    {
      id: 'sso-return/confirm',
      component: SsoReturnConfirmStep,
      call: async () => ({ outcome: 'ok' }),
      routes: [],
      on: {},
      resumable: false,
      lostState: LOST,
      exceptions: import.meta.env.PROD ? undefined : { 'Started at the organization\'s portal': 'Nothing happens until the person says so; says when it would replace another account.' },
    },
  ],
}
