// @vitest-environment jsdom
/** The screens of the recovery, consent, device and org-setup flows: what each reports, and what it refuses by itself. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createRef, type MutableRefObject } from 'react'
import { MemoryRouter } from 'react-router'
import { newContext } from '@/flows/engine'
import type { FlowContext, FlowEvent, StepProps, StepStatus } from '@/flows/types'
import { getOAuthParams } from '@/lib/oauth'
import { DEFAULT_SIGN_IN_OPTIONS } from '@/lib/sign-in-options'
import { ConsentAskStep, ConsentErrorStep } from './ConsentStep'
import { DeviceApproveStep, DeviceCodeStep } from './DeviceStep'
import { OrgSetupCodeStep, OrgSetupFinishStep } from './OrgSetupSteps'
import { RecoverChooseStep } from './RecoverChooseStep'
import { RecoverCodeStep } from './RecoveryCodeStep'
import { RecoveredStep, RecoverCancelStep } from './RecoveryDoneStep'

const IDLE: StepStatus = { pending: false, error: '', network: false, failures: 0, notice: '', lockout: null, resend: 0 }
const reports: FlowEvent[] = []

function props(over: { status?: Partial<StepStatus>; ctx?: Partial<FlowContext>; identifier?: string } = {}): StepProps {
  const base = newContext(getOAuthParams('?client_id=app&redirect_uri=https://app.example/cb'), over.identifier)
  return {
    ctx: { ...base, ...over.ctx, data: { ...over.ctx?.data } },
    report: (e) => { reports.push(e) },
    status: { ...IDLE, ...over.status },
    captcha: { config: null, tokenRef: { current: '' } as MutableRefObject<string>, widgetRef: createRef<string | undefined>() as MutableRefObject<string | undefined> },
    config: DEFAULT_SIGN_IN_OPTIONS,
    direction: 'forward',
  }
}
const show = (ui: React.ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>)
const last = () => reports[reports.length - 1]
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }))

beforeEach(() => {
  reports.length = 0
  window.history.replaceState(null, '', '/')
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('offline'))))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('recovery screens', () => {
  it('the choice lists the ways not yet proven, and reports the one picked', () => {
    show(<RecoverChooseStep {...props({ ctx: { data: { recovery: { proven: ['phone_code'] } } } })} />)
    expect(screen.getByRole('heading').textContent).toBe('One more way')
    expect(screen.queryByRole('button', { name: /Text a code to my phone/ })).toBeNull()
    click(/Email a code to me/)
    expect(last()).toEqual({ type: 'submit', value: { value: 'email_code' } })
  })

  it('the row picked snaps together while the call runs, and lets go when it is refused', () => {
    const view = show(<RecoverChooseStep {...props()} />)
    const rows = () => screen.getAllByRole('button').filter((b) => b.classList.contains('sf__snap'))
    expect(rows()).toHaveLength(3)
    expect(rows().some((b) => b.hasAttribute('data-picked'))).toBe(false)
    click(/Email a code to me/)
    // the call runs (the flow sets pending with the click): every row is disabled, the picked one stays together
    view.rerender(<MemoryRouter><RecoverChooseStep {...props({ status: { pending: true } })} /></MemoryRouter>)
    expect(screen.getByRole('button', { name: /Email a code to me/ }).hasAttribute('data-picked')).toBe(true)
    expect(rows().filter((b) => b.hasAttribute("data-picked"))).toHaveLength(1)
    expect((screen.getByRole('button', { name: /Use a backup code/ }) as HTMLButtonElement).disabled).toBe(true)
    // refused: the page is back and the halves spring apart
    view.rerender(<MemoryRouter><RecoverChooseStep {...props({ status: { error: 'No', failures: 1 } })} /></MemoryRouter>)
    expect(rows().some((b) => b.hasAttribute('data-picked'))).toBe(false)
  })

  it('a backup code is asked for in a labelled field; a new code is a submit that says so', () => {
    show(<RecoverCodeStep {...props({ ctx: { data: { recovery: { rung: 'backup_code' } } } })} />)
    fireEvent.change(screen.getByLabelText('Backup code'), { target: { value: ' abcd-efgh ' } })
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { value: 'abcd-efgh' } })
    expect(screen.queryByRole('button', { name: 'Send a new code' })).toBeNull()
    cleanup()
    show(<RecoverCodeStep {...props({ ctx: { data: { recovery: { rung: 'email_code' } } } })} />)
    click('Send a new code')
    expect(last()).toEqual({ type: 'submit', value: { resend: true } })
    click('Other ways')
    expect(last()).toEqual({ type: 'submit', value: { back: true } })
  })

  it('the finished page says what happened to the passkeys and the authenticator app', () => {
    show(<RecoveredStep {...props({ ctx: { data: { recovery: { removal: { authenticator: true, passkeys: true, at: '' } } } } })} />)
    expect(screen.getByText(/authenticator app was turned off/)).toBeTruthy()
    expect(screen.getByText(/passkeys were removed/)).toBeTruthy()
  })

  it('"this was not me" is one press, and says the link is incomplete without a token', () => {
    show(<RecoverCancelStep {...props({ ctx: { data: { recovery: { cancelToken: 'abc' } } } })} />)
    click('Cancel the recovery')
    expect(last()).toEqual({ type: 'submit' })
    cleanup()
    show(<RecoverCancelStep {...props()} />)
    expect(screen.getByText('Link incomplete')).toBeTruthy()
    expect(screen.queryByRole('button')).toBeNull()
  })
})

describe('consent and device screens', () => {
  const app = { name: 'Acme', scopes: ['openid', 'email'] }

  it('consent reports Allow and Deny, and shows what the app asks for', () => {
    show(<ConsentAskStep {...props({ ctx: { data: { consentApp: app } } })} />)
    expect(screen.getByRole('heading').textContent).toBe('Acme')
    expect(screen.getByText('View your email address')).toBeTruthy()
    click('Allow')
    expect(last()).toEqual({ type: 'submit', value: { allow: true } })
    click('Deny')
    expect(last()).toEqual({ type: 'submit', value: { allow: false } })
  })

  it('consent holds both buttons while the answer is sent, and shows a refusal as an alert', () => {
    show(<ConsentAskStep {...props({ ctx: { data: { consentApp: app } } , status: { pending: true, error: 'The request expired.' } })} />)
    expect((screen.getByRole('button', { name: 'Deny' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByRole('button', { name: 'Allow' }).getAttribute('aria-busy')).toBe('true')
    expect(screen.getByText('The request expired.')).toBeTruthy()
  })

  it('consent says why it cannot be shown, with the way back', () => {
    show(<ConsentErrorStep {...props({ ctx: { data: { consentApp: { error: 'This sign-in link is incomplete.' } } } })} />)
    expect(screen.getByRole('alert').textContent).toBe('This sign-in link is incomplete.')
    expect(screen.getByRole('link', { name: 'Back to your account' })).toBeTruthy()
  })

  it('the device code is formatted as it is typed and reported when complete', () => {
    show(<DeviceCodeStep {...props()} />)
    const field = screen.getByLabelText('Device code') as HTMLInputElement
    expect((screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(field, { target: { value: 'abcd-12' } })
    expect(field.value).toBe('ABCD-12')
    fireEvent.change(field, { target: { value: 'abcd1234' } })
    expect(field.value).toBe('ABCD-1234')
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { code: 'ABCD-1234' } })
  })

  it('the device page offers Allow and Deny for the app the code belongs to', () => {
    show(<DeviceApproveStep {...props({ ctx: { data: { deviceApp: { client_name: 'TV', scopes: ['openid'] } } } })} />)
    expect(screen.getByRole('heading').textContent).toBe('Sign in to TV')
    click('Deny')
    expect(last()).toEqual({ type: 'submit', value: { action: 'deny' } })
    click('Allow')
    expect(last()).toEqual({ type: 'submit', value: { action: 'allow' } })
  })
})

describe('org-setup screens', () => {
  const state = { org: { name: 'Acme' }, intents: ['domain'], domains: [], sso: null, scim: null, fresh: true } as never

  it('the code step asks for a code, then for the six digits it sent', () => {
    show(<OrgSetupCodeStep {...props()} />)
    click('Email me a code')
    expect(last()).toEqual({ type: 'submit', value: { send: true } })
    cleanup()
    show(<OrgSetupCodeStep {...props({ ctx: { data: { setup: { sent: { requestId: 'r1', masked: 'a***@acme.test' } } } } })} />)
    expect(screen.getByText('We sent a code to a***@acme.test. It expires soon.')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('6-digit verification code'), { target: { value: '123456' } })
    expect(last()).toEqual({ type: 'submit', value: { verify: '123456' } })
  })

  it('the last step ends the link with one submit, and Back carries the saved state to the step before', () => {
    show(<OrgSetupFinishStep {...props({ ctx: { data: { setup: { state } } } })} />)
    click('Finish and end this link')
    expect(last()).toEqual({ type: 'submit', value: { finish: true } })
    click('Back')
    expect(last()).toEqual({ type: 'submit', value: { go: 'prev', state } })
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
  })
})
