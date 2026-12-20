// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createRef, type MutableRefObject } from 'react'
import { MemoryRouter } from 'react-router'
import { newContext } from '@/flows/engine'
import type { FlowContext, FlowEvent, StepProps, StepStatus } from '@/flows/types'
import { getOAuthParams } from '@/lib/oauth'
import { DEFAULT_SIGN_IN_OPTIONS } from '@/lib/sign-in-options'
import { ChangePasswordStep } from './ChangePasswordStep'
import { CodeStep } from './CodeStep'
import { IdentifyStep } from './IdentifyStep'
import { LdapStep } from './LdapStep'
import { MagicLinkSentStep } from './MagicLinkSentStep'
import { MagicLinkVerifyStep } from './MagicLinkVerifyStep'
import { MfaBackupStep } from './MfaBackupStep'
import { MfaChallengeStep } from './MfaChallengeStep'
import { MfaEnrollStep } from './MfaEnrollStep'
import { NameStep } from './NameStep'
import { PasskeyStep } from './PasskeyStep'
import { PasswordStep } from './PasswordStep'
import { SignUpPasswordStep } from './SignUpPasswordStep'
import { SsoChoiceStep } from './SsoChoiceStep'
import { SsoOrganizationStep } from './SsoOrganizationStep'
import { TermsStep } from './TermsStep'
import { LockoutNotice } from './shared'
import * as apiHelpers from '@/lib/api-helpers'


const IDLE: StepStatus = { pending: false, error: '', network: false, failures: 0, notice: '', lockout: null, resend: 0 }
const reports: FlowEvent[] = []

function stepProps(over: { status?: Partial<StepStatus>; ctx?: Partial<FlowContext> } = {}): StepProps {
  const base = newContext(getOAuthParams('?client_id=app&redirect_uri=https://app.example/cb'), 'ada@example.com')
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
const type = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }))

beforeEach(() => {
  reports.length = 0
  // The brand and the public sign-in experience are not what these tests are about.
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new Error('offline'))))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks() })

describe('identify/identifier', () => {
  it('reports the address the person typed, once it is valid', () => {
    show(<IdentifyStep {...stepProps()} />)
    expect(screen.getByRole('heading').textContent).toBe('Sign in')
    type('Phone number or email address', ' ada@example.com ')
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { identifier: 'ada@example.com' } })
  })

  it('refuses an empty or malformed address on its own, without reporting', () => {
    show(<IdentifyStep {...stepProps()} />)
    type('Phone number or email address', '')
    click('Continue')
    expect(screen.getByRole('alert').textContent).toBe('Enter your phone number or email')
    type('Phone number or email address', 'not an address')
    click('Continue')
    expect(screen.getByRole('alert').textContent).toBe('Enter a valid email address or phone number')
    expect(reports).toHaveLength(0)
  })

  it('a phone number needs its country code', () => {
    show(<IdentifyStep {...stepProps()} />)
    type('Phone number or email address', '4155550123')
    click('Continue')
    expect(screen.getByRole('alert').textContent).toContain('country code')
    type('Phone number or email address', '+1 415 555 0123')
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { identifier: '+14155550123' } })
  })

  it('offers the other ways in that the page has on, and reports them', () => {
    const props = stepProps()
    props.config = { ...DEFAULT_SIGN_IN_OPTIONS, showSSO: true, showLDAP: true }
    show(<IdentifyStep {...props} />)
    click('Sign in with SSO')
    expect(last()).toEqual({ type: 'submit', value: { choose: 'sso' } })
    click('Sign in with your directory')
    expect(last()).toEqual({ type: 'submit', value: { choose: 'ldap' } })
  })

  it('shows the lost-state notice politely, and a refusal as an alert', () => {
    show(<IdentifyStep {...stepProps({ status: { notice: 'That took too long. Sign in again.', error: 'No.' } })} />)
    const notice = screen.getByText('That took too long. Sign in again.')
    expect(notice.closest('[aria-live="polite"]')).not.toBeNull()
    expect(screen.getByRole('alert').textContent).toBe('No.')
  })
})

describe('sign-in/password', () => {
  const withIdentify = { identifier: 'ada@example.com', data: { identify: { status: 'existing_user' as const, first_name: 'Ada', methods: ['password', 'email_otp'], otp_channels: [], default_channel: 'email', passkey_available: true } } }

  it('greets the person, reports the password and offers the other ways', () => {
    show(<PasswordStep {...stepProps({ ctx: withIdentify })} />)
    expect(screen.getByRole('heading').textContent).toBe('Welcome back, Ada')
    type('Password', 'hunter22')
    click('Sign in')
    expect(last()).toEqual({ type: 'submit', value: { password: 'hunter22' } })
    click('Use a code instead')
    expect(last()).toEqual({ type: 'submit', value: { via: 'code' } })
    click('Use passkey instead')
    expect(last()).toEqual({ type: 'submit', value: { via: 'passkey' } })
    click('Go back')
    expect(last()).toEqual({ type: 'back' })
  })

  it('clears the password when a refusal arrives and keeps it when the network failed', () => {
    const { rerender } = show(<PasswordStep {...stepProps({ ctx: withIdentify })} />)
    type('Password', 'hunter22')
    rerender(<MemoryRouter><PasswordStep {...stepProps({ ctx: withIdentify, status: { failures: 1, network: true, error: 'offline' } })} /></MemoryRouter>)
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('hunter22')
    rerender(<MemoryRouter><PasswordStep {...stepProps({ ctx: withIdentify, status: { failures: 2, network: false, error: 'wrong' } })} /></MemoryRouter>)
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('')
  })

  it('holds the submit while it counts down, and says why', () => {
    show(<PasswordStep {...stepProps({ ctx: withIdentify, status: { lockout: { seconds: 12, rateLimit: false } } })} />)
    expect((screen.getByRole('button', { name: 'Sign in' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getAllByText('Account locked. Try again in 12s')).toHaveLength(2) // the visible line and the announcement
  })
})

describe('the countdown notice', () => {
  it('announces at its start and at 10 seconds, not every second', () => {
    const t = (_k: string, f: string) => f
    const { rerender } = render(<LockoutNotice lockout={{ seconds: 30, rateLimit: true }} t={t} />)
    const said = () => screen.getByRole('alert').textContent
    expect(said()).toBe('Too many attempts. Try again in 30s')
    for (const s of [29, 25, 11]) {
      act(() => rerender(<LockoutNotice lockout={{ seconds: s, rateLimit: true }} t={t} />))
      expect(said(), `at ${s}`).toBe('Too many attempts. Try again in 30s')
    }
    act(() => rerender(<LockoutNotice lockout={{ seconds: 10, rateLimit: true }} t={t} />))
    expect(said()).toBe('Too many attempts. Try again in 10s')
    act(() => rerender(<LockoutNotice lockout={{ seconds: 9, rateLimit: true }} t={t} />))
    expect(said()).toBe('Too many attempts. Try again in 10s')
    // The visible text is hidden from assistive technology: it would otherwise be read every second.
    expect(screen.getByText('Too many attempts. Try again in 9s').closest('[aria-hidden="true"]')).not.toBeNull()
  })
})

describe('the code steps', () => {
  const ctx = { identifier: 'ada@example.com', data: { code: { requestId: 'r1' } } }

  it('reports a full code, and a short one is refused on the step', () => {
    show(<CodeStep {...stepProps({ ctx })} />)
    expect(screen.getByRole('heading').textContent).toBe('Verify your email')
    type('6-digit verification code', '123456')
    expect(last()).toEqual({ type: 'submit', value: { code: '123456' } })
    reports.length = 0
    type('6-digit verification code', '12')
    click('Verify and continue')
    expect(screen.getByRole('alert').textContent).toBe('Enter the verification code')
    expect(reports).toHaveLength(0)
  })

  it('counts down before Resend, then reports it', () => {
    const { rerender } = show(<CodeStep {...stepProps({ ctx, status: { resend: 21 } })} />)
    expect(screen.getByText('Resend code in 21s')).toBeTruthy()
    rerender(<MemoryRouter><CodeStep {...stepProps({ ctx })} /></MemoryRouter>)
    click(/Resend/)
    expect(last()).toEqual({ type: 'resend' })
  })

  it('rolls the emailed-link button to "Sending link…" only after it is pressed', async () => {
    vi.spyOn(apiHelpers, 'fetchMagicLinkEnabled').mockResolvedValue(true)
    const { rerender } = show(<CodeStep {...stepProps({ ctx })} />)
    const button = await screen.findByRole('button', { name: 'Email me a sign-in link' })
    // A code being checked is not a link being sent.
    rerender(<MemoryRouter><CodeStep {...stepProps({ ctx, status: { pending: true } })} /></MemoryRouter>)
    expect(screen.queryByText('Sending link…')).toBeNull()
    rerender(<MemoryRouter><CodeStep {...stepProps({ ctx })} /></MemoryRouter>)
    fireEvent.click(button)
    expect(last()).toEqual({ type: 'submit', value: { via: 'magic-link' } })
    rerender(<MemoryRouter><CodeStep {...stepProps({ ctx, status: { pending: true } })} /></MemoryRouter>)
    const shown = [...document.querySelectorAll('button span:not([aria-hidden])')].map((n) => n.textContent?.trim())
    expect(shown).toContain('Sending link…')
  })

  it('words an SMS code for a phone number', () => {
    show(<CodeStep {...stepProps({ ctx: { identifier: '+14155550123', data: {} } })} />)
    expect(screen.getByRole('heading').textContent).toBe('Verify your phone')
  })
})

describe('the sign-up steps', () => {
  it('checks the password before it asks for the code', () => {
    show(<SignUpPasswordStep {...stepProps()} />)
    type('New password', 'short')
    click('Create account')
    expect(screen.getByRole('alert').textContent).toBe('Password must be at least 8 characters')
    type('New password', 'long enough 1')
    type('Confirm password', 'different')
    click('Create account')
    expect(screen.getByRole('alert').textContent).toBe("Passwords don't match")
    type('Confirm password', 'long enough 1')
    type('Full name (optional)', ' Ada ')
    click('Create account')
    expect(last()).toEqual({ type: 'submit', value: { name: 'Ada', password: 'long enough 1' } })
  })

  it('asks for a name once, and only for an account the code just created', () => {
    const { container, rerender } = show(<NameStep {...stepProps()} />)
    expect(container.textContent).toBe('')
    const ctx = { data: { newAccount: { accessToken: 'a', refreshToken: 'r' } } }
    rerender(<MemoryRouter><NameStep {...stepProps({ ctx })} /></MemoryRouter>)
    click('Continue')
    expect(screen.getByRole('alert').textContent).toBe('Enter your name')
    type('Your name', 'Ada Lovelace')
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { name: 'Ada Lovelace' } })
  })
})

describe('change password', () => {
  it('names the reason, checks the two fields match and reports the new password', () => {
    show(<ChangePasswordStep {...stepProps({ ctx: { data: { passwordChange: { afterBreach: true } } } })} />)
    expect(screen.getByRole('heading').textContent).toBe('Choose a new password')
    type('New password', 'a new secret 9')
    type('Confirm password', 'oops')
    click('Set password and continue')
    expect(screen.getByRole('alert').textContent).toBe("Passwords don't match")
    type('Confirm password', 'a new secret 9')
    click('Set password and continue')
    expect(last()).toEqual({ type: 'submit', value: { newPassword: 'a new secret 9' } })
  })

  it('says it is a first password when it is not a breach', () => {
    show(<ChangePasswordStep {...stepProps()} />)
    expect(screen.getByRole('heading').textContent).toBe('Choose your own password')
  })
})

describe('the other methods', () => {
  it('passkey: waits, then offers to try again', () => {
    const { rerender } = show(<PasskeyStep {...stepProps({ status: { pending: true } })} />)
    expect(screen.getByText('Waiting for your passkey…')).toBeTruthy()
    rerender(<MemoryRouter><PasskeyStep {...stepProps()} /></MemoryRouter>)
    click('Try again')
    expect(last()).toEqual({ type: 'resend' })
  })

  it('directory: both fields are needed', () => {
    show(<LdapStep {...stepProps()} />)
    click('Sign in')
    expect(screen.getByRole('alert').textContent).toBe('Enter your username')
    type('Username', 'ada')
    type('Password', 'pw')
    click('Sign in')
    expect(last()).toEqual({ type: 'submit', value: { login: 'ada', password: 'pw' } })
  })

  it('SSO: the organization is lower-cased, and the choice offers what the address allows', () => {
    const { unmount } = show(<SsoOrganizationStep {...stepProps()} />)
    type('Organization identifier', ' Acme-Corp ')
    click('Continue with SSO')
    expect(last()).toEqual({ type: 'submit', value: { slug: 'acme-corp' } })
    unmount()
    const identify = { status: 'sso' as const, sso: { org_slug: 'acme', org_name: 'Acme', required: false }, methods: ['sso', 'password', 'passkey', 'email_otp'], otp_channels: [], default_channel: 'email' }
    show(<SsoChoiceStep {...stepProps({ ctx: { identifier: 'ada@acme.example', data: { identify } } })} />)
    expect(screen.getByText('ada@acme.example belongs to Acme.')).toBeTruthy()
    click('Use my password')
    expect(last()).toEqual({ type: 'submit', value: { via: 'password' } })
    click('Email me a code')
    expect(last()).toEqual({ type: 'submit', value: { via: 'code' } })
  })

  it('the waiting step shows its envelope tile: five pieces, hidden from assistive technology', () => {
    show(<MagicLinkSentStep {...stepProps()} />)
    const tile = screen.getByTestId('mail-tile')
    expect(tile.getAttribute('aria-hidden')).toBe('true')
    expect(tile.querySelectorAll('[data-piece]').length).toBe(5)
    expect(tile.className).toContain('--lx-accent-soft')
  })

  it('the waiting step offers a code only while it still knows the address', () => {
    const { rerender } = show(<MagicLinkSentStep {...stepProps()} />)
    expect(screen.getByText('Check your email for a sign-in link.')).toBeTruthy()
    click('Use a code instead')
    expect(last()).toEqual({ type: 'submit', value: { via: 'code' } })
    rerender(<MemoryRouter><MagicLinkSentStep {...stepProps({ ctx: { identifier: undefined } })} /></MemoryRouter>)
    expect(screen.queryByRole('button')).toBeNull()
  })
})

describe('mfa', () => {
  it('challenge: a 6-digit code, the backup code and the passkey as other ways', () => {
    show(<MfaChallengeStep {...stepProps({ ctx: { data: { mfa: { methods: ['totp', 'backup', 'passkey'] } } } })} />)
    expect(screen.getByRole('heading').textContent).toBe('2-step verification')
    type('6-digit verification code', '654321')
    expect(last()).toEqual({ type: 'submit', value: { code: '654321' } })
    click('Use backup code')
    expect(last()).toEqual({ type: 'submit', value: { via: 'backup' } })
    click('Use passkey instead')
    expect(last()).toEqual({ type: 'submit', value: { via: 'passkey' } })
  })

  it('backup code: reports it trimmed', () => {
    show(<MfaBackupStep {...stepProps({ ctx: { data: { mfa: { methods: ['totp'] } } } })} />)
    type('Backup code', '  abcd-1234 ')
    click('Verify')
    expect(last()).toEqual({ type: 'submit', value: { code: 'abcd-1234' } })
    click('Use authenticator app')
    expect(last()).toEqual({ type: 'submit', value: { via: 'totp' } })
  })

  it('enrolment: picks a factor, shows the QR code and key, then the backup codes', () => {
    const enroll = (view: 'pick' | 'totp' | 'backup') => stepProps({
      ctx: { data: { enroll: { factors: ['totp', 'webauthn'], view, qr: 'data:image/png;base64,AAAA', secret: 'KEY123', backupCodes: ['one', 'two'] } } },
    })
    const { rerender } = show(<MfaEnrollStep {...enroll('pick')} />)
    click('Authenticator app')
    expect(last()).toEqual({ type: 'submit', value: { action: 'totp' } })
    click('Passkey')
    expect(last()).toEqual({ type: 'submit', value: { action: 'passkey' } })

    rerender(<MemoryRouter><MfaEnrollStep {...enroll('totp')} /></MemoryRouter>)
    expect(screen.getByAltText('Scan this QR code with your authenticator app')).toBeTruthy()
    expect(screen.getByText('KEY123')).toBeTruthy()
    type('6-digit verification code', '111222')
    expect(last()).toEqual({ type: 'submit', value: { action: 'enable', code: '111222' } })
    click('Go back')
    expect(last()).toEqual({ type: 'submit', value: { action: 'pick' } })

    rerender(<MemoryRouter><MfaEnrollStep {...enroll('backup')} /></MemoryRouter>)
    expect(screen.getByText('one')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Go back' })).toBeNull()
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { action: 'continue' } })
  })

  it('enrolment for an organization\'s SSO ends at the organization', () => {
    show(<MfaEnrollStep {...stepProps({ ctx: { data: { enroll: { factors: ['totp'], view: 'backup', backupCodes: ['x'], sso: { slug: 'acme' } } } } })} />)
    expect(screen.getByRole('button', { name: 'Continue to your organization' })).toBeTruthy()
  })
})

describe('finish/terms', () => {
  it('needs the box ticked, then reports the acceptance', () => {
    const ctx = { data: { terms: { notice_id: 'n', version: 1, title: 'Acme terms', body_url: 'https://acme.example/terms' } } }
    show(<TermsStep {...stepProps({ ctx })} />)
    expect(screen.getByRole('link', { name: 'Acme terms' }).getAttribute('href')).toBe('https://acme.example/terms')
    click('Continue')
    expect(screen.getByRole('alert').textContent).toBe('Tick the box to continue')
    expect(reports).toHaveLength(0)
    fireEvent.click(screen.getByRole('checkbox'))
    click('Continue')
    expect(last()).toEqual({ type: 'submit', value: { accepted: true } })
  })
})

describe('magic-link/verify', () => {
  it('shows a spinner, then why it could not sign the person in, or where to go', () => {
    const { rerender } = show(<MagicLinkVerifyStep {...stepProps()} />)
    expect(screen.getByText('Signing you in…')).toBeTruthy()
    rerender(<MemoryRouter><MagicLinkVerifyStep {...stepProps({ status: { error: 'This link has expired.' } })} /></MemoryRouter>)
    expect(screen.getByText('This link has expired.')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Back to sign in' })).toBeTruthy()
    rerender(<MemoryRouter><MagicLinkVerifyStep {...stepProps({ ctx: { data: { otherDevice: true } } })} /></MemoryRouter>)
    expect(screen.getByRole('heading').textContent).toBe('Go back to the device where you started to finish signing in.')
  })
})
