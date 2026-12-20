/**
 * `identify/identifier`: the first step. The address or phone number, the other ways in (SSO, directory, sign-up), and
 * passkey autofill while the field shows. What the answer allows is the flow's to route; this step validates what was
 * typed, reports it, and shows its refusal.
 */
import { useEffect, useRef, useState } from 'react'
import { AtSign, Building2, Mail, Server, Smartphone } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/shadcn/input-group'
import { Notice, SoftField } from '@/components/soft/soft-kit'
import { LegalLine, OtherWays, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { apiPost } from '@/lib/api-helpers'
import { useClientBranding } from '@/lib/branding'
import { cleanIdentifier, suggestIdentifier } from '@/lib/identifier-hint'
import { isOAuthFlow } from '@/lib/oauth'
import { identifierCopy, normalizePhone } from '@/lib/sign-in-options'
import { startConditionalMediation } from '@/lib/webauthn'
import { Captcha, StepBody, useStepText } from './shared'

export function IdentifyStep({ ctx, report, status, captcha, config, direction }: StepProps) {
  const t = useStepText(ctx)
  const appName = useClientBranding(ctx.oauth.clientId)?.name ?? ''
  const [identifier, setIdentifier] = useState(ctx.identifier ?? '')
  /** "Did you mean ...?" under the identifier: offered, never applied on its own (lib/identifier-hint.ts). */
  const [hint, setHint] = useState<string | null>(null)
  const [error, setError] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const abort = useRef<AbortController | undefined>(undefined)

  // Offered once typing pauses, not on blur: a line appearing as the field loses focus would move the Continue button
  // out from under a click that is already on its way.
  useEffect(() => {
    setHint(null)
    const timer = window.setTimeout(() => setHint(suggestIdentifier(identifier)), 700)
    return () => window.clearTimeout(timer)
  }, [identifier])

  // Passkey autofill runs only while this step shows: started when it mounts, aborted when it goes.
  useEffect(() => {
    const controller = new AbortController()
    abort.current = controller
    void startConditionalMediation(apiPost, async (sessionId, credential) => {
      report({ type: 'submit', value: { passkey: { sessionId, credential } } })
    }, controller)
    return () => {
      controller.abort()
      if (abort.current === controller) abort.current = undefined
    }
    // `report` is stable.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const copy = identifierCopy(config.identifierType)
  // `screen_hint=sign-up`: the same identifier step, offered as sign-up (a new address leads into it). An app with
  // sign-up off gets sign-in.
  const signUpFirst = ctx.oauth.screenHint === 'sign-up' && config.showRegister
  const shown = error || status.error

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    let id = cleanIdentifier(identifier)
    if (!id) { setError(copy.empty); return }
    if (id !== identifier) setIdentifier(id)

    // A phone number carries its country code; nothing is guessed from bare digits.
    const looksLikePhone = /^\+?[\d\s\-().]+$/.test(id)
    if (config.identifierType === 'phone' || (config.identifierType === 'both' && looksLikePhone)) {
      const phone = normalizePhone(id)
      if (!phone) {
        setError(t('ul.enter_the_phone_number_with_its', "Enter the phone number with its country code, like +1 415 555 0123"))
        return
      }
      id = phone
      setIdentifier(id)
    } else if (!id.includes('@') || !id.includes('.') || /[\s,]/.test(id)) {
      const suggestion = suggestIdentifier(id)
      setHint(suggestion)
      setError(suggestion
        ? t('ul.check_the_address', "Check the address")
        : config.identifierType === 'email' ? t('ul.enter_a_valid_email', "Enter a valid email address") : t('ul.enter_a_valid_email_or_phone', "Enter a valid email address or phone number"))
      return
    }
    setHint(null)
    setError('')
    abort.current?.abort()
    report({ type: 'submit', value: { identifier: id } })
  }

  return (
    <StepBody direction={direction}>
      <StepHeader title={signUpFirst ? t('sign_up.title', 'Create your account') : t('sign_in.title', 'Sign in')}>
        {isOAuthFlow(ctx.oauth) && appName ? t('sign_in.subtitle_app', 'to continue to {app}') : t('sign_in.subtitle', '') || null}
      </StepHeader>

      <div aria-live="polite">{status.notice ? <Notice tone="info" className="mb-5">{status.notice}</Notice> : null}</div>

      <form onSubmit={submit} className="flex flex-col gap-5">
        <SoftField label={copy.label} htmlFor="identifier">
          <InputGroup>
            <InputGroupAddon align="inline-start" className="sf__field-icon">
              {config.identifierType === 'email' ? <Mail aria-hidden /> : config.identifierType === 'phone' ? <Smartphone aria-hidden /> : <AtSign aria-hidden />}
            </InputGroupAddon>
            <InputGroupInput
              id="identifier"
              name="identifier"
              ref={input}
              type={config.identifierType === 'email' ? 'email' : config.identifierType === 'phone' ? 'tel' : 'text'}
              placeholder={copy.placeholder}
              value={identifier}
              onChange={(e) => setIdentifier(e.target.value)}
              autoComplete="username webauthn"
              aria-describedby={hint ? 'identifier-hint' : undefined}
              autoFocus
            />
          </InputGroup>
          {hint ? (
            <p id="identifier-hint" className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]" aria-live="polite">
              {t('ul.did_you_mean', "Did you mean")}{' '}
              <Button
                type="button"
                variant="link"
                className="h-auto p-0 align-baseline text-body-sm"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => {
                  setIdentifier(hint)
                  setHint(null)
                  setError('')
                  input.current?.focus()
                }}
              >
                {hint}
              </Button>
              ?
            </p>
          ) : null}
        </SoftField>

        <Captcha captcha={captcha} />

        <ErrorMessage error={shown} />

        <SubmitButton pending={status.pending} busy={t('ul.continuing', "Continuing…")}>{t('sign_in.submit', 'Continue')}</SubmitButton>
      </form>

      {/* SSO / LDAP / Register */}
      {(config.showSSO || config.showLDAP || (config.showRegister && !signUpFirst)) && (
        <OtherWays>
          {config.showSSO && (
            <Button type="button" variant="outline" className="w-full" onClick={() => report({ type: 'submit', value: { choose: 'sso' } })}>
              <Building2 aria-hidden /> {t('ul.sign_in_with_sso', "Sign in with SSO")}
            </Button>
          )}
          {config.showLDAP && (
            <Button type="button" variant="outline" className="w-full" onClick={() => report({ type: 'submit', value: { choose: 'ldap' } })}>
              <Server aria-hidden /> {t('ul.sign_in_with_your_directory', "Sign in with your directory")}
            </Button>
          )}
          {config.showRegister && !signUpFirst && (
            <p className="m-0 pt-2 text-center text-body-sm text-[var(--lx-fg-muted)]">
              {t('ul.no_account_yet', "No account yet?")}{' '}
              {/* A new email entered above leads to the code-first sign-up; this only puts the person there. */}
              <Button
                type="button"
                variant="link"
                className="h-auto p-0 align-baseline text-body-sm"
                onClick={() => document.getElementById('identifier')?.focus()}
              >
                {t('sign_in.create_account', 'Create account')}
              </Button>
            </p>
          )}
        </OtherWays>
      )}

      <LegalLine lead={t('ul.by_continuing_you_agree_to_the', "By continuing, you agree to the")} className="mt-6" />
    </StepBody>
  )
}
