/**
 * `sign-in/email-code`, `sign-in/sms-code` and `sign-up/email-code`: the verification code, with "Resend", the
 * emailed sign-in link and the other ways in. The step's `enter` sent the code; submitting the code is the flow's.
 */
import { useEffect, useState } from 'react'
import { Fingerprint, Lock } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { AnimatePresence } from 'motion/react'
import { Spinner } from '@/components/shadcn/spinner'
import { BackButton, OtherWays, OtpField, RollingLabel, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { identifierOf, isEmailId } from '@/lib/identifier'
import type { StepProps } from '@/flows/types'
import { fetchMagicLinkEnabled } from '@/lib/api-helpers'
import { tr } from '@/lib/i18n'
import { Captcha, StepBody, useClearOnRefusal, useStepText } from './shared'

export function CodeStep({ ctx, report, status, captcha, direction }: StepProps) {
  const t = useStepText(ctx)
  const id = identifierOf(ctx)
  const isEmail = isEmailId(id)
  const identify = ctx.data.identify
  const signingUp = !!ctx.data.code?.signupToken
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  // Emailed sign-in link: offered only when the public sign-in experience turns it on for email.
  const [magicLink, setMagicLink] = useState(false)
  useEffect(() => { void fetchMagicLinkEnabled().then(setMagicLink) }, [])
  // Which action is running: `status.pending` is set for every run of the step, so the link label needs its own flag.
  const [sendingLink, setSendingLink] = useState(false)
  useEffect(() => { if (!status.pending) setSendingLink(false) }, [status.pending])
  useClearOnRefusal(status, () => setCode(''))

  const verify = (value: string) => {
    if (value.length < 4) { setError(t('ul.enter_the_verification_code', "Enter the verification code")); return }
    setError('')
    report({ type: 'submit', value: { code: value } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader
        title={identify?.status === 'existing_user' && identify?.first_name
          ? t('ul.welcome_back_name', "Welcome back, {name}").replace('{name}', identify.first_name)
          : isEmail ? t('code.title_email', 'Verify your email') : t('code.title_phone', 'Verify your phone')}
      >
        {isEmail ? t('ul.we_sent_a_code_to', "We sent a code to") : t('ul.we_sent_a_code_by_sms_to', "We sent a code by SMS to")}{' '}
        <span className="font-medium text-[var(--lx-fg)]">{id}</span>
      </StepHeader>

      <form onSubmit={(e) => { e.preventDefault(); verify(code) }} className="flex flex-col gap-5">
        <OtpField
          value={code}
          refusals={status.failures} network={status.network}
          onChange={(val) => { setCode(val); setError('') }}
          // Auto-submit with the value directly: state would still hold the last digit's predecessor.
          onComplete={(val) => { setCode(val); verify(val) }}
        />

        <Captcha captcha={captcha} />

        <ErrorMessage error={error || status.error} />

        <SubmitButton pending={status.pending} busy={t('ul.verifying', "Verifying…")}>{t('ul.verify_and_continue', "Verify and continue")}</SubmitButton>
      </form>

      {/* Resend */}
      <div className="mt-4 text-center">
        {status.resend > 0 ? (
          <p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">{tr('ul.resend_in', "Resend code in {s}s", { s: status.resend })}</p>
        ) : (
          <Button type="button" variant="ghost" size="sm" disabled={status.pending} onClick={() => report({ type: 'resend' })}>
            {t('ul.didn_t_receive_the_code_resend', "Didn't receive the code? Resend")}
          </Button>
        )}
      </div>

      {isEmail && magicLink && !signingUp && (
        <div className="mt-1 text-center">
          <Button type="button" variant="ghost" size="sm" className="relative min-w-52 overflow-hidden" disabled={status.pending} onClick={() => { setSendingLink(true); report({ type: 'submit', value: { via: 'magic-link' } }) }}>
            <AnimatePresence mode="popLayout" initial={false}>
              <RollingLabel key={status.pending && sendingLink ? 'busy' : 'idle'}>
                {status.pending && sendingLink
                  ? <><Spinner aria-hidden /> {t('ul.sending_link', "Sending link…")}</>
                  : t('ul.email_me_a_sign_in_link', "Email me a sign-in link")}
              </RollingLabel>
            </AnimatePresence>
          </Button>
        </div>
      )}

      {/* Alternative methods */}
      {identify?.methods && identify.methods.length > 1 && (
        <OtherWays>
          <p className="m-0 text-label text-[var(--lx-fg-muted)]">{t('ul.other_sign_in_methods', "Other sign-in methods")}</p>
          {identify.password_set && (
            <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'password' } })}>
              <Lock aria-hidden /> {t('ul.use_password_instead', "Use password instead")}
            </Button>
          )}
          {identify.passkey_available && (
            <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'passkey' } })}>
              <Fingerprint aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
            </Button>
          )}
        </OtherWays>
      )}
    </StepBody>
  )
}
