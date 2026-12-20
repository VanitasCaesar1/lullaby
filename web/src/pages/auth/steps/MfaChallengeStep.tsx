/** `mfa/challenge`: the 6-digit code from the authenticator app, with the backup code and the passkey as other ways. */
import { useState } from 'react'
import { KeyRound } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { BackButton, OtherWays, OtpField, StepHeader, SubmitButton, TextLink } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { StepBody, useClearOnRefusal, useStepText } from './shared'

export function MfaChallengeStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const methods = ctx.data.mfa?.methods ?? ['totp']
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  useClearOnRefusal(status, () => setCode(''))

  const verify = (value: string) => {
    if (value.length < 6) { setError(t('ul.enter_the_6_digit_code', "Enter the 6-digit code")); return }
    setError('')
    report({ type: 'submit', value: { code: value } })
  }

  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={t('mfa.title', '2-step verification')}>{t('mfa.subtitle', 'Enter the 6-digit code from your authenticator app')}</StepHeader>

      <form onSubmit={(e) => { e.preventDefault(); verify(code) }} className="flex flex-col gap-5">
        <OtpField
          value={code}
          refusals={status.failures} network={status.network}
          onChange={(val) => { setCode(val); setError('') }}
          onComplete={(val) => { setCode(val); verify(val) }}
        />

        <ErrorMessage error={error || status.error} />

        <SubmitButton pending={status.pending} busy={t('ul.verifying', "Verifying…")} disabled={code.length < 6}>{t('ul.verify', "Verify")}</SubmitButton>
      </form>

      <p className="m-0 mt-4 text-center text-label leading-5 text-[var(--lx-fg-muted)]">
        {t('ul.lost_your_authenticator_app', "Lost your authenticator app?")}{' '}
        <TextLink href="/recover" className="text-label font-medium underline underline-offset-2">{t('ul.recover_your_account', "Recover your account")}</TextLink>
      </p>

      {(methods.includes('backup') || methods.includes('passkey')) && (
        <OtherWays>
          {methods.includes('backup') && (
            <Button type="button" variant="ghost" className="w-full" onClick={() => { setCode(''); setError(''); report({ type: 'submit', value: { via: 'backup' } }) }}>
              {t('ul.use_backup_code', "Use backup code")}
            </Button>
          )}
          {methods.includes('passkey') && (
            <Button type="button" variant="ghost" className="w-full" onClick={() => report({ type: 'submit', value: { via: 'passkey' } })}>
              <KeyRound aria-hidden /> {t('ul.use_passkey_instead', "Use passkey instead")}
            </Button>
          )}
        </OtherWays>
      )}
    </StepBody>
  )
}
