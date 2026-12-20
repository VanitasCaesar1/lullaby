/**
 * `mfa/enroll`: forced enrolment (the policy is mandatory and the account has no factor yet). Three views of one step:
 * pick a factor, set up the authenticator app, and the backup codes. The view and what it shows are the flow's
 * (`ctx.data.enroll`); the step draws them and reports what the person chose.
 */
import { useState } from 'react'
import { Check, Copy, Fingerprint, Smartphone } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Button } from '@/components/shadcn/button'
import { Spinner } from '@/components/shadcn/spinner'
import { BackButton, OtpField, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import type { StepProps } from '@/flows/types'
import { StepBody, useClearOnRefusal, useStepText } from './shared'

export function MfaEnrollStep({ ctx, report, status, direction }: StepProps) {
  const t = useStepText(ctx)
  const enroll = ctx.data.enroll
  const view = enroll?.view ?? 'pick'
  const factors = enroll?.factors ?? []
  const sso = !!enroll?.sso
  const loading = status.pending
  const [code, setCode] = useState('')
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')
  useClearOnRefusal(status, () => setCode(''))

  const enable = (value: string) => {
    if (value.length < 6) { setError(t('ul.enter_the_6_digit_code', "Enter the 6-digit code")); return }
    setError('')
    report({ type: 'submit', value: { action: 'enable', code: value } })
  }

  const copyCodes = async () => {
    try {
      await navigator.clipboard.writeText((enroll?.backupCodes ?? []).join('\n'))
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch { /* clipboard blocked: the codes stay on screen */ }
  }

  return (
    <StepBody direction={direction}>
      {view !== 'backup' && (
        <BackButton
          onClick={() => {
            if (view === 'totp' && factors.length > 1) { setCode(''); setError(''); report({ type: 'submit', value: { action: 'pick' } }) }
            else report({ type: 'back' })
          }}
        />
      )}
      <StepHeader title={view === 'backup' ? t('ul.save_your_backup_codes', "Save your backup codes") : t('ul.set_up_2_step_verification', "Set up 2-step verification")}>
        {view === 'backup'
          ? t('ul.keep_them_somewhere_safe', "Keep them somewhere safe")
          : view === 'totp'
            ? t('ul.scan_the_qr_code', "Scan the QR code with your authenticator app, then enter the 6-digit code")
            : sso
              ? t('ul.sso_enrol_first', "Your organization signs you in with single sign-on. Add a passkey or an authenticator app first, so we can link your account to it")
              : t('ul.add_a_second_step', "Add a second step to finish signing in")}
      </StepHeader>

      {view === 'pick' && (
        <div className="flex flex-col gap-3">
          {factors.includes('totp') && (
            <Button type="button" className="w-full" disabled={loading} aria-busy={loading || undefined} onClick={() => report({ type: 'submit', value: { action: 'totp' } })}>
              {loading ? <Spinner aria-hidden /> : <Smartphone aria-hidden />} {t('ul.authenticator_app', "Authenticator app")}
            </Button>
          )}
          {factors.includes('webauthn') && (
            <Button type="button" variant="outline" className="w-full" disabled={loading} onClick={() => report({ type: 'submit', value: { action: 'passkey' } })}>
              <Fingerprint aria-hidden /> {enroll?.passkeyEnrolled ? t('ul.continue_with_passkey', "Continue with passkey") : t('ul.passkey', "Passkey")}
            </Button>
          )}

          <ErrorMessage error={status.error} />
        </div>
      )}

      {view === 'totp' && (
        <form onSubmit={(e) => { e.preventDefault(); enable(code) }} className="flex flex-col gap-5">
          {enroll?.qr && (
            // A QR code needs a light quiet zone to scan, in dark mode too: the one fixed light surface.
            <div className="flex justify-center rounded-3xl bg-[var(--lx-on-solid)] p-4">
              <img src={enroll.qr} alt={t('ul.scan_this_qr_code', "Scan this QR code with your authenticator app")} className="size-48" />
            </div>
          )}

          {enroll?.secret && (
            <div>
              <p className="m-0 mb-1.5 text-label text-[var(--lx-fg-muted)]">{t('ul.can_t_scan_enter_this_key', "Can't scan? Enter this key manually:")}</p>
              <div className="rounded-2xl bg-[var(--lx-bg-subtle)] p-3">
                <code className="break-all font-mono text-label text-[var(--lx-fg-muted)]">{enroll.secret}</code>
              </div>
            </div>
          )}

          <OtpField
            value={code}
            refusals={status.failures} network={status.network}
            onChange={(val) => { setCode(val); setError('') }}
            onComplete={(val) => { setCode(val); enable(val) }}
          />

          <ErrorMessage error={error || status.error} />

          <SubmitButton pending={loading} busy={t('ul.verifying', "Verifying…")} disabled={code.length < 6}>{t('ul.verify', "Verify")}</SubmitButton>
        </form>
      )}

      {view === 'backup' && (
        <div className="flex flex-col gap-5">
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {(enroll?.backupCodes ?? []).map((c, i) => (
              <div key={i} className="rounded-2xl bg-[var(--lx-bg-subtle)] px-3 py-2.5 text-center font-mono text-body-sm tracking-wider text-[var(--lx-fg)]">
                {c}
              </div>
            ))}
          </div>

          <p className="m-0 text-center text-body-sm text-[var(--lx-fg-muted)]">{t('ul.each_code_works_once_you_won', "Each code works once. You won't see them again.")}</p>

          <div className="flex flex-col gap-3">
            <SubmitButton type="button" pending={loading} busy={sso ? t('ul.opening', "Opening…") : t('ul.signing_in', "Signing in…")} onClick={() => report({ type: 'submit', value: { action: 'continue' } })}>
              {sso ? t('ul.continue_to_your_organization', "Continue to your organization") : t('ul.continue', "Continue")}
            </SubmitButton>
            <Button type="button" variant="outline" className="w-full" onClick={copyCodes}>
              {copied ? <><Check aria-hidden /> {t('ul.copied', "Copied")}</> : <><Copy aria-hidden /> {t('ul.copy_codes', "Copy codes")}</>}
            </Button>
          </div>

          <ErrorMessage error={status.error} />
        </div>
      )}
    </StepBody>
  )
}
