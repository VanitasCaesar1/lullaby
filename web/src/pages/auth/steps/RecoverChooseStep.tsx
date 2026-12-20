/**
 * `recovery/choose`: the ways back into an account (a text, an email, a backup code). Choosing one reports it; the flow
 * sends the code, and comes back here for a second, different way when the account needs two. The row picked snaps
 * together (pages/auth/snap-choice.tsx) while the call runs.
 */
import { useState } from 'react'
import { KeyRound, Mail, MessageSquare } from 'lucide-react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { BackButton, StepHeader } from '@/pages/auth/signin-parts'
import { SnapRow } from '@/pages/auth/snap-choice'
import type { StepProps } from '@/flows/types'
import { tr } from '@/lib/i18n'
import { Captcha, StepBody } from './shared'

type Rung = 'phone_code' | 'email_code' | 'backup_code'

/** The ways back in, in the page's language. */
export function recoverWays(): { rung: Rung; label: string; hint: string; icon: typeof Mail }[] {
  return [
    { rung: 'phone_code', label: tr('recover.way_phone', "Text a code to my phone"), hint: tr('recover.way_phone_hint', "The phone number on your account"), icon: MessageSquare },
    { rung: 'email_code', label: tr('recover.way_email', "Email a code to me"), hint: tr('recover.way_email_hint', "The email address on your account"), icon: Mail },
    { rung: 'backup_code', label: tr('ul.use_a_backup_code', "Use a backup code"), hint: tr('recover.way_backup_hint', "One of the codes you saved when you set up your authenticator app"), icon: KeyRound },
  ]
}

export function RecoverChooseStep({ ctx, report, status, captcha, direction }: StepProps) {
  const proven = ctx.data.recovery?.proven ?? []
  // Picking goes on at once: the row stays snapped while the call runs, and lets go when it is refused.
  const [picked, setPicked] = useState<Rung | null>(null)
  return (
    <StepBody direction={direction}>
      <BackButton onClick={() => report({ type: 'back' })} />
      <StepHeader title={proven.length === 0 ? tr('recover.choose_title', "How can we check it's you?") : tr('recover.one_more', "One more way")}>
        {proven.length === 0
          ? tr('recover.choose_body', "Pick a way that still works for you.")
          : tr('recover.one_more_body', "Your account has an authenticator app or a passkey, so we need a second, different way.")}
      </StepHeader>
      <div className="flex flex-col gap-3">
        {recoverWays().filter((w) => !proven.includes(w.rung)).map(({ rung, label, hint, icon: Icon }) => (
          <SnapRow
            key={rung}
            icon={<Icon size={20} />}
            label={label}
            hint={hint}
            picked={status.pending && picked === rung}
            data-lx-state={status.pending ? 'disabled' : undefined}
            disabled={status.pending}
            onClick={() => { setPicked(rung); report({ type: 'submit', value: { value: rung } }) }}
          />
        ))}
      </div>
      {captcha.config && <div className="mt-4"><Captcha captcha={captcha} /></div>}
      <ErrorMessage error={status.error} className="mt-4" />
      <p className="m-0 mt-6 text-label leading-5 text-[var(--lx-fg-muted)]">
        {tr('recover.none_work', "None of these work? A phone or email added in the last 7 days doesn't count. Contact support from the app you use.")}
      </p>
    </StepBody>
  )
}
