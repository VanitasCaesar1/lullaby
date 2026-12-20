/**
 * The few parts every hosted sign-in step shares: heading, back button, the one primary action with its pending
 * state, the error notice, a numeric code field, a password field with show/hide and a text link. They are composed
 * from the shadcn controls and the soft kit; the kit has no heading, OTP or password part of its own.
 */
import type { ReactNode } from 'react'
import { CardHeader } from '@/components/soft/soft-kit'
import { useEffect, useId, useRef, useState } from 'react'
import { ArrowLeft, Check, Eye, EyeOff, Lock } from 'lucide-react'
import { AnimatePresence, motion, useIsPresent } from 'motion/react'
import { useReducedMotion } from '@/lib/use-reduced-motion'
import { Button } from '@/components/shadcn/button'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/shadcn/input-group'
import { SoftField } from '@/components/soft/soft-kit'
import { useClientBranding } from '@/lib/branding'
import { getOAuthParams } from '@/lib/oauth'
import { safeUrl } from '@/lib/safeUrl'
import { cn } from '@/lib/utils'
import { tr } from '@/lib/i18n'

/** The step's heading and its one quiet line: the hosted card's `CardHeader`. */
export function StepHeader({ title, children, className }: { title: ReactNode; children?: ReactNode; className?: string }) {
  return <CardHeader title={title} subtitle={children} className={className} />
}

/** The ghost "Back" above a step's heading. */
export function BackButton({
  onClick, children, label,
}: { onClick: () => void; children?: ReactNode; label?: string }) {
  return (
    <div className="mb-3">
      <Button type="button" variant="ghost" size="sm" className="-ml-2" onClick={onClick} aria-label={label ?? tr('parts.go_back', "Go back")}>
        <ArrowLeft aria-hidden /> {children ?? tr('parts.back', "Back")}
      </Button>
    </div>
  )
}

/**
 * The step's primary action: full width, one line; while it works it is `Button loading` with its "…ing" label. The
 * label rolls: the old one leaves upwards as the new one rises in.
 */
export function SubmitButton({
  pending = false, busy, disabled = false, type = 'submit', onClick, id, children,
}: {
  id?: string
  pending?: boolean
  /** The label while pending, for example "Continuing…". */
  busy?: string
  disabled?: boolean
  type?: 'submit' | 'button'
  onClick?: () => void
  children: ReactNode
}) {
  return (
    <Button id={id} type={type} className="relative w-full overflow-hidden" loading={pending} disabled={disabled} onClick={onClick}>
      <AnimatePresence mode="popLayout" initial={false}>
        <RollingLabel key={pending ? 'busy' : 'idle'}>{pending ? busy ?? tr('parts.working', "Working…") : children}</RollingLabel>
      </AnimatePresence>
    </Button>
  )
}

const ROLL = { duration: 0.25, ease: [0.16, 1, 0.3, 1] } as const

/** One label of a rolling button. On its way out it is hidden from assistive technology, so the name stays one label. */
export function RollingLabel({ children }: { children: ReactNode }) {
  const present = useIsPresent()
  return (
    <motion.span
      aria-hidden={present ? undefined : true}
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      exit={{ opacity: 0, y: -12 }}
      transition={ROLL}
      className="inline-flex items-center"
    >
      {children}
    </motion.span>
  )
}


/** Blue text link, the quiet second action under a primary. */
export function TextLink({ href, children, external = false, className }: {
  href: string
  children: ReactNode
  external?: boolean
  className?: string
}) {
  return (
    <a
      href={href}
      {...(external ? { target: '_blank', rel: 'noopener' } : {})}
      className={cn('rounded-full text-body font-semibold text-[var(--lx-accent-fg)] outline-none hover:underline', className)}
    >
      {children}
    </a>
  )
}

/**
 * A notice the person must read before they accept it (the terms), opened in a new tab: its address from the server
 * passes `safeUrl`, else the title shows without a link.
 */
export function NoticeLink({ href, children }: { href: string; children: ReactNode }) {
  const safe = safeUrl(href)
  if (!safe) return <span className="block text-body font-semibold text-[var(--lx-fg)]">{children}</span>
  return <TextLink href={safe} external className="block">{children}</TextLink>
}

/** A text-sized link for the legal line: 13px, still blue. */
export function LegalLink({ href, children }: { href: string; children: ReactNode }) {
  const safe = safeUrl(href)
  if (!safe) return <span>{children}</span>
  return (
    <a href={safe} target="_blank" rel="noopener" className="font-medium text-[var(--lx-accent-fg)] hover:underline">
      {children}
    </a>
  )
}

/**
 * The "By continuing, you agree to…" caption under a step: the signing-in app's own terms and privacy policy, from
 * its branding. An app with neither shows nothing.
 */
export function LegalLine({ lead, className }: { lead: string; className?: string }) {
  const branding = useClientBranding(getOAuthParams().clientId)
  const terms = safeUrl(branding?.termsUrl)
  const privacy = safeUrl(branding?.privacyUrl)
  if (!terms && !privacy) return null
  return (
    <p data-lx-part="legal" className={cn('m-0 text-center text-label leading-5 text-pretty text-[var(--lx-fg-muted)]', className)}>
      {lead}{' '}
      {terms ? <LegalLink href={terms}>{tr('parts.terms', "Terms")}</LegalLink> : null}
      {terms && privacy ? <> {tr('parts.and', "and")} </> : null}
      {privacy ? <LegalLink href={privacy}>{tr('parts.privacy_policy', "Privacy policy")}</LegalLink> : null}
    </p>
  )
}

/** A hairline between the primary and the other ways in: the `divider` and `alt-methods` parts. */
export function OtherWays({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('mt-6 flex flex-col gap-4', className)}>
      <hr data-lx-part="divider" className="m-0 h-px border-0 bg-[var(--lx-border)]" />
      <div data-lx-part="alt-methods" className="flex flex-col gap-2">
        {children}
      </div>
    </div>
  )
}

/**
 * A notice about the safety of this sign-in (another account is signed out, the account is locked, what an app may
 * do): the `security` part. It is always rendered when there is one; an operator's CSS may restyle it but never hide
 * it (the server refuses `display`, `visibility`, `opacity` and the rest on it).
 */
export function SecurityNotice({ children, className }: { children: ReactNode; className?: string }) {
  return <div data-lx-part="security" className={className}>{children}</div>
}

/** How long a refused code shakes (or flashes), in ms. Matches `--sf-otp-shake` in signin-frame.css. */
const OTP_REFUSAL_MS = 400

/**
 * The one real input behind the cells. It owns the keyboard, paste, SMS autofill and the accessible name; the cells
 * only draw what it holds. Adapted from Pin UI's Egg OTP (https://www.pinui.xyz, MIT licence).
 * `SoftField` hands it `aria-describedby` and `aria-invalid`, so it is a component of its own.
 */
function OtpControl({
  id, value, onChange, onComplete, length, autoFocus, refused, ...aria
}: {
  id: string
  value: string
  onChange: (next: string) => void
  onComplete?: (code: string) => void
  length: number
  autoFocus: boolean
  refused: boolean
  'aria-describedby'?: string
  'aria-invalid'?: boolean
}) {
  const [focused, setFocused] = useState(false)
  // The hosted frame's MotionConfig covers its pages; the account page has none, so ask here too.
  const reduced = useReducedMotion()
  const active = Math.min(value.length, length - 1)
  const take = (raw: string) => {
    const digits = raw.replace(/\D/g, '').slice(0, length)
    onChange(digits)
    if (digits.length === length) onComplete?.(digits)
    return digits
  }
  return (
    <div data-otp-refused={refused ? '' : undefined} className="sf__otp">
      <div aria-hidden className="sf__otp-row">
        {Array.from({ length }, (_, i) => {
          const digit = value[i]
          return (
            <span
              key={i}
              className="sf__otp-cell"
              data-filled={digit ? '' : undefined}
              data-active={focused && i === active ? '' : undefined}
            >
              {digit ? (
                <motion.span
                  key={`${i}${digit}`}
                  className="tabular-nums"
                  initial={reduced ? { opacity: 0 } : { opacity: 0, y: 8, scale: 0.9 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  transition={{ type: 'spring', stiffness: 520, damping: 32 }}
                >
                  {digit}
                </motion.span>
              ) : focused && i === active ? <span className="sf__otp-caret" /> : null}
            </span>
          )
        })}
      </div>
      <input
        id={id}
        name="code"
        value={value}
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={length}
        autoFocus={autoFocus}
        spellCheck={false}
        className="sf__otp-input"
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onChange={(e) => { take(e.target.value) }}
        onPaste={(e) => {
          // A pasted "123 456" must land whole even though maxLength would cut the raw text.
          const digits = e.clipboardData.getData('text').replace(/\D/g, '')
          if (!digits) return
          e.preventDefault()
          take(digits)
        }}
        {...aria}
      />
    </div>
  )
}

/**
 * The verification code: one numeric field (paste works, non-digits are dropped) drawn as one cell per digit.
 * `onComplete` runs once the value reaches `length` digits. `refusals` is the step's count of refused tries
 * (`status.failures`) and `network` says the last one was a dropped connection, not a refused code: that one is
 * counted but doesn't shake, as the step keeps the digits. Each refusal shakes the cells for 400ms (a danger flash of their border where motion is
 * reduced or off). Clearing the value stays with the step (`useClearOnRefusal`).
 */
export function OtpField({
  value, onChange, onComplete, label, length = 6, autoFocus = true, id, error, refusals, network,
}: {
  value: string
  onChange: (next: string) => void
  onComplete?: (code: string) => void
  label?: string
  length?: number
  autoFocus?: boolean
  id?: string
  error?: ReactNode
  refusals?: number
  network?: boolean
}) {
  const auto = useId()
  const fieldId = id ?? auto
  const [refused, setRefused] = useState(false)
  const seen = useRef(refusals)
  useEffect(() => {
    if (refusals === undefined || refusals === seen.current) return
    seen.current = refusals
    if (network) {
      setRefused(false) // a dropped connection right after a refusal must not leave the danger state on
      return
    }
    setRefused(true)
    const timer = setTimeout(() => setRefused(false), OTP_REFUSAL_MS)
    return () => clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `network` belongs to the refusal that just arrived
  }, [refusals])
  return (
    <SoftField label={label ?? tr('parts.code_label', "6-digit verification code")} htmlFor={fieldId} error={error}>
      <OtpControl
        id={fieldId}
        value={value}
        onChange={onChange}
        onComplete={onComplete}
        length={length}
        autoFocus={autoFocus}
        refused={refused}
      />
    </SoftField>
  )
}

/** A password input with a lock at its start and a show/hide button at its end; the eye turns as it swaps. */
export function PasswordField({
  label, value, onChange, autoComplete, placeholder, autoFocus, name, id, help,
}: {
  label: string
  value: string
  onChange: (next: string) => void
  autoComplete: string
  placeholder?: string
  autoFocus?: boolean
  name?: string
  id?: string
  help?: ReactNode
}) {
  const auto = useId()
  const fieldId = id ?? auto
  const [shown, setShown] = useState(false)
  return (
    <SoftField label={label} htmlFor={fieldId} help={help}>
      <InputGroup>
        <InputGroupAddon align="inline-start" className="sf__field-icon">
          <Lock aria-hidden />
        </InputGroupAddon>
        <InputGroupInput
          id={fieldId}
          name={name}
          type={shown ? 'text' : 'password'}
          placeholder={placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          autoFocus={autoFocus}
        />
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-sm"
            aria-label={shown ? tr('parts.hide_password', "Hide password") : tr('parts.show_password', "Show password")}
            aria-pressed={shown}
            onClick={() => setShown((s) => !s)}
          >
            <AnimatePresence mode="popLayout" initial={false}>
              <motion.span
                key={shown ? 'off' : 'on'}
                initial={{ opacity: 0, scale: 0.6, rotate: -20 }}
                animate={{ opacity: 1, scale: 1, rotate: 0 }}
                exit={{ opacity: 0, scale: 0.6, rotate: 20 }}
                transition={{ duration: 0.2 }}
                className="grid"
              >
                {shown ? <EyeOff aria-hidden /> : <Eye aria-hidden />}
              </motion.span>
            </AnimatePresence>
          </InputGroupButton>
        </InputGroupAddon>
      </InputGroup>
    </SoftField>
  )
}


/** The round icon (or app logo) that opens a status, consent or device page. */
export function IconBadge({ tone = 'info', children, className }: {
  tone?: 'info' | 'positive' | 'warning' | 'error'
  children: ReactNode
  className?: string
}) {
  const t = {
    info: 'bg-[var(--lx-info-soft)] text-[var(--lx-accent-fg)]',
    positive: 'bg-[var(--lx-success-soft)] text-[var(--lx-success-fg)]',
    warning: 'bg-[var(--lx-warning-soft)] text-[var(--lx-warning-fg)]',
    error: 'bg-[var(--lx-danger-soft)] text-[var(--lx-danger-fg)]',
  }[tone]
  return (
    <div aria-hidden className={cn('mx-auto mb-4 flex size-16 items-center justify-center rounded-full [&_svg]:size-7', t, className)}>
      {children}
    </div>
  )
}

/** What an app asks for, one tick per line, on a recessed tray. */
export function ScopeList({ scopes, describe }: { scopes: string[]; describe: Record<string, string> }) {
  return (
    <ul data-lx-part="security" className="m-0 flex list-none flex-col rounded-5 bg-[var(--lx-bg-subtle)] px-4 py-1 [&>li+li]:border-t [&>li+li]:border-[var(--lx-border)]">
      {scopes.map((scope) => (
        <li key={scope} className="flex items-center gap-3 py-3 text-body leading-5 text-[var(--lx-fg)]">
          <span aria-hidden className="grid size-5 shrink-0 place-items-center rounded-full bg-[var(--lx-success-soft)] text-[var(--lx-success-fg)]">
            <Check className="size-3" strokeWidth={3} />
          </span>
          {describe[scope] || scope}
        </li>
      ))}
    </ul>
  )
}
