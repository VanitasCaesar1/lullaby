/**
 * `sign-in/magic-link-sent`: a sign-in link was emailed. A waiting step: it needs no secret, so it survives a refresh.
 * "Use a code instead" goes to the code step, which sends a fresh code; the link can be asked for again from there.
 */
// Adapted from Pin UI's Pixelkit Sign In (https://www.pinui.xyz, MIT licence).
import { motion } from 'motion/react'
import { Button } from '@/components/shadcn/button'
import { Notice } from '@/components/soft/soft-kit'
import type { StepProps } from '@/flows/types'
import { StepBody, useStepText } from './shared'

const EASE_OUT = [0.16, 1, 0.3, 1] as const
const TILE = { type: 'spring', stiffness: 240, damping: 15, delay: 0.1 } as const
const SVG_PIECE = 'origin-center [transform-box:fill-box]'

/** The three lines drawn on the envelope body, in the order they pop in; the dot comes last, with a little overshoot. */
const LINES = ['M4.5 11.5 13 18.5', 'M27.5 11.5 19 18.5', 'M5 9.5 16 18.5 27 9.5'] as const

/**
 * The tile for the waiting step: it drops in on a spring in the accent's soft colour, then an envelope of five simple
 * pieces pops in one after another. Decoration only, so it is hidden from assistive technology; the notice beside it
 * says the same in words. Reduced motion and `data-motion="off"` (the frame's `MotionConfig`) leave a fade at most.
 */
function MailTile() {
  return (
    <motion.div
      aria-hidden
      data-testid="mail-tile"
      initial={{ opacity: 0, scale: 0.5, y: 10, rotate: -8 }}
      animate={{ opacity: 1, scale: 1, y: 0, rotate: 0 }}
      transition={TILE}
      className="mx-auto mb-1 flex size-16 items-center justify-center rounded-4 bg-[var(--lx-accent-soft)] text-[var(--lx-accent-fg)]"
    >
      <svg viewBox="0 0 32 32" className="size-9" fill="none">
        <motion.rect
          data-piece
          x="4" y="8" width="24" height="17" rx="3.5" fill="currentColor" className={SVG_PIECE}
          initial={{ opacity: 0, scale: 0.3 }} animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.5, ease: EASE_OUT, delay: 0.45 }}
        />
        {LINES.map((d, i) => (
          <motion.path
            key={d}
            data-piece
            d={d} className={`${SVG_PIECE} stroke-[var(--lx-accent-soft)]`} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"
            initial={{ opacity: 0, scale: 0.3 }} animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.5, ease: EASE_OUT, delay: 0.53 + i * 0.08 }}
          />
        ))}
        <motion.circle
          data-piece
          cx="25" cy="8" r="3.5" fill="currentColor" strokeWidth="1.8" className={`${SVG_PIECE} stroke-[var(--lx-accent-soft)]`}
          initial={{ opacity: 0, scale: 0.3 }} animate={{ opacity: 1, scale: [0.3, 1.15, 1] }}
          transition={{ duration: 0.5, ease: EASE_OUT, delay: 0.77 }}
        />
      </svg>
    </motion.div>
  )
}

export function MagicLinkSentStep({ ctx, report, direction }: StepProps) {
  const t = useStepText(ctx)
  return (
    <StepBody direction={direction}>
      <div className="flex flex-col gap-3">
        <MailTile />
        <Notice tone="positive">{t('ul.check_your_email_for_a_sign', "Check your email for a sign-in link.")}</Notice>
        {/* After a refresh the address is gone, so there is no code to fall back to. */}
        {ctx.identifier ? (
          <div className="text-center">
            <Button type="button" variant="ghost" size="sm" onClick={() => report({ type: 'submit', value: { via: 'code' } })}>
              {t('ul.use_a_code_instead', "Use a code instead")}
            </Button>
          </div>
        ) : null}
      </div>
    </StepBody>
  )
}
