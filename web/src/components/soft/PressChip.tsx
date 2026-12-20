import type { ReactNode } from 'react'
import { MotionConfig, motion, useReducedMotion } from 'motion/react'
import { cn } from '@/lib/utils'

// Adapted from Pin UI's Chips (https://www.pinui.xyz, MIT licence).

/**
 * A chip that presses into the surface: the choice of several scopes or roles from a known list.
 *
 * Each chip is a toggle button (`aria-pressed`). It stands on a lip (`--chip-lift`, drawn in press-chip.css); pressing
 * moves the chip down by the lip's depth while the lip shrinks to match, so the chip travels onto its own edge. A
 * chosen chip stays pressed in and turns solid. Springs come from `motion/react`; with reduced motion the chip
 * changes state at once and does not move.
 */

// The lip's depth lives here and nowhere else: it is animated as a number, so it cannot come from a space token. The
// CSS reads the rest depth from --chip-rest (set by REST and DOWN below) for the margin that keeps room for the lip.
const LIP = 6 // px: the lip at rest
const EDGE = LIP - 1 // px the chip travels: the lip is 1px when pressed in
const SNAP = { type: 'spring', stiffness: 900, damping: 26, mass: 0.5 } as const
const POP = { type: 'spring', stiffness: 700, damping: 18, mass: 0.6 } as const
const NONE = { duration: 0 } as const

const REST = { y: 0, scale: 1, '--chip-lift': `${LIP}px`, '--chip-rest': `${LIP}px` }
const DOWN = { y: EDGE, scale: 1, '--chip-lift': '1px', '--chip-rest': `${LIP}px` }

export function PressChip({
  pressed, onPressedChange, disabled, title, mono, children, className,
}: {
  pressed: boolean
  onPressedChange: (next: boolean) => void
  disabled?: boolean
  title?: string
  /** Set names (scopes) in the mono face. */
  mono?: boolean
  children: ReactNode
  className?: string
}) {
  const still = useReducedMotion()
  const live = !disabled && !still
  return (
    <motion.button
      type="button"
      className={cn('press-chip', mono && 'press-chip--mono', className)}
      aria-pressed={pressed}
      disabled={disabled}
      title={title}
      onClick={() => onPressedChange(!pressed)}
      initial={false}
      animate={pressed ? DOWN : REST}
      whileTap={live ? { y: EDGE, scale: 0.975, '--chip-lift': '1px', transition: SNAP } : undefined}
      whileHover={live && !pressed ? { y: -2 } : undefined}
      transition={still ? NONE : pressed ? SNAP : POP}
    >
      {children}
    </motion.button>
  )
}

/** The wrapping row of chips. A `label` makes it a named group for assistive technology. */
export function PressChipGroup({ label, children, className }: { label?: string; children: ReactNode; className?: string }) {
  return (
    <MotionConfig reducedMotion="user">
      <div className={cn('press-chip-group', className)} role={label ? 'group' : undefined} aria-label={label}>
        {children}
      </div>
    </MotionConfig>
  )
}
