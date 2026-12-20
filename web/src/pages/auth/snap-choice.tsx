/**
 * A way to pick from a list whose rows snap together: a swatch and a label held a few pixels apart close on each other
 * when the row is picked, recoil a hair and settle, and the label's fill wipes in as they touch.
 * Adapted from Pin UI's Selection List (https://www.pinui.xyz, MIT licence).
 *
 * `SnapRow` is one button. The step decides what picking does: go on at once (the row stays picked while the call
 * runs) or choose, then Continue. The travel is `motion`, so reduced motion and the frame's `motion = "off"` stop it;
 * the colours and the wipe are CSS transitions (`.sf__snap` in signin-frame.css), which those settings also stop. The
 * picked state is drawn either way.
 */
import type { ComponentProps, ReactNode } from 'react'
import { motion, type Variants } from 'motion/react'

/** The gap between the halves at rest, in px; `--sf-snap-gap` in signin-frame.css says the same. */
const GAP = 6
/** Each half travels half the gap, plus half a pixel of overlap so no hairline shows. */
const PULL = (GAP + 1) / 2
const RECOIL = 0.5
const SNAP = 0.28
/** Hovering teases the halves a little closer. */
const TEASE = 0.75

const EASE_OUT = [0.23, 1, 0.32, 1] as const
const EASE_STANDARD = [0.2, 0, 0, 1] as const
const SPRING = { type: 'spring', stiffness: 520, damping: 19 } as const
const TEASE_SPRING = { type: 'spring', stiffness: 380, damping: 24 } as const

/* Never an ease-in on something tapped: the halves leave fast and slow into contact, then recoil and settle. */
const snap = (sign: 1 | -1): Variants[string] => ({
  x: [null, sign * PULL, sign * (PULL - RECOIL), sign * PULL],
  transition: { duration: SNAP, times: [0, 0.55, 0.75, 1], ease: [EASE_OUT, EASE_OUT, EASE_STANDARD] },
})
const swatchVariants: Variants = {
  rest: { x: 0, transition: { ...SPRING, delay: 0.08 } },
  tease: { x: TEASE, transition: TEASE_SPRING },
  picked: snap(1),
}
const labelVariants: Variants = {
  rest: { x: 0, transition: { ...SPRING, delay: 0.08 } },
  tease: { x: -TEASE, transition: TEASE_SPRING },
  picked: snap(-1),
}

type SnapRowProps = Omit<ComponentProps<'button'>, 'children' | 'onDrag' | 'onDragStart' | 'onDragEnd' | 'onAnimationStart'> & {
  icon: ReactNode
  label: string
  hint?: string
  /** The row's choice is made: the halves are together. */
  picked: boolean
}

export function SnapRow({ icon, label, hint, picked, className, ...rest }: SnapRowProps) {
  return (
    <motion.button
      type="button"
      data-lx-part="button"
      data-lx-variant="secondary"
      data-picked={picked ? '' : undefined}
      initial={false}
      animate={picked ? 'picked' : 'rest'}
      whileHover={picked ? undefined : 'tease'}
      whileTap={{ scale: 0.985 }}
      transition={TEASE_SPRING}
      className={`sf__snap${className ? ` ${className}` : ''}`}
      {...rest}
    >
      <motion.span variants={swatchVariants} className="sf__snap-swatch" aria-hidden="true">
        {icon}
      </motion.span>
      <motion.span variants={labelVariants} className="sf__snap-label">
        <span className="sf__snap-fill" aria-hidden="true" />
        <span className="sf__snap-text">
          <span className="sf__snap-title">{label}</span>
          {hint && <span className="sf__snap-hint">{hint}</span>}
        </span>
      </motion.span>
    </motion.button>
  )
}
