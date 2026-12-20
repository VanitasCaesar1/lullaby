'use client'

// Adapted from Pin UI's Synais Footer (https://www.pinui.xyz, MIT licence).

import { useEffect, useRef, type CSSProperties } from 'react'
import styles from './landing.module.css'

const word = 'Lullaby'

/**
 * The giant wordmark at the foot of the page. Each letter rises into place once, the first time the footer's edge
 * scrolls into view. It is drawn only: the name is already real text in the footer's brand row, so this copy is
 * hidden from screen readers. With no script, or with reduced motion, the letters are simply there.
 */
export function FooterWord() {
  const ref = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    if (matchMedia('(prefers-reduced-motion: reduce)').matches || !('IntersectionObserver' in window)) return
    el.dataset.rise = 'wait'
    const seen = new IntersectionObserver(
      (entries) => {
        if (!entries.some((entry) => entry.isIntersecting)) return
        el.dataset.rise = 'done'
        seen.disconnect()
      },
      { threshold: 0.25 },
    )
    seen.observe(el)
    return () => seen.disconnect()
  }, [])
  return (
    <p className={styles.footWord} ref={ref} aria-hidden>
      {Array.from(word).map((letter, i) => (
        <span key={i} style={{ '--i': i } as CSSProperties}>
          {letter}
        </span>
      ))}
    </p>
  )
}
