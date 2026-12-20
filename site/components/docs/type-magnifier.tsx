'use client'

/* Adapted from Pin UI's Magnify (https://www.pinui.xyz, MIT licence). */

import { useEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'
import styles from './type-magnifier.module.css'

const RADIUS = 64
const ZOOM = 2.6
const KEY_STEP = 16

function Sample() {
  return (
    <div className={styles.sample}>
      <p className={styles.title}>Quiet sign-in, set in Fraunces</p>
      <p className={styles.text}>Sphinx of black quartz, judge my vow. 0123456789 · Instrument Sans at 15px.</p>
      <p className={styles.code}>const token = await signIn({'{'} flow: 'passkey' {'}'})</p>
    </div>
  )
}

/**
 * A sample of the site's three faces with a round loupe that follows the pointer (or a finger) and enlarges the letters
 * under it. The sample is real text; the enlarged copy is decoration and hidden from assistive technology. When the
 * specimen takes keyboard focus the loupe sits in its centre, and the arrow keys move it.
 */
export function TypeMagnifier() {
  const frameRef = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  const [point, setPoint] = useState<{ x: number; y: number } | null>(null)

  useEffect(() => {
    const el = frameRef.current
    if (el === null) return
    const measure = () => setWidth(el.clientWidth)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  const place = (e: PointerEvent<HTMLDivElement>) => {
    const frame = frameRef.current
    if (frame === null) return
    const box = frame.getBoundingClientRect()
    setPoint({ x: e.clientX - box.left - frame.clientLeft, y: e.clientY - box.top - frame.clientTop })
  }

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const frame = frameRef.current
    if (frame === null) return
    const delta: Record<string, [number, number]> = {
      ArrowLeft: [-KEY_STEP, 0],
      ArrowRight: [KEY_STEP, 0],
      ArrowUp: [0, -KEY_STEP],
      ArrowDown: [0, KEY_STEP],
    }
    const move = delta[e.key]
    if (move !== undefined && point !== null) {
      e.preventDefault()
      setPoint({
        x: Math.min(frame.clientWidth, Math.max(0, point.x + move[0])),
        y: Math.min(frame.clientHeight, Math.max(0, point.y + move[1])),
      })
    } else if (e.key === 'Escape') {
      setPoint(null)
    }
  }

  const open = point !== null && width > 0
  const x = point?.x ?? 0
  const y = point?.y ?? 0

  return (
    <div
      ref={frameRef}
      className={styles.frame}
      role="group"
      aria-label="Type specimen. Hover, touch or focus it to magnify the letters."
      tabIndex={0}
      onPointerEnter={place}
      onPointerMove={place}
      onPointerDown={place}
      onPointerLeave={() => setPoint(null)}
      onPointerCancel={() => setPoint(null)}
      onFocus={(e) => {
        if (e.currentTarget.matches(':focus-visible') && point === null) {
          const frame = e.currentTarget
          setPoint({ x: frame.clientWidth / 2, y: frame.clientHeight / 2 })
        }
      }}
      onBlur={() => setPoint(null)}
      onKeyDown={onKeyDown}
    >
      <Sample />
      <div
        className={styles.loupe}
        aria-hidden
        data-open={open}
        style={{ width: RADIUS * 2, height: RADIUS * 2, transform: `translate(${x - RADIUS}px, ${y - RADIUS}px)` }}
      >
        <div
          className={styles.copy}
          style={{ width, transform: `translate(${RADIUS - x * ZOOM}px, ${RADIUS - y * ZOOM}px) scale(${ZOOM})` }}
        >
          <Sample />
        </div>
      </div>
    </div>
  )
}
