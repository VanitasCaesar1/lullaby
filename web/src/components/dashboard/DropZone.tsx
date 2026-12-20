// Adapted from Pin UI's Dynamic Drop Zone (and Cover Drop) (https://www.pinui.xyz, MIT licence).
import { useEffect, useLayoutEffect, useRef, useState, type DragEvent, type ReactNode } from 'react'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'

/** How far the row leans toward the pointer, in px: a nudge, not a lurch. */
const PULL_X = 4
const PULL_Y = 2
/** The design's duration tokens (--lx-duration-*), in seconds, for motion's springs: base, exit (70% of base), slow. */
const BASE = 0.2
const EXIT = 0.14
const SLOW = 0.32
/** The grain reveal, in ms. Under 600, and the cells are fine enough to read as grain, not blocks. */
const REVEAL_MS = 320
const GRAIN = 3

/** True when a file matches an `accept` list the way the file input's own filter would. */
export function acceptsFile(file: { name: string; type: string }, accept: string): boolean {
  const name = file.name.toLowerCase()
  const type = file.type.toLowerCase()
  return accept.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean).some((t) => {
    if (t.startsWith('.')) return name.endsWith(t)
    if (t.endsWith('/*')) return type.startsWith(t.slice(0, -1))
    return type === t
  })
}

const carriesFiles = (e: { dataTransfer?: DataTransfer | null }) => Array.from(e.dataTransfer?.types ?? []).includes('Files')

/**
 * While mounted, a file dropped anywhere on the page that no zone takes is ignored, so the browser does not open it
 * and leave the page (and any unsaved edit) behind.
 */
export function useFileDropGuard() {
  useEffect(() => {
    const stop = (e: globalThis.DragEvent) => {
      // A zone that takes the file has already handled it (its React handler runs first, at the root): leave its
      // dropEffect alone, or the browser shows "not allowed" and never fires the drop.
      if (!carriesFiles(e) || e.defaultPrevented) return
      e.preventDefault()
      if (e.type === 'dragover' && e.dataTransfer) e.dataTransfer.dropEffect = 'none'
    }
    window.addEventListener('dragover', stop)
    window.addEventListener('drop', stop)
    return () => { window.removeEventListener('dragover', stop); window.removeEventListener('drop', stop) }
  }, [])
}

/**
 * A drop target around an upload row. A file carried over it pulls the row a few pixels toward the pointer and
 * grows it by a hair; dropping it lets the row settle and hands the file on. The real file input and its button stay
 * in the row for click and keyboard. With reduced motion the row doesn't move: only the outline and the caption show.
 */
export function DropZone({ accept, label, disabled, onFile, onReject, className, children }: {
  accept: string
  /** What is being uploaded, for the caption: "logo". */
  label: string
  disabled?: boolean
  onFile: (file: File) => void
  /** A dropped file the input's `accept` would not have offered. */
  onReject: (file: File) => void
  className?: string
  children: ReactNode
}) {
  const reduce = useReducedMotion()
  const box = useRef<HTMLDivElement>(null)
  const depth = useRef(0)
  const [over, setOver] = useState(false)
  const [pull, setPull] = useState({ x: 0, y: 0 })

  const leave = () => { depth.current = 0; setOver(false); setPull({ x: 0, y: 0 }) }
  const aim = (e: DragEvent) => {
    const r = box.current?.getBoundingClientRect()
    if (!r || !r.width || !r.height) return
    const dx = Math.max(-1, Math.min(1, (e.clientX - (r.left + r.width / 2)) / (r.width / 2)))
    const dy = Math.max(-1, Math.min(1, (e.clientY - (r.top + r.height / 2)) / (r.height / 2)))
    // Whole pixels, so a moving pointer doesn't render on every sub-pixel.
    const next = { x: Math.round(dx * PULL_X), y: Math.round(dy * PULL_Y) }
    setPull((p) => (p.x === next.x && p.y === next.y ? p : next))
  }

  const still = reduce || !over
  return (
    <motion.div
      ref={box}
      data-over={over ? '' : undefined}
      className={`relative rounded-3 border border-dashed border-transparent transition-colors duration-[var(--lx-duration-base)] data-[over]:border-[var(--lx-border-interactive)] data-[over]:bg-[var(--lx-accent-soft)] ${className ?? ''}`}
      animate={still ? { x: 0, y: 0, scale: 1 } : { x: pull.x, y: pull.y, scale: 1.012 }}
      // Leaving is quicker than arriving; a drop settles with a little give, never a bounce you could count.
      transition={over ? { type: 'spring', visualDuration: BASE, bounce: 0.1 } : { type: 'spring', visualDuration: EXIT, bounce: 0.2 }}
      // A busy row still takes the event (so the browser doesn't open the file) but shows nothing and ignores it.
      onDragEnter={(e) => { if (!carriesFiles(e)) return; e.preventDefault(); if (disabled) return; depth.current += 1; setOver(true) }}
      onDragOver={(e) => { if (!carriesFiles(e)) return; e.preventDefault(); if (disabled) { e.dataTransfer.dropEffect = 'none'; return } e.dataTransfer.dropEffect = 'copy'; aim(e) }}
      onDragLeave={(e) => { if (!carriesFiles(e)) return; depth.current = Math.max(0, depth.current - 1); if (depth.current === 0) leave() }}
      onDrop={(e) => {
        if (!carriesFiles(e)) return
        e.preventDefault()
        leave()
        if (disabled) return
        const file = e.dataTransfer.files?.[0]
        if (!file) return
        if (acceptsFile(file, accept)) onFile(file); else onReject(file)
      }}
    >
      {children}
      <AnimatePresence>
        {over ? (
          <motion.span
            aria-hidden
            className="pointer-events-none absolute inset-0 grid place-items-center rounded-3 text-body-sm font-medium text-[var(--lx-fg)]"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1, transition: { duration: BASE } }}
            exit={{ opacity: 0, transition: { duration: EXIT } }}
          >
            <span className="rounded-3 bg-[var(--lx-bg)] px-3 py-1">Drop to upload {label}</span>
          </motion.span>
        ) : null}
      </AnimatePresence>
      <span className="sr-only" aria-live="polite">{over ? `Drop to upload ${label}` : ''}</span>
    </motion.div>
  )
}

/** A hash of a cell's place in [0, 1): a fixed scatter, so the grain doesn't flicker between runs. */
const scatter = (x: number, y: number) => {
  let h = Math.imul(x + 1, 374761393) ^ Math.imul(y + 1, 668265263)
  h = Math.imul(h ^ (h >>> 13), 1274126177)
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296
}

/**
 * Covers `canvas` with its parent's background, then clears it cell by cell in a scattered order, so the picture
 * underneath comes up as grain. Returns a cancel. A canvas that can't be drawn on, or reduced motion, shows the
 * picture at once.
 */
function revealGrain(canvas: HTMLCanvasElement): () => void {
  const done = () => { canvas.hidden = true }
  if (typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches) { done(); return () => {} }
  // Measure the tile, which is laid out; the canvas is still `hidden` and would read 0.
  const w = canvas.parentElement?.clientWidth ?? 0
  const h = canvas.parentElement?.clientHeight ?? 0
  const ctx = w && h ? canvas.getContext('2d') : null
  if (!ctx) { done(); return () => {} }
  const dpr = Math.min(window.devicePixelRatio || 1, 2)
  canvas.width = Math.round(w * dpr)
  canvas.height = Math.round(h * dpr)
  ctx.scale(dpr, dpr)
  const cover = canvas.parentElement ? getComputedStyle(canvas.parentElement).backgroundColor : ''
  ctx.fillStyle = cover || 'transparent'
  ctx.fillRect(0, 0, w, h)
  canvas.hidden = false
  const cols = Math.ceil(w / GRAIN)
  const rows = Math.ceil(h / GRAIN)
  const order = Array.from({ length: cols * rows }, (_, i) => ({ i, t: scatter(i % cols, Math.floor(i / cols)) })).sort((a, b) => a.t - b.t)
  let next = 0
  let frame = 0
  const start = performance.now()
  const tick = (now: number) => {
    const p = Math.min(1, (now - start) / REVEAL_MS)
    // Ease out: most grains clear early, the last few linger.
    const upto = Math.floor((1 - (1 - p) ** 3) * order.length)
    for (; next < upto; next++) {
      const c = order[next].i
      ctx.clearRect((c % cols) * GRAIN, Math.floor(c / cols) * GRAIN, GRAIN, GRAIN)
    }
    if (p < 1) frame = requestAnimationFrame(tick); else done()
  }
  frame = requestAnimationFrame(tick)
  return () => { cancelAnimationFrame(frame); done() }
}

/**
 * Whether a preview may show this address: web, blob and image-data URLs and paths on this site. Anything else (a
 * typed `javascript:` or other scheme) shows the placeholder instead.
 */
export function previewableSrc(src: string | null): string | null {
  if (!src) return null
  const s = src.trim()
  return /^(https?:\/\/|blob:|data:image\/|\/(?!\/))/i.test(s) ? s : null
}

/**
 * The thumbnail tile. A new `fresh` number means a file was just dropped or chosen: the tile settles in and its
 * picture comes up as grain. The tile's own background is what the grain starts from.
 */
export function DropThumb({ src, fresh, className, children }: {
  src: string | null
  fresh: number
  className: string
  children: ReactNode
}) {
  src = previewableSrc(src)
  const reduce = useReducedMotion()
  const img = useRef<HTMLImageElement>(null)
  const canvas = useRef<HTMLCanvasElement>(null)
  const pending = useRef(0)
  const cancel = useRef<() => void>(() => {})

  const play = () => {
    if (!pending.current || !canvas.current) return
    pending.current = 0
    cancel.current()
    cancel.current = revealGrain(canvas.current)
  }
  useLayoutEffect(() => {
    if (!fresh || !src) return
    pending.current = fresh
    if (img.current?.complete && img.current.naturalWidth) play()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fresh])
  useEffect(() => () => cancel.current(), [])

  return (
    <motion.span
      key={fresh}
      className={`relative ${className}`}
      initial={fresh && !reduce ? { scale: 0.96 } : false}
      animate={{ scale: 1 }}
      transition={{ type: 'spring', visualDuration: SLOW, bounce: 0.2 }}
    >
      {src ? <img ref={img} src={src} alt="" className="max-h-9 max-w-9 object-contain" referrerPolicy="no-referrer" onLoad={play} /> : children}
      <canvas ref={canvas} hidden aria-hidden className="pointer-events-none absolute inset-0 size-full" />
    </motion.span>
  )
}
