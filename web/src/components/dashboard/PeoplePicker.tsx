// Adapted from Pin UI's Add Member (https://www.pinui.xyz, MIT licence).
import { useCallback, useEffect, useRef, useState } from 'react'
import { AnimatePresence, MotionConfig, animate, motion } from 'motion/react'
import { Check } from 'lucide-react'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/shadcn/avatar'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { EmptyState, ListSkeleton } from '@/components/soft/soft-kit'
import { Pager, SearchField } from '@/components/dashboard/shared'
import { cn } from '@/lib/utils'

/** One person on the list. `picture` is the account's picture when the API returns one; else initials show. */
export interface Person {
  id: string
  name: string
  /** A second line: the email address or phone number. */
  detail?: string
  picture?: string | null
}

export interface PeoplePage {
  people: Person[]
  total: number
}

/** The first letters of up to two words of a name, upper-cased. */
export function initialsOf(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean)
  if (words.length === 0) return '?'
  const letters = words.length === 1 ? [...words[0]].slice(0, 2) : [[...words[0]][0], [...words[words.length - 1]][0]]
  return letters.join('').toUpperCase()
}

function PersonAvatar({ person, className }: { person: Person; className?: string }) {
  return (
    <Avatar className={cn('size-9', className)}>
      {person.picture ? <AvatarImage src={person.picture} alt="" /> : null}
      <AvatarFallback aria-hidden>{initialsOf(person.name)}</AvatarFallback>
    </Avatar>
  )
}

// Motion libraries take seconds, so these mirror the tokens: --lx-duration-base (200ms), --lx-duration-exit (70% of
// it) and --lx-duration-slow (320ms, the longest a thing may take, used for the flight).
const ENTER = 0.2
const EXIT = ENTER * 0.7
const FLIGHT = 0.32
const EASE_OUT = [0.23, 1, 0.32, 1] as const
const SNAP = { type: 'spring', stiffness: 520, damping: 30, mass: 0.7 } as const

const wantsStillness = () =>
  typeof window === 'undefined' || window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true

/**
 * Pick people: a search box, a page of results, and the chosen faces gathered in a stack. A face flies from its row
 * into the stack when it is chosen; remove it with its chip or by choosing the row again. Who is on the page, the
 * search and the paging come from `load`; who is chosen is the parent's (`chosen`, `onChange`).
 */
export function PeoplePicker({ label, load, chosen, onChange, unavailable, unavailableNote = 'Already added', pageSize = 5, disabled = false, searchPlaceholder = 'Search by name or email' }: {
  /** The name of the list, for assistive technology ("People to add"). */
  label: string
  /** One page of people matching `query`, starting at `offset`. */
  load: (query: string, offset: number, limit: number) => Promise<PeoplePage>
  chosen: Person[]
  onChange: (people: Person[]) => void
  /** People who cannot be chosen again (already in the group). */
  unavailable?: ReadonlySet<string>
  unavailableNote?: string
  pageSize?: number
  disabled?: boolean
  searchPlaceholder?: string
}) {
  const [query, setQuery] = useState('')
  const [term, setTerm] = useState('')
  const [page, setPage] = useState(1)
  // The page on show, with the search and page it answers: the slide keys on these, not on what was asked for.
  const [result, setResult] = useState<(PeoplePage & { term: string; page: number }) | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const direction = useRef(1)
  const avatars = useRef(new Map<string, HTMLElement>())
  const stack = useRef<HTMLUListElement>(null)
  const root = useRef<HTMLDivElement>(null)
  // Faces still in the air: their chip stays hidden until they land.
  const [landing, setLanding] = useState<ReadonlySet<string>>(new Set())

  // The search waits for a pause in typing, and starts again at the first page.
  useEffect(() => {
    const id = setTimeout(() => { setTerm(query.trim()); setPage(1) }, 250)
    return () => clearTimeout(id)
  }, [query])

  useEffect(() => {
    let current = true
    setLoading(true)
    load(term, (page - 1) * pageSize, pageSize)
      .then((r) => { if (current) { setResult({ ...r, term, page }); setError('') } })
      .catch((err) => { if (current) setError(err?.message || "Couldn't load people.") })
      .finally(() => { if (current) setLoading(false) })
    return () => { current = false }
  }, [load, term, page, pageSize])

  const isChosen = (id: string) => chosen.some((p) => p.id === id)

  const fly = useCallback((id: string) => {
    const from = avatars.current.get(id)
    // The chip has mounted by the next frame; measure it then.
    requestAnimationFrame(() => {
      const to = stack.current?.querySelector<HTMLElement>(`[data-person="${CSS.escape(id)}"]`)
      const done = () => setLanding((set) => { const next = new Set(set); next.delete(id); return next })
      if (!from || !to || wantsStillness()) { done(); return }
      const a = from.getBoundingClientRect()
      const b = to.getBoundingClientRect()
      if (!a.width || !b.width) { done(); return }
      const ghost = from.cloneNode(true) as HTMLElement
      Object.assign(ghost.style, {
        position: 'fixed', left: `${a.left}px`, top: `${a.top}px`, width: `${a.width}px`, height: `${a.height}px`,
        margin: '0', zIndex: '60', pointerEvents: 'none',
      })
      ghost.setAttribute('aria-hidden', 'true')
      document.body.appendChild(ghost)
      const dx = b.left + b.width / 2 - (a.left + a.width / 2)
      const dy = b.top + b.height / 2 - (a.top + a.height / 2)
      const flight = animate(
        ghost,
        { x: [0, dx * 0.55, dx], y: [0, dy * 0.45 - 18, dy], scale: [1, 0.85, b.width / a.width] },
        { duration: FLIGHT, ease: EASE_OUT },
      )
      let landed = false
      const land = () => { if (landed) return; landed = true; ghost.remove(); done() }
      void flight.then(land)
      // A hidden tab can freeze animation frames; the chip must never stay hidden.
      setTimeout(land, FLIGHT * 1000 + 400)
    })
  }, [])

  const toggle = (person: Person) => {
    if (isChosen(person.id)) {
      onChange(chosen.filter((p) => p.id !== person.id))
      return
    }
    setLanding((set) => new Set(set).add(person.id))
    onChange([...chosen, person])
    fly(person.id)
  }

  // Removing a chip removes the button that has focus: hand focus to the next chip, else the one before, else the search.
  const removeChip = (person: Person) => {
    const at = chosen.findIndex((p) => p.id === person.id)
    const neighbour = chosen[at + 1] ?? chosen[at - 1]
    const target = neighbour
      ? stack.current?.querySelector<HTMLElement>(`[data-person="${CSS.escape(neighbour.id)}"] button`)
      : root.current?.querySelector<HTMLElement>('input[type="search"]')
    target?.focus()
    onChange(chosen.filter((p) => p.id !== person.id))
  }

  const goTo = (next: number) => { direction.current = next > page ? 1 : -1; setPage(next) }
  const people = (result?.people ?? []).slice(0, pageSize)
  const count = chosen.length

  return (
    <MotionConfig reducedMotion="user">
      <div ref={root} className="flex min-w-0 flex-col gap-3">
        <SearchField label="Search people" placeholder={searchPlaceholder} value={query} onChange={setQuery} className="sm:max-w-none" />
        <ErrorMessage error={error} />

        <div aria-busy={loading} className="min-h-[3rem]">
          {loading && !result ? (
            <ListSkeleton rows={Math.min(pageSize, 3)} label="Loading people" />
          ) : people.length === 0 && error ? null : people.length === 0 && !loading ? (
            <EmptyState compact title={term ? 'No one matches' : 'No people yet'}>
              {term ? 'Try a different name or email address.' : 'Accounts appear here once they exist.'}
            </EmptyState>
          ) : (
            <AnimatePresence mode="wait" initial={false}>
              <motion.ul
                key={`${result?.term ?? term}:${result?.page ?? page}`}
                role="group"
                aria-label={label}
                className={cn('m-0 flex list-none flex-col p-0 [&>li+li]:border-t [&>li+li]:border-[var(--lx-border)]', loading && 'opacity-60')}
                initial={{ opacity: 0, x: direction.current * 16 }}
                animate={{ opacity: 1, x: 0, transition: { duration: ENTER, ease: EASE_OUT } }}
                exit={{ opacity: 0, x: direction.current * -16, transition: { duration: EXIT, ease: EASE_OUT } }}
              >
                {people.map((person) => {
                  const taken = unavailable?.has(person.id) === true
                  const on = isChosen(person.id)
                  return (
                    <li key={person.id} className="min-w-0">
                      <label className={cn('flex min-h-11 min-w-0 items-center gap-3 rounded-3 px-1 py-1.5', disabled ? 'opacity-60' : taken ? undefined : 'cursor-pointer hover:bg-[var(--lx-accent-soft)]')}>
                        <span ref={(el) => { if (el) avatars.current.set(person.id, el); else avatars.current.delete(person.id) }} className="shrink-0">
                          <PersonAvatar person={person} />
                        </span>
                        <span className="flex min-w-0 flex-1 flex-col">
                          <span className="truncate text-body">{person.name}</span>
                          {person.detail ? <span className="truncate text-label text-[var(--lx-fg-muted)]">{person.detail}</span> : null}
                        </span>
                        {taken ? <span className="shrink-0 text-label text-[var(--lx-fg-muted)]">{unavailableNote}</span> : (
                          <span className="relative inline-flex size-6 shrink-0">
                            <input
                              type="checkbox"
                              className="peer size-6 cursor-pointer appearance-none rounded-1 border border-[var(--lx-border-strong)] bg-[var(--lx-input-bg)] transition-[background-color,border-color] duration-[var(--lx-duration-fast)] ease-[var(--lx-ease-out)] checked:border-[var(--lx-solid)] checked:bg-[var(--lx-solid)] disabled:cursor-not-allowed"
                              checked={on}
                              disabled={disabled}
                              onChange={() => toggle(person)}
                              aria-label={`${person.name}${person.detail ? `, ${person.detail}` : ''}`}
                            />
                            <Check aria-hidden className="pointer-events-none absolute inset-0 m-auto size-3.5 scale-50 text-[var(--lx-on-solid)] opacity-0 transition-[opacity,transform] duration-[var(--lx-duration-fast)] ease-[var(--lx-ease-out)] peer-checked:scale-100 peer-checked:opacity-100" />
                          </span>
                        )}
                      </label>
                    </li>
                  )
                })}
              </motion.ul>
            </AnimatePresence>
          )}
        </div>

        {result && result.total > pageSize ? (
          <Pager page={page} pageSize={pageSize} total={result.total} loading={loading} noun="people" onPage={goTo} />
        ) : null}

        <div className="flex flex-col gap-2 border-t border-[var(--lx-border)] pt-3">
          <p role="status" className="m-0 text-label text-[var(--lx-fg-muted)]">
            {count === 0 ? 'No one chosen yet.' : `${count} ${count === 1 ? 'person' : 'people'} chosen`}
          </p>
          <ul ref={stack} aria-label="Chosen people" className="m-0 flex min-h-9 list-none flex-wrap gap-1.5 p-0">
            <AnimatePresence initial={false}>
              {chosen.map((person) => (
                <motion.li
                  key={person.id}
                  layout
                  data-person={person.id}
                  initial={{ scale: 0.2, opacity: 0 }}
                  animate={{ scale: 1, opacity: landing.has(person.id) ? 0 : 1, transition: landing.has(person.id) ? { duration: 0 } : SNAP }}
                  exit={{ scale: 0.2, opacity: 0, transition: { duration: EXIT, ease: EASE_OUT } }}
                  className="inline-flex"
                >
                  <button
                    type="button"
                    disabled={disabled}
                    onClick={() => removeChip(person)}
                    aria-label={`Remove ${person.name}`}
                    title={`Remove ${person.name}`}
                    className="inline-flex size-9 cursor-pointer items-center justify-center rounded-full transition-transform duration-[var(--lx-duration-fast)] ease-[var(--lx-ease-out)] active:scale-95 disabled:cursor-not-allowed"
                  >
                    <PersonAvatar person={person} />
                  </button>
                </motion.li>
              ))}
            </AnimatePresence>
          </ul>
        </div>
      </div>
    </MotionConfig>
  )
}
