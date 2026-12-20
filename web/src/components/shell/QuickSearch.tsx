// Adapted from Pin UI's Search Card (https://www.pinui.xyz, MIT licence).
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence, MotionConfig, motion, useReducedMotion } from 'motion/react'
import { Clock, Search } from 'lucide-react'
import { navTabs, type NavSection } from './nav'
import { cn } from '@/lib/utils'
import { Combobox, ComboboxCollection, ComboboxEmpty, ComboboxGroup, ComboboxInput, ComboboxItem, ComboboxLabel, ComboboxList } from '@/components/shadcn/combobox'
import { InputGroupAddon } from '@/components/shadcn/input-group'
import { Dialog, DialogContent, DialogTitle } from '@/components/shadcn/dialog'
import { addRecent, clearRecent, readRecent, recentEntries } from '@/lib/quickSearchRecent'

/** One page the person can open, with where it sits, for the quick search. */
export type PageEntry = { href: string; label: string; hint: string }

/** Every page in the sections given (the ones this person can open), across all tabs. Where the page sits is a
 * muted hint: the tab and the section, once when they share a name. */
export function pageEntries(sections: NavSection[]): PageEntry[] {
  return sections.flatMap((section) => {
    const tab = navTabs.find((t) => t.id === section.tab)?.label ?? ''
    const hint = section.tab === 'you' ? 'Your account' : tab === section.label ? tab : `${tab} · ${section.label}`
    return section.items.map((item) => ({ href: item.href, label: item.label, hint }))
  })
}

/** A page matches when every word typed is in its name or where it sits, in any case. */
export function matchesPage(entry: PageEntry, query: string): boolean {
  const haystack = `${entry.label} ${entry.hint}`.toLowerCase()
  return query
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => haystack.includes(word))
}

const isMac = () => typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent)

/** The shortcut as the person's keyboard writes it. */
export function useShortcutLabel(): string {
  const [label] = useState(() => (isMac() ? '⌘K' : 'Ctrl K'))
  return label
}

/** ⌘K (Ctrl+K elsewhere) opens or closes the search. While a field or an editor has focus it is left alone, unless the
 * search is open (its own field has focus then). */
export function useQuickSearchShortcut(open: boolean, setOpen: (open: boolean) => void) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || e.altKey || e.shiftKey) return
      if (!(isMac() ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey)) return
      const el = document.activeElement as HTMLElement | null
      const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable)
      if (typing && !open) return
      e.preventDefault()
      setOpen(!open)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open, setOpen])
}

/** The field-looking button under the tabs that opens the search. */
export function QuickSearchButton({ onClick, className }: { onClick: () => void; className?: string }) {
  const shortcut = useShortcutLabel()
  return (
    <button
      type="button"
      onClick={onClick}
      aria-haspopup="dialog"
      data-quick-search-trigger=""
      aria-keyshortcuts={isMac() ? 'Meta+K' : 'Control+K'}
      className={cn(
        'flex h-9 w-full items-center gap-2 rounded-control border border-[var(--lx-border-strong)] bg-[var(--lx-input-bg)] px-2.5 text-left text-body-sm text-[var(--lx-fg-subtle)] transition-colors hover:border-[var(--lx-fg-muted)] hover:text-[var(--lx-fg-muted)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--lx-ring)]',
        className,
      )}
    >
      <Search aria-hidden className="size-4 shrink-0" />
      <span className="min-w-0 flex-1 truncate">Search pages</span>
      <kbd className="shrink-0 rounded-2 border border-[var(--lx-border)] px-1.5 font-sans text-caption tabular-nums text-[var(--lx-fg-muted)]">{shortcut}</kbd>
    </button>
  )
}

const triggerEl = () => document.querySelector<HTMLElement>('[data-quick-search-trigger]')

/** Sets where the card grows from, and where it shrinks back to: the search field's box, as a move and a scale of the
 * card's own box. The card's corner is the origin, so the field's corner and the card's corner meet at the start. With
 * no field on screen (the phone sheet is closing) the variables are cleared and the card only fades and grows a little. */
function setMorph(card: HTMLElement) {
  const from = triggerEl()?.getBoundingClientRect()
  const w = card.offsetWidth
  const h = card.offsetHeight
  if (!from || from.width === 0 || from.right <= 0 || from.left >= window.innerWidth || !w || !h) {
    for (const v of ['--qs-dx', '--qs-dy', '--qs-sx', '--qs-sy']) card.style.removeProperty(v)
    return
  }
  const left = (window.innerWidth - w) / 2
  const top = parseFloat(getComputedStyle(card).top) || 0
  card.style.setProperty('--qs-dx', `${from.left - left}px`)
  card.style.setProperty('--qs-dy', `${from.top - top}px`)
  card.style.setProperty('--qs-sx', String(from.width / w))
  card.style.setProperty('--qs-sy', String(from.height / h))
}

const quickSearchCard = () => document.querySelector<HTMLElement>('[data-slot="dialog-content"][data-quick-search]')

function useMorphFrom(ref: React.RefObject<HTMLElement | null>) {
  useLayoutEffect(() => {
    const card = ref.current?.closest<HTMLElement>('[data-slot="dialog-content"]')
    if (card) setMorph(card)
  }, [ref])
}

/** The page jump: a dialog with a search field and the pages that match, as a combobox over a listbox. The card grows
 * out of the search field and the pages settle in one after another; closing runs it back in 70% of the time. Arrow
 * keys move, Enter opens the page and closes the dialog, Escape closes it and focus returns to the field. Under the
 * empty field the last five pages opened from here come first. Pages only: no people, apps or other records. */
export function QuickSearch({
  open, onOpenChange, sections, onGo,
}: { open: boolean; onOpenChange: (open: boolean) => void; sections: NavSection[]; onGo: (href: string) => void }) {
  const entries = useMemo(() => pageEntries(sections), [sections])
  // Where focus was when the search opened, so closing can send it back to the field only when it came from there.
  const opener = useRef<Element | null>(null)
  useLayoutEffect(() => {
    if (open) opener.current = document.activeElement
  }, [open])
  const returnFocus = () => {
    const from = opener.current
    const back = from instanceof HTMLElement && from !== document.body ? from : triggerEl()
    // A sidebar that is collapsed is inert: its field cannot take focus, so Base UI's own return applies.
    return back && back.isConnected && !back.closest('[inert]') ? back : true
  }
  // The card's height changes while typing, so measure again just before it closes: it shrinks back onto the field.
  const change = (next: boolean) => {
    if (!next) {
      const card = quickSearchCard()
      if (card) setMorph(card)
    }
    onOpenChange(next)
  }
  return (
    <Dialog open={open} onOpenChange={change}>
      <DialogContent
        showCloseButton={false}
        data-quick-search=""
        finalFocus={returnFocus}
        className="top-24 translate-y-0 gap-0 overflow-hidden p-0 sm:max-w-lg"
      >
        <DialogTitle className="sr-only">Search pages</DialogTitle>
        <SearchBody entries={entries} onPick={(href) => { addRecent(href); change(false); onGo(href) }} />
      </DialogContent>
    </Dialog>
  )
}

type Group = { value: string; items: PageEntry[] }

function SearchBody({ entries, onPick }: { entries: PageEntry[]; onPick: (href: string) => void }) {
  const [query, setQuery] = useState('')
  const [saved, setSaved] = useState(readRecent)
  const [intro, setIntro] = useState(true)
  const body = useRef<HTMLDivElement>(null)
  const still = useReducedMotion()
  const input = useRef<HTMLInputElement>(null)
  useMorphFrom(body)
  // The pages stagger in on opening only; a page that appears while typing just appears.
  useEffect(() => {
    const id = window.setTimeout(() => setIntro(false), 900)
    return () => window.clearTimeout(id)
  }, [])

  const recent = useMemo(() => recentEntries(saved, entries), [saved, entries])
  const showRecent = query.trim() === '' && recent.length > 0
  const groups = useMemo<Group[]>(() => {
    if (!showRecent) return [{ value: 'Pages', items: entries }]
    const seen = new Set(recent.map((e) => e.href))
    return [{ value: 'Recent', items: recent }, { value: 'All pages', items: entries.filter((e) => !seen.has(e.href)) }]
  }, [showRecent, recent, entries])

  const clear = () => {
    clearRecent()
    setSaved([])
    input.current?.focus()
  }
  return (
    <MotionConfig reducedMotion="user">
      <div ref={body} data-quick-search-body="" data-intro={intro ? '' : undefined}>
        <Combobox
          inline
          open
          // 'always' highlights the first page as soon as the list is there, so Enter opens it (the vendored type says boolean).
          autoHighlight={'always' as unknown as boolean}
          items={groups}
          value={null}
          inputValue={query}
          onInputValueChange={setQuery}
          onValueChange={(entry: PageEntry | null) => entry && onPick(entry.href)}
          itemToStringLabel={(entry: PageEntry) => entry.label}
          filter={(entry: PageEntry, q: string) => matchesPage(entry, q)}
        >
          <ComboboxInput
            ref={input}
            autoFocus
            showTrigger={false}
            placeholder="Search pages"
            aria-label="Search pages"
            className="h-12 rounded-none border-0 border-b border-[var(--lx-border)] bg-transparent"
          >
            <InputGroupAddon align="inline-start">
              <Search aria-hidden />
            </InputGroupAddon>
          </ComboboxInput>
          <AnimatePresence initial={false}>
            {showRecent && (
              <motion.div
                key="recent-head"
                initial={still ? { opacity: 0 } : { height: 0, opacity: 0 }}
                animate={{ ...(still ? {} : { height: 'auto' }), opacity: 1, transition: { duration: 0.2, ease: [0.23, 1, 0.32, 1] } }}
                exit={{ ...(still ? {} : { height: 0 }), opacity: 0, transition: { duration: 0.14, ease: [0.23, 1, 0.32, 1] } }}
                className="overflow-hidden"
              >
                <div className="flex items-center justify-between px-3 pt-2">
                  <span className="text-caption font-medium text-[var(--lx-fg-muted)]">Recent</span>
                  <button
                    type="button"
                    onClick={clear}
                    aria-label="Clear recent pages"
                    className="inline-flex h-6 min-w-6 items-center justify-center rounded-2 px-1.5 text-caption text-[var(--lx-fg-muted)] transition-colors hover:text-[var(--lx-fg)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--lx-ring)]"
                  >
                    Clear
                  </button>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
          <ComboboxList className="max-h-72 px-1 py-1">
            {(group: Group) => (
              <ComboboxGroup key={group.value} items={group.items}>
                <ComboboxLabel className={group.value === 'All pages' ? 'px-2.5 pt-2 pb-1 text-caption text-[var(--lx-fg-muted)]' : 'sr-only'}>
                  {group.value === 'Recent' ? 'Recent pages' : group.value}
                </ComboboxLabel>
                <ComboboxCollection>
                  {(entry: PageEntry) => (
                    <ComboboxItem
                      key={entry.href}
                      value={entry}
                      className="justify-between gap-3 pr-2"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        {group.value === 'Recent' ? <Clock aria-hidden className="size-3.5 text-[var(--lx-fg-subtle)]" /> : null}
                        <span className="truncate">{entry.label}</span>
                      </span>
                      <span className="shrink-0 text-body-sm text-[var(--lx-fg-muted)]">{entry.hint}</span>
                    </ComboboxItem>
                  )}
                </ComboboxCollection>
              </ComboboxGroup>
            )}
          </ComboboxList>
          <ComboboxEmpty className="flex px-4 py-6 empty:hidden">No page matches “{query.trim()}”.</ComboboxEmpty>
        </Combobox>
      </div>
    </MotionConfig>
  )
}
