'use client'

// Adapted from Pin UI's Luna Hero's navbar (https://www.pinui.xyz, MIT licence).

import { useSearchContext } from 'fumadocs-ui/contexts/search'
import Link from 'next/link'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import type { KeyboardEvent as ReactKeyboardEvent, MouseEvent as ReactMouseEvent } from 'react'
import type { NavGroup } from '@/lib/nav-groups'
import { ArrowIcon, CaretIcon, CloseIcon, GitHubIcon, MenuIcon, SearchIcon } from './icons'
import styles from './landing.module.css'

/** How long the pointer may leave the Docs button or its panel before the panel closes. */
const hoverDelay = 150

/**
 * The Docs link and its mega menu: one column per docs group, each with its first pages. A disclosure, not an ARIA
 * menu: the trigger holds `aria-expanded`, the panel is a plain list of links, so Tab walks them in reading order. The
 * trigger is a real link to /docs, so without JavaScript, or with a middle click, it still goes there; with JavaScript
 * a plain click, Enter or Space opens the panel, and a mouse hovering opens it too. A panel opened by hover closes when
 * the pointer leaves; one opened by a click stays until Escape, a click outside or Tab out of it. Escape puts focus
 * back on the trigger. Closed, the panel is `inert`, so nothing in it can take focus.
 */
export function DocsMenu({ groups }: { groups: NavGroup[] }) {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLAnchorElement>(null)
  /** Why the panel is open: a hover can close it again, a click keeps it open. */
  const how = useRef<'hover' | 'click' | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  const panelId = useId()

  const clear = () => clearTimeout(timer.current)
  const close = useCallback(() => {
    clearTimeout(timer.current)
    how.current = null
    setOpen(false)
  }, [])
  const hoverOpen = () => {
    clear()
    if (open) return
    timer.current = setTimeout(() => {
      how.current = 'hover'
      setOpen(true)
    }, hoverDelay)
  }
  const hoverClose = () => {
    clear()
    if (how.current === 'click') return
    timer.current = setTimeout(() => {
      // Keep the panel while a keyboard user is inside it.
      if (root.current?.contains(document.activeElement)) return
      close()
    }, hoverDelay)
  }
  const toggle = () => {
    clear()
    if (open && how.current === 'click') {
      close()
    } else {
      // Closed, or open by hover: a click makes it stay.
      how.current = 'click'
      setOpen(true)
    }
  }
  const onTriggerClick = (event: ReactMouseEvent) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    toggle()
  }
  const onTriggerKey = (event: ReactKeyboardEvent) => {
    if (event.key !== ' ') return
    event.preventDefault()
    toggle()
  }
  useEffect(() => clear, [])

  useEffect(() => {
    if (!open) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      close()
      // Only bring focus back when it was in the menu: Escape in the search dialog must not move it to "Docs".
      if (root.current?.contains(document.activeElement)) button.current?.focus()
    }
    const onPointer = (event: PointerEvent) => {
      if (event.target instanceof Node && !root.current?.contains(event.target)) close()
    }
    document.addEventListener('keydown', onKey)
    document.addEventListener('pointerdown', onPointer)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('pointerdown', onPointer)
    }
  }, [open, close])

  return (
    <div
      ref={root}
      className={styles.docsMenu}
      onPointerEnter={(event) => event.pointerType === 'mouse' && hoverOpen()}
      onPointerLeave={(event) => event.pointerType === 'mouse' && hoverClose()}
      onBlur={(event) => {
        // A null relatedTarget is a click on page chrome or a browser that gives buttons no focus; the pointerdown
        // handler covers real clicks outside.
        if (event.relatedTarget instanceof Node && !root.current?.contains(event.relatedTarget)) close()
      }}
    >
      <Link
        ref={button}
        href="/docs"
        className={styles.docsButton}
        aria-expanded={open}
        aria-controls={panelId}
        onClick={onTriggerClick}
        onKeyDown={onTriggerKey}
      >
        Docs
        <CaretIcon className={styles.caret} />
      </Link>
      <div id={panelId} className={styles.mega} data-open={open || undefined} inert={!open} role="group" aria-label="Documentation">
        <div className={styles.megaGrid}>
          {groups.map((group) => (
            <div key={group.href} className={styles.megaGroup}>
              <div className={styles.megaTitle}>
                <Link href={group.href} onClick={close}>
                  {group.title}
                </Link>
              </div>
              <ul>
                {group.pages.map((page) => (
                  <li key={page.href}>
                    <Link href={page.href} onClick={close}>
                      {page.title}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
        <Link href="/docs" className={styles.megaAll} onClick={close}>
          All documentation <ArrowIcon />
        </Link>
      </div>
    </div>
  )
}

/**
 * Opens Fumadocs' own search dialog (the one the docs pages use, which also answers Cmd K and Ctrl K on this page).
 * The hint shows Cmd on a Mac and Ctrl elsewhere, chosen after mount so the static page matches what hydrates.
 */
export function SearchButton() {
  const { setOpenSearch } = useSearchContext()
  const [mac, setMac] = useState(false)
  useEffect(() => {
    const platform = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform
    setMac(/mac|iphone|ipad/i.test(platform || navigator.userAgent))
  }, [])
  return (
    <button
      type="button"
      className={styles.searchButton}
      aria-label="Search the docs"
      aria-keyshortcuts="Control+K Meta+K"
      onClick={() => setOpenSearch(true)}
    >
      <SearchIcon />
      <span className={styles.searchText}>Search</span>
      <kbd className={styles.searchKey} aria-hidden>
        {mac ? '⌘K' : 'Ctrl K'}
      </kbd>
    </button>
  )
}

/**
 * The menu button and the sheet it opens, under 640px. The sheet is a native modal `<dialog>`: the browser traps focus,
 * closes on Escape and returns focus to the button. A tap on the dimmed side closes it, as does any link inside and a
 * window that grows past the breakpoint. Each docs group folds into a `<details>`, so the long list stays short.
 */
export function MobileMenu({
  groups,
  roadmapHref,
  repositoryHref,
  quickStartHref,
}: {
  groups: NavGroup[]
  roadmapHref: string
  repositoryHref: string
  quickStartHref: string
}) {
  const sheet = useRef<HTMLDialogElement>(null)
  const close = () => sheet.current?.close()

  useEffect(() => {
    const wide = window.matchMedia('(min-width: 640px)')
    const onChange = () => wide.matches && sheet.current?.close()
    wide.addEventListener('change', onChange)
    return () => wide.removeEventListener('change', onChange)
  }, [])

  return (
    <>
      <button
        type="button"
        className={styles.menuButton}
        aria-label="Open the menu"
        aria-haspopup="dialog"
        onClick={() => sheet.current?.showModal()}
      >
        <MenuIcon />
      </button>
      <dialog
        ref={sheet}
        className={styles.sheet}
        aria-label="Menu"
        onClick={(event) => event.target === sheet.current && close()}
      >
        <div className={styles.sheetHead}>
          <span className={styles.sheetTitle}>Menu</span>
          <button type="button" className={styles.menuButton} aria-label="Close the menu" onClick={close}>
            <CloseIcon />
          </button>
        </div>
        <nav className={styles.sheetNav}>
          <Link href={quickStartHref} className={`${styles.btn} ${styles.btnCream} ${styles.sheetCta}`} onClick={close}>
            Quick start
          </Link>
          {groups.map((group) => (
            <details key={group.href} className={styles.sheetGroup}>
              <summary>
                {group.title}
                <CaretIcon className={styles.caret} />
              </summary>
              <ul>
                {group.pages.map((page) => (
                  <li key={page.href}>
                    <Link href={page.href} onClick={close}>
                      {page.title}
                    </Link>
                  </li>
                ))}
                <li>
                  <Link href={group.href} className={styles.sheetMore} onClick={close}>
                    Open {group.title}
                  </Link>
                </li>
              </ul>
            </details>
          ))}
          <ul className={styles.sheetLinks}>
            <li>
              <a href={roadmapHref}>Roadmap</a>
            </li>
            <li>
              <a href={repositoryHref}>
                <GitHubIcon /> GitHub
              </a>
            </li>
          </ul>
        </nav>
      </dialog>
    </>
  )
}
