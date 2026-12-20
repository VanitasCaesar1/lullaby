import type { PageEntry } from '@/components/shell/QuickSearch'

/** Where each browser keeps the pages last opened from the quick search: hrefs only. */
export const RECENT_KEY = 'lullaby.quick-search.recent'
/** How many pages the list keeps. */
export const RECENT_MAX = 5

/** The hrefs saved in this browser, newest first. Anything unreadable, or storage that throws, is an empty list. */
export function readRecent(): string[] {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem(RECENT_KEY) ?? '[]')
    if (!Array.isArray(parsed)) return []
    return dedupe(parsed.filter((h): h is string => typeof h === 'string')).slice(0, RECENT_MAX)
  } catch {
    return []
  }
}

function writeRecent(hrefs: string[]) {
  try {
    if (hrefs.length === 0) window.localStorage.removeItem(RECENT_KEY)
    else window.localStorage.setItem(RECENT_KEY, JSON.stringify(hrefs))
  } catch {
    // Private mode or a full disk: the list lives for this visit only.
  }
}

const dedupe = (hrefs: string[]) => hrefs.filter((h, i) => hrefs.indexOf(h) === i)

/** The list with this page first: an earlier copy is dropped, and only the newest five stay. */
export function withRecent(list: string[], href: string): string[] {
  return [href, ...list.filter((h) => h !== href)].slice(0, RECENT_MAX)
}

/** Remembers a page just opened from the quick search and returns the new list. A failed write still returns it. */
export function addRecent(href: string): string[] {
  const next = withRecent(readRecent(), href)
  writeRecent(next)
  return next
}

/** Forgets every recent page. */
export function clearRecent() {
  writeRecent([])
}

/** The saved pages the person can still open, in saved order. A page they have lost access to is left out. */
export function recentEntries(hrefs: string[], entries: PageEntry[]): PageEntry[] {
  const byHref = new Map(entries.map((e) => [e.href, e]))
  return hrefs.flatMap((h) => byHref.get(h) ?? [])
}
