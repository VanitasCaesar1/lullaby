// @vitest-environment jsdom
import { useState } from 'react'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { navSections, visibleNavSections, type NavSection } from './nav'
import { matchesPage, pageEntries, QuickSearch, QuickSearchButton, useQuickSearchShortcut } from './QuickSearch'
import { RECENT_KEY } from '@/lib/quickSearchRecent'
import type { Capabilities } from '@/lib/consoleRoles'

// Node 26 ships its own localStorage that shadows jsdom's, so these tests use a plain in-memory one.
function memoryStorage(overrides: Partial<Storage> = {}): Storage {
  const data = new Map<string, string>()
  return {
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => void data.set(k, v),
    removeItem: (k: string) => void data.delete(k),
    clear: () => data.clear(),
    key: () => null,
    get length() { return data.size },
    ...overrides,
  } as Storage
}
beforeEach(() => { vi.stubGlobal('localStorage', memoryStorage()) })
beforeAll(() => {
  window.matchMedia ??= ((query: string) => ({
    matches: false, media: query, onchange: null,
    addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const caps = Object.fromEntries(
  ['stats.read', 'analytics.read', 'users.read', 'organizations.list', 'clients.read', 'access_catalog.read', 'developer_scopes.read',
    'authz.read', 'security_events.read', 'sessions.read', 'signing_keys.read', 'management_keys.read', 'secrets.read', 'audit.read',
    'webhooks.read', 'branding.read', 'messaging.read', 'providers.read', 'settings.read'].map((c) => [c, 'read_only']),
) as Capabilities

function Harness({ sections, go }: { sections: NavSection[]; go: (href: string) => void }) {
  const [open, setOpen] = useState(false)
  useQuickSearchShortcut(open, setOpen)
  return (
    <>
      <input aria-label="Some field" />
      <div contentEditable suppressContentEditableWarning role="textbox" aria-label="Some editor" />
      <QuickSearchButton onClick={() => setOpen(true)} />
      <QuickSearch open={open} onOpenChange={setOpen} sections={sections} onGo={go} />
    </>
  )
}
const admin = visibleNavSections(navSections, true, 'admin', caps)
const searchField = () => screen.findByRole('combobox', { name: 'Search pages' })
const press = (target: Element | Document, init: KeyboardEventInit) => fireEvent.keyDown(target, init)

describe('the page entries', () => {
  it('lists every page of the sections given, with its tab and section as a hint', () => {
    const entries = pageEntries(admin)
    expect(entries).toHaveLength(39)
    expect(entries.find((e) => e.href === '/dashboard/users')).toMatchObject({ label: 'Users', hint: 'Console · People' })
    expect(entries.find((e) => e.href === '/dashboard/security')).toMatchObject({ label: 'Security', hint: 'Security' })
    expect(entries.find((e) => e.href === '/dashboard/audit')).toMatchObject({ hint: 'Security · Activity' })
    expect(entries.find((e) => e.href === '/account/profile')).toMatchObject({ label: 'My profile', hint: 'Your account' })
  })

  it('lists only the account pages for a person who is not a console member', () => {
    const entries = pageEntries(visibleNavSections(navSections, false, 'user', null))
    expect(entries.every((e) => e.href.startsWith('/account/'))).toBe(true)
  })

  it('matches every word typed against the name or where the page sits', () => {
    const users = { href: '/dashboard/users', label: 'Users', hint: 'Console · People' }
    expect(matchesPage(users, 'USER')).toBe(true)
    expect(matchesPage(users, 'people users')).toBe(true)
    expect(matchesPage(users, 'sessions')).toBe(false)
    expect(matchesPage(users, '  ')).toBe(true)
  })
})

describe('the quick search', () => {
  it('opens on Ctrl+K and closes on Escape', async () => {
    render(<Harness sections={admin} go={() => {}} />)
    expect(screen.queryByRole('dialog')).toBeNull()
    press(document, { key: 'k', ctrlKey: true })
    expect(await screen.findByRole('dialog', { name: 'Search pages' })).toBeTruthy()
    press(await searchField(), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('opens on Cmd+K on a Mac, and ignores Ctrl+K there', async () => {
    vi.stubGlobal('navigator', { ...navigator, platform: 'MacIntel' })
    render(<Harness sections={admin} go={() => {}} />)
    press(document, { key: 'k', ctrlKey: true })
    expect(screen.queryByRole('dialog')).toBeNull()
    press(document, { key: 'k', metaKey: true })
    expect(await screen.findByRole('dialog')).toBeTruthy()
  })

  it('shows the shortcut in the button as the keyboard writes it', () => {
    render(<QuickSearchButton onClick={() => {}} />)
    expect(screen.getByRole('button', { name: /Search pages/ }).textContent).toContain('Ctrl K')
    cleanup()
    vi.stubGlobal('navigator', { ...navigator, platform: 'MacIntel' })
    render(<QuickSearchButton onClick={() => {}} />)
    expect(screen.getByRole('button', { name: /Search pages/ }).textContent).toContain('⌘K')
  })

  it('opens from the button', async () => {
    render(<Harness sections={admin} go={() => {}} />)
    fireEvent.click(screen.getByRole('button', { name: /Search pages/ }))
    expect(await searchField()).toBeTruthy()
  })

  it('leaves the shortcut alone while focus is in a field or an editor', () => {
    render(<Harness sections={admin} go={() => {}} />)
    const field = screen.getByLabelText('Some field')
    field.focus()
    press(field, { key: 'k', ctrlKey: true })
    expect(screen.queryByRole('dialog')).toBeNull()
    const editor = screen.getByLabelText('Some editor')
    Object.defineProperty(editor, 'isContentEditable', { value: true })
    editor.focus()
    press(editor, { key: 'k', ctrlKey: true })
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('filters the pages as you type and lists them as options', async () => {
    render(<Harness sections={admin} go={() => {}} />)
    press(document, { key: 'k', ctrlKey: true })
    const input = await searchField()
    expect(await screen.findAllByRole('option')).toHaveLength(39)
    fireEvent.change(input, { target: { value: 'sess' } })
    await waitFor(() => {
      const names = screen.getAllByRole('option').map((o) => o.textContent)
      expect(names.length).toBeGreaterThan(0)
      expect(names.length).toBeLessThan(39)
      expect(names.every((n) => /sess/i.test(n ?? ''))).toBe(true)
    })
    expect(within(screen.getByRole('listbox')).getAllByRole('option').some((o) => /Global sessions/.test(o.textContent ?? ''))).toBe(true)
  })

  it('opens the highlighted page on Enter and closes', async () => {
    const go = vi.fn()
    render(<Harness sections={admin} go={go} />)
    press(document, { key: 'k', ctrlKey: true })
    const input = await searchField()
    fireEvent.change(input, { target: { value: 'webhooks' } })
    await screen.findByRole('option', { name: /Webhooks/ })
    press(input, { key: 'Enter' })
    await waitFor(() => expect(go).toHaveBeenCalledWith('/dashboard/webhooks'))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('opens a page on a click', async () => {
    const go = vi.fn()
    render(<Harness sections={admin} go={go} />)
    press(document, { key: 'k', ctrlKey: true })
    await searchField()
    fireEvent.click(await screen.findByRole('option', { name: /Webhooks/ }))
    await waitFor(() => expect(go).toHaveBeenCalledWith('/dashboard/webhooks'))
  })

  it('moves the highlight with the arrow keys', async () => {
    const go = vi.fn()
    render(<Harness sections={admin} go={go} />)
    press(document, { key: 'k', ctrlKey: true })
    const input = await searchField()
    await screen.findAllByRole('option')
    const first = screen.getAllByRole('option')[0]!
    await waitFor(() => expect(first.hasAttribute('data-highlighted')).toBe(true))
    press(input, { key: 'ArrowDown' })
    await waitFor(() => expect(screen.getAllByRole('option')[1]!.hasAttribute('data-highlighted')).toBe(true))
    press(input, { key: 'Enter' })
    await waitFor(() => expect(go).toHaveBeenCalledWith(pageEntries(admin).find((e) => e.label === 'Analytics')!.href))
  })

  it('says so when no page matches, in the person\'s own words', async () => {
    render(<Harness sections={admin} go={() => {}} />)
    press(document, { key: 'k', ctrlKey: true })
    fireEvent.change(await searchField(), { target: { value: 'zzz' } })
    expect(await screen.findByText('No page matches “zzz”.')).toBeTruthy()
    expect(screen.queryAllByRole('option')).toEqual([])
  })

  it('offers only the pages this person can open', async () => {
    const support = visibleNavSections(navSections, true, 'support', { ...caps, 'authz.read': 'admin' })
    render(<Harness sections={support} go={() => {}} />)
    press(document, { key: 'k', ctrlKey: true })
    const input = await searchField()
    fireEvent.change(input, { target: { value: 'Permissions sync' } })
    expect(await screen.findByText(/No page matches/)).toBeTruthy()

    cleanup()
    render(<Harness sections={visibleNavSections(navSections, false, 'user', null)} go={() => {}} />)
    press(document, { key: 'k', ctrlKey: true })
    fireEvent.change(await searchField(), { target: { value: 'users' } })
    expect(await screen.findByText(/No page matches/)).toBeTruthy()
  })
})

describe('recent pages', () => {
  const open = async () => {
    press(document, { key: 'k', ctrlKey: true })
    return searchField()
  }

  it('remembers a page opened from the search and lists it first next time', async () => {
    const go = vi.fn()
    render(<Harness sections={admin} go={go} />)
    const input = await open()
    fireEvent.change(input, { target: { value: 'webhooks' } })
    press(input, { key: 'Enter' })
    await waitFor(() => expect(go).toHaveBeenCalledWith('/dashboard/webhooks'))
    expect(JSON.parse(window.localStorage.getItem(RECENT_KEY)!)).toEqual(['/dashboard/webhooks'])
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    await open()
    expect(await screen.findByText('Recent')).toBeTruthy()
    const options = await screen.findAllByRole('option')
    expect(options).toHaveLength(39)
    expect(options[0]!.textContent).toContain('Webhooks')
  })

  it('shows no Recent heading when nothing was opened, and hides it while typing', async () => {
    window.localStorage.setItem(RECENT_KEY, JSON.stringify(['/dashboard/users']))
    render(<Harness sections={admin} go={() => {}} />)
    const input = await open()
    expect(await screen.findByText('Recent')).toBeTruthy()
    fireEvent.change(input, { target: { value: 'users' } })
    await waitFor(() => expect(screen.queryByText('Recent')).toBeNull())
    cleanup()
    window.localStorage.clear()
    render(<Harness sections={admin} go={() => {}} />)
    await open()
    await screen.findAllByRole('option')
    expect(screen.queryByText('Recent')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Clear recent pages' })).toBeNull()
  })

  it('leaves out a recent page the person can no longer open', async () => {
    window.localStorage.setItem(RECENT_KEY, JSON.stringify(['/dashboard/gone']))
    render(<Harness sections={admin} go={() => {}} />)
    await open()
    expect(await screen.findAllByRole('option')).toHaveLength(39)
    expect(screen.queryByText('Recent')).toBeNull()
  })

  it('clears the list with Clear and keeps focus in the field', async () => {
    window.localStorage.setItem(RECENT_KEY, JSON.stringify(['/dashboard/users']))
    render(<Harness sections={admin} go={() => {}} />)
    const input = await open()
    fireEvent.click(await screen.findByRole('button', { name: 'Clear recent pages' }))
    expect(window.localStorage.getItem(RECENT_KEY)).toBeNull()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Clear recent pages' })).toBeNull())
    expect(document.activeElement).toBe(input)
  })

  it('still lists every page when storage throws', async () => {
    const deny = () => { throw new Error('denied') }
    vi.stubGlobal('localStorage', memoryStorage({ getItem: deny, setItem: deny, removeItem: deny }))
    const go = vi.fn()
    render(<Harness sections={admin} go={go} />)
    const input = await open()
    expect(await screen.findAllByRole('option')).toHaveLength(39)
    fireEvent.change(input, { target: { value: 'webhooks' } })
    await screen.findByRole('option', { name: /Webhooks/ })
    press(input, { key: 'Enter' })
    await waitFor(() => expect(go).toHaveBeenCalledWith('/dashboard/webhooks'))
  })

  it('returns focus to the search field on Escape', async () => {
    render(<Harness sections={admin} go={() => {}} />)
    const trigger = screen.getByRole('button', { name: /Search pages/ })
    fireEvent.click(trigger)
    press(await searchField(), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(document.activeElement).toBe(trigger))
  })

  it('returns focus to the page element it was opened from with the shortcut', async () => {
    render(<><button type="button">Page action</button><Harness sections={admin} go={() => {}} /></>)
    const action = screen.getByRole('button', { name: 'Page action' })
    action.focus()
    press(document, { key: 'k', ctrlKey: true })
    press(await searchField(), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(document.activeElement).toBe(action))
  })
})
