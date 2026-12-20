// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { addRecent, clearRecent, readRecent, recentEntries, RECENT_KEY, RECENT_MAX, withRecent } from './quickSearchRecent'

const page = (n: number) => ({ href: `/dashboard/p${n}`, label: `Page ${n}`, hint: 'Console' })

// Node 26 ships its own localStorage that shadows jsdom's, so each test gets a plain in-memory one.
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
afterEach(() => vi.unstubAllGlobals())

describe('recent pages', () => {
  it('starts empty and adds the newest first', () => {
    expect(readRecent()).toEqual([])
    addRecent('/a')
    expect(addRecent('/b')).toEqual(['/b', '/a'])
    expect(readRecent()).toEqual(['/b', '/a'])
  })

  it('stores hrefs only', () => {
    addRecent('/a')
    expect(window.localStorage.getItem(RECENT_KEY)).toBe('["/a"]')
  })

  it('moves a page opened again to the front instead of listing it twice', () => {
    ;['/a', '/b', '/c'].forEach(addRecent)
    expect(addRecent('/a')).toEqual(['/a', '/c', '/b'])
  })

  it('keeps the newest five', () => {
    expect(RECENT_MAX).toBe(5)
    for (let i = 1; i <= 7; i++) addRecent(`/p${i}`)
    expect(readRecent()).toEqual(['/p7', '/p6', '/p5', '/p4', '/p3'])
    expect(withRecent(['/a', '/b', '/c', '/d', '/e'], '/f')).toEqual(['/f', '/a', '/b', '/c', '/d'])
  })

  it('clears the list', () => {
    addRecent('/a')
    clearRecent()
    expect(readRecent()).toEqual([])
  })

  it('reads damaged data as an empty list and drops what is not a string', () => {
    window.localStorage.setItem(RECENT_KEY, '{not json')
    expect(readRecent()).toEqual([])
    window.localStorage.setItem(RECENT_KEY, '{"a":1}')
    expect(readRecent()).toEqual([])
    window.localStorage.setItem(RECENT_KEY, JSON.stringify(['/a', 3, null, '/a', '/b']))
    expect(readRecent()).toEqual(['/a', '/b'])
  })

  it('keeps only pages the person can still open, in saved order', () => {
    const entries = [page(1), page(2), page(3)]
    expect(recentEntries(['/dashboard/p3', '/dashboard/gone', '/dashboard/p1'], entries).map((e) => e.label)).toEqual(['Page 3', 'Page 1'])
    expect(recentEntries([], entries)).toEqual([])
  })

  it('does not throw when storage throws, and still returns the list', () => {
    const deny = () => { throw new Error('denied') }
    vi.stubGlobal('localStorage', memoryStorage({ getItem: deny, setItem: deny, removeItem: deny }))
    expect(readRecent()).toEqual([])
    expect(addRecent('/a')).toEqual(['/a'])
    expect(() => clearRecent()).not.toThrow()
  })
})
