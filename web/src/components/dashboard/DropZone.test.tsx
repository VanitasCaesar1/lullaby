// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { acceptsFile, DropThumb, DropZone, previewableSrc, useFileDropGuard } from './DropZone'

const motion = vi.hoisted(() => ({ reduce: false }))
vi.mock('motion/react', async (orig) => ({ ...(await orig<typeof import('motion/react')>()), useReducedMotion: () => motion.reduce }))

afterEach(() => { cleanup(); motion.reduce = false })

const carry = (file?: File) => ({ dataTransfer: { types: ['Files'], files: file ? [file] : [], dropEffect: 'none' } })
const zone = (props: { disabled?: boolean; onFile?: (f: File) => void } = {}) => {
  render(
    <DropZone accept="image/*" label="logo" disabled={props.disabled} onFile={props.onFile ?? (() => {})} onReject={() => {}}>
      <span>row</span>
    </DropZone>,
  )
  return screen.getByText('row').parentElement!
}

describe('acceptsFile', () => {
  it('matches a wildcard type, an exact type and an extension the way the file input does', () => {
    expect(acceptsFile({ name: 'a.svg', type: 'image/svg+xml' }, 'image/*')).toBe(true)
    expect(acceptsFile({ name: 'a.txt', type: 'text/plain' }, 'image/*')).toBe(false)
    expect(acceptsFile({ name: 'Brand.WOFF2', type: '' }, '.woff2,.woff,font/woff2,font/woff')).toBe(true)
    expect(acceptsFile({ name: 'brand.ttf', type: 'font/ttf' }, '.woff2,.woff,font/woff2,font/woff')).toBe(false)
    expect(acceptsFile({ name: 'x', type: 'font/woff' }, '.woff2,.woff,font/woff2,font/woff')).toBe(true)
  })
})

describe('DropZone', () => {
  it('takes the drop on a busy row so the browser does not open the file, and ignores it', () => {
    const onFile = vi.fn()
    const el = zone({ disabled: true, onFile })
    const file = new File(['x'], 'logo.png', { type: 'image/png' })
    expect(fireEvent.dragEnter(el, carry(file))).toBe(false)
    expect(fireEvent.dragOver(el, carry(file))).toBe(false)
    expect(el.hasAttribute('data-over')).toBe(false)
    expect(fireEvent.drop(el, carry(file))).toBe(false)
    expect(onFile).not.toHaveBeenCalled()
  })

  it('with reduced motion shows the outline and caption but does not grow the row', async () => {
    motion.reduce = true
    const el = zone()
    fireEvent.dragEnter(el, carry())
    fireEvent.dragOver(el, { ...carry(), clientX: 500, clientY: 500 })
    expect(el.hasAttribute('data-over')).toBe(true)
    expect(screen.getAllByText('Drop to upload logo').length).toBeGreaterThan(0)
    await new Promise((r) => setTimeout(r, 80))
    expect(el.style.transform).not.toMatch(/scale\(1\.0/)
  })

  it('without reduced motion grows the row while a file is over it', async () => {
    const el = zone()
    fireEvent.dragEnter(el, carry())
    await waitFor(() => expect(el.style.transform).toMatch(/scale\(1\.0/))
  })
})

describe('previewableSrc', () => {
  it('shows web, blob, image-data and same-site addresses, and nothing else', () => {
    expect(previewableSrc('https://cdn.example.com/logo.svg')).toBe('https://cdn.example.com/logo.svg')
    expect(previewableSrc('blob:http://localhost/1')).toBe('blob:http://localhost/1')
    expect(previewableSrc('data:image/png;base64,AAAA')).toBe('data:image/png;base64,AAAA')
    expect(previewableSrc('/branding/logo.png')).toBe('/branding/logo.png')
    expect(previewableSrc('javascript:alert(1)')).toBeNull()
    expect(previewableSrc('data:text/html,<script>')).toBeNull()
    expect(previewableSrc('//evil.example/x.png')).toBeNull()
    expect(previewableSrc('')).toBeNull()
  })

  it('shows the placeholder for an address it will not preview', () => {
    render(<DropThumb src="javascript:alert(1)" fresh={0} className="size-9"><span>placeholder</span></DropThumb>)
    expect(screen.getByText('placeholder')).toBeTruthy()
    expect(document.querySelector('img')).toBeNull()
  })
})

describe('DropThumb', () => {
  it('keeps the grain canvas hidden with reduced motion', () => {
    motion.reduce = true
    const { container } = render(<DropThumb src="blob:x" fresh={1} className="">i</DropThumb>)
    fireEvent.load(container.querySelector('img')!)
    expect(container.querySelector('canvas')!.hidden).toBe(true)
  })
})

describe('useFileDropGuard', () => {
  it('stops the browser opening a file dropped outside any zone, and leaves other drops alone', () => {
    const Probe = () => { useFileDropGuard(); return null }
    render(<Probe />)
    expect(fireEvent.drop(document.body, carry())).toBe(false)
    expect(fireEvent.dragOver(document.body, carry())).toBe(false)
    expect(fireEvent.drop(document.body, { dataTransfer: { types: ['text/plain'], files: [] } })).toBe(true)
  })
})
