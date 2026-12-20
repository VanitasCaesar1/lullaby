// @vitest-environment jsdom
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { AppBrandingView, BrandPreviewAnswer, BrandSettings, DeploymentBrandingView } from '@/lib/brandEditor'
import { AdminApiError } from '@/lib/api-helpers'

const api = vi.hoisted(() => ({
  getBranding: vi.fn(), saveBranding: vi.fn(), resetBranding: vi.fn(), getAppBranding: vi.fn(), saveAppBranding: vi.fn(),
  resetAppBranding: vi.fn(), uploadBrandAsset: vi.fn(), previewBranding: vi.fn(), previewAppBranding: vi.fn(),
}))
const clients = vi.hoisted(() => ({ list: vi.fn() }))

vi.mock('@/lib/api-helpers', async (original) => ({ ...(await original<object>()), ...api }))
vi.mock('@/lib/api', async (original) => ({ ...(await original<object>()), clientApi: clients }))
vi.mock('@/components/dashboard/StepUpFields', () => ({
  useStepUp: () => ({ ready: true, collect: async () => 'proof-1', answer: async () => ({ proof: 'proof-1' }), fields: null }),
}))

import Branding from './Branding'

beforeAll(() => {
  // jsdom has no layout: the preview's fit-to-width reads a width of 0.
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver
})
afterEach(() => { cleanup(); vi.resetAllMocks() })

const view = (over: Partial<DeploymentBrandingView> = {}): DeploymentBrandingView => ({
  settings: {},
  texts: {},
  defaults: { product_name: 'Lullaby' },
  resolved: { product_name: 'Lullaby' },
  warnings: [],
  text_keys: [{ key: 'sign_in.title', group: 'Sign in', label: 'Heading', default: 'Sign in', placeholders: ['{product}', '{app}'] }],
  fonts: [{ id: 'default', label: 'Instrument Sans and Fraunces (bundled)', stack: '' }, { id: 'serif', label: 'Serif', stack: '' }],
  updated_at: null,
  ...over,
})

/** Twelve steps with `nine` at step 9, as the server's scales carry them. */
const steps = (nine: string, alpha = false) =>
  Array.from({ length: 12 }, (_, i) => (i === 8 && !alpha ? nine : `#${(i + 16).toString(16).repeat(3)}${alpha ? '80' : ''}`))
const schemeOf = (nine: string, onSolid: string) => ({
  accent: { solid: steps(nine), alpha: steps(nine, true) },
  gray: { solid: steps('#777777'), alpha: steps('#777777', true) },
  on_solid: onSolid,
})

/** The server's preview answer for `settings`: its step 9 is the primary given, and nothing is refused. */
function answerFor(settings: BrandSettings, over: Partial<BrandPreviewAnswer> = {}): BrandPreviewAnswer {
  const primary = settings.primary_color ?? '#2b3fd0'
  return {
    resolved: {
      product_name: settings.product_name ?? 'Lullaby',
      colors: { primary, on_primary: '#ffffff', primary_dark: '#8fa2ff', on_primary_dark: '#1a1a22' },
      scales: { light: schemeOf(primary, '#ffffff'), dark: schemeOf('#8fa2ff', '#1a1a22') },
    },
    warnings: [], gate: [], css_warnings: [], css_refused: [],
    ...over,
  }
}

function renderAt(url = '/dashboard/branding') {
  clients.list.mockResolvedValue([{ client_id: 'notes', client_name: 'Notes' }])
  if (!api.previewBranding.getMockImplementation()) api.previewBranding.mockImplementation(async (settings: BrandSettings) => answerFor(settings))
  if (!api.previewAppBranding.getMockImplementation()) api.previewAppBranding.mockImplementation(async (_id: string, settings: BrandSettings) => answerFor(settings))
  return render(<MemoryRouter initialEntries={[url]}><Branding /></MemoryRouter>)
}

const preview = () => screen.getByRole('img', { name: /Preview of the sign-in page/ })

describe('Branding', () => {
  it('previews every edit before anything is saved', async () => {
    api.getBranding.mockResolvedValue(view())
    renderAt()
    expect(await screen.findByText('Product name and logo')).toBeTruthy()
    expect(within(preview()).getByText('Lullaby')).toBeTruthy()

    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme' } })
    fireEvent.change(screen.getByPlaceholderText('Sign in'), { target: { value: 'Welcome to {product}' } })
    fireEvent.change(screen.getByLabelText('Primary: pick'), { target: { value: '#0b1f4d' } })
    expect(within(preview()).getByText('Acme')).toBeTruthy()
    expect(within(preview()).getByText('Welcome to Acme')).toBeTruthy()
    const frame = preview().querySelector('.sf') as HTMLElement
    // The colours are the server's: the frame wears the scales it resolved for the draft.
    await waitFor(() => expect(frame.style.getPropertyValue('--b-accent-9')).toBe('#0b1f4d'))
    expect(api.previewBranding).toHaveBeenLastCalledWith({ product_name: 'Acme', primary_color: '#0b1f4d' })
    expect(api.saveBranding).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('radio', { name: 'Split' }))
    expect(frame.getAttribute('data-layout')).toBe('split')
    fireEvent.click(within(screen.getByRole('radiogroup', { name: 'Theme' })).getByRole('radio', { name: 'Dark' }))
    expect(preview().firstElementChild?.className).toContain('dark')
    fireEvent.click(screen.getByRole('radio', { name: 'Phone' }))
    expect((preview().firstElementChild as HTMLElement).style.width).toBe('390px')
  })

  it('publishes with a proof and only the fields that were set', async () => {
    api.getBranding.mockResolvedValue(view())
    api.saveBranding.mockImplementation(async (body) => view({ settings: body.settings, texts: body.texts, updated_at: '2026-11-27T05:00:00Z' }))
    renderAt()
    await screen.findByText('Product name and logo')
    const publish = screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement
    expect(publish.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme' } })
    fireEvent.click(screen.getByRole('button', { name: 'Publish' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Publish' }))
    await waitFor(() => expect(api.saveBranding).toHaveBeenCalledWith({ settings: { product_name: 'Acme' }, texts: {} }, 'proof-1'))
    await waitFor(() => expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true))
  })

  it('does not ask for a proof while a field would be refused', async () => {
    api.getBranding.mockResolvedValue(view())
    renderAt()
    await screen.findByText('Product name and logo')
    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme: ID' } })
    expect(await screen.findByText('No colon: authenticator apps show the name before one')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('warns about a colour that is hard to read, as the server measures it', async () => {
    api.getBranding.mockResolvedValue(view())
    api.previewBranding.mockImplementation(async (settings: BrandSettings) => answerFor(settings, settings.primary_color
      ? { warnings: [{ field: 'primary_color', message: 'This colour has a contrast of 1.1:1 with the card; buttons need 3:1 to stand out' }] }
      : {}))
    renderAt()
    await screen.findByText('Colours')
    fireEvent.change(screen.getByLabelText('Primary: pick'), { target: { value: '#f5f5f5' } })
    expect(await screen.findByText('Hard to read')).toBeTruthy()
    expect(screen.getByText(/contrast of 1.1:1 with the card/)).toBeTruthy()
  })

  it('shows the contrast gate\'s refusal with a one-click fix, and publishes nothing until it passes', async () => {
    api.getBranding.mockResolvedValue(view())
    api.previewBranding.mockImplementation(async (settings: BrandSettings) => answerFor(settings, settings.background_color === '#9aa0b0'
      ? { gate: [{ field: 'background_color', message: 'Links in this colour reach 2.9:1 against the page; they need 4.5:1', ratio: 2.9, required: 4.5, suggestion: '#e4e6ec' }] }
      : {}))
    renderAt()
    await screen.findByText('Colours')
    const page = screen.getByLabelText('Page background: pick')
    fireEvent.change(page, { target: { value: '#9aa0b0' } })
    expect(await screen.findByText('Can\'t publish these colours')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Use #e4e6ec' }))
    expect((page as HTMLInputElement).value).toBe('#e4e6ec')
    await waitFor(() => expect(screen.queryByText('Can\'t publish these colours')).toBeNull())
    expect((screen.getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('shows a refusal that comes back at save time where the preview\'s would be', async () => {
    api.getBranding.mockResolvedValue(view())
    api.saveBranding.mockRejectedValue(new AdminApiError(400, 'background_color: Links in this colour reach 2.9:1 against the page; they need 4.5:1', {
      error: 'contrast_too_low',
      message: 'background_color: Links in this colour reach 2.9:1 against the page; they need 4.5:1',
      problems: [{ field: 'background_color', message: 'Links in this colour reach 2.9:1 against the page; they need 4.5:1', ratio: 2.9, required: 4.5, suggestion: '#e4e6ec' }],
    }))
    renderAt()
    await screen.findByText('Colours')
    fireEvent.change(screen.getByLabelText('Product name'), { target: { value: 'Acme' } })
    fireEvent.click(screen.getByRole('button', { name: 'Publish' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Publish' }))
    expect(await screen.findByText('Can\'t publish these colours')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Use #e4e6ec' })).toBeTruthy()
  })

  it('lists the custom CSS rules the part contract refuses, with the part to use', async () => {
    api.getBranding.mockResolvedValue(view({
      settings: { custom_css: '.sf__card { box-shadow: none; }' },
      css_warnings: [{ line: 1, found: '.sf__card', message: 'Select the card by its part.', replacement: '[data-lx-part="card"]' }],
    }))
    api.previewBranding.mockImplementation(async (settings: BrandSettings) => answerFor(settings, {
      css_warnings: [{ line: 1, found: '.sf__card', message: 'Select the card by its part.', replacement: '[data-lx-part="card"]' }],
    }))
    renderAt()
    expect(await screen.findByText('Rules a later release refuses')).toBeTruthy()
    expect(screen.getByText('[data-lx-part="card"]')).toBeTruthy()
    expect(screen.queryByText('Can\'t publish this stylesheet')).toBeNull()
  })

  it('sets density, the card and motion on the preview', async () => {
    api.getBranding.mockResolvedValue(view())
    renderAt()
    await screen.findByText('Layout and type')
    const frame = preview().querySelector('.sf') as HTMLElement
    expect([frame.dataset.density, frame.dataset.elevation, frame.dataset.motion]).toEqual(['default', 'raised', 'on'])
    fireEvent.click(screen.getByRole('radio', { name: 'Compact' }))
    fireEvent.click(screen.getByRole('radio', { name: 'Flush' }))
    fireEvent.click(within(screen.getByRole('radiogroup', { name: 'Motion' })).getByRole('radio', { name: 'Off' }))
    expect([frame.dataset.density, frame.dataset.elevation, frame.dataset.motion]).toEqual(['compact', 'flush', 'off'])
  })

  it('edits an app over what it inherits and can hand it back to the deployment', async () => {
    api.getBranding.mockResolvedValue(view())
    const app: AppBrandingView = {
      client_id: 'notes', app_name: 'Notes', settings: { primary_color: '#0f766e' }, resolved: {}, warnings: [], updated_at: '2026-11-27T05:00:00Z',
      inherited: { product_name: 'Lullaby', display_name: 'Notes', app_name: 'Notes', client_id: 'notes' },
    }
    api.getAppBranding.mockResolvedValue(app)
    api.resetAppBranding.mockResolvedValue({ ...app, settings: {}, updated_at: null })
    renderAt('/dashboard/branding?app=notes')
    expect(await screen.findByText('Name and logo')).toBeTruthy()
    expect(api.getAppBranding).toHaveBeenCalledWith('notes')
    await waitFor(() => expect(api.previewAppBranding).toHaveBeenCalledWith('notes', { primary_color: '#0f766e' }))
    expect(screen.queryByText('Sign in', { selector: 'summary' })).toBeNull()
    expect(within(preview()).getByText('Notes')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Use deployment branding/ }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Remove app branding' }))
    await waitFor(() => expect(api.resetAppBranding).toHaveBeenCalledWith('notes', 'proof-1'))
  })

  it('uploads a logo and uses its address', async () => {
    api.getBranding.mockResolvedValue(view())
    const url = `/branding/assets/${'a'.repeat(64)}.png`
    api.uploadBrandAsset.mockResolvedValue({ id: 'a'.repeat(64), url, content_type: 'image/png', byte_size: 68, created_at: '', in_use: false })
    renderAt()
    await screen.findByText('Product name and logo')
    const input = screen.getByRole('button', { name: 'Upload logo' }).parentElement!.querySelector('input[type=file]') as HTMLInputElement
    const file = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'logo.png', { type: 'image/png' })
    fireEvent.change(input, { target: { files: [file] } })
    await waitFor(() => expect(api.uploadBrandAsset).toHaveBeenCalledWith(file))
    await waitFor(() => expect(within(preview()).getAllByRole('img', { name: 'Lullaby' }).some((img) => img.getAttribute('src') === url)).toBe(true))
  })

  describe('drop zone', () => {
    const zoneOf = () => screen.getByRole('button', { name: 'Upload logo' }).parentElement!
    const carry = (file: File) => ({ dataTransfer: { types: ['Files'], files: [file], dropEffect: 'none' } })

    it('pulls the row in while a file is over it and lets go when it leaves', async () => {
      api.getBranding.mockResolvedValue(view())
      renderAt()
      await screen.findByText('Product name and logo')
      const zone = zoneOf()
      const file = new File([new Uint8Array([1])], 'logo.png', { type: 'image/png' })
      expect(zone.hasAttribute('data-over')).toBe(false)
      fireEvent.dragEnter(zone, carry(file))
      expect(zone.hasAttribute('data-over')).toBe(true)
      expect(screen.getAllByText('Drop to upload logo').length).toBeGreaterThan(0)
      fireEvent.dragLeave(zone, carry(file))
      expect(zone.hasAttribute('data-over')).toBe(false)
    })

    it('ignores a drag that carries no files', async () => {
      api.getBranding.mockResolvedValue(view())
      renderAt()
      await screen.findByText('Product name and logo')
      fireEvent.dragEnter(zoneOf(), { dataTransfer: { types: ['text/plain'], files: [] } })
      expect(zoneOf().hasAttribute('data-over')).toBe(false)
    })

    it('uploads a dropped image through the same call as the button', async () => {
      api.getBranding.mockResolvedValue(view())
      const url = `/branding/assets/${'b'.repeat(64)}.png`
      api.uploadBrandAsset.mockResolvedValue({ id: 'b'.repeat(64), url, content_type: 'image/png', byte_size: 4, created_at: '', in_use: false })
      renderAt()
      await screen.findByText('Product name and logo')
      const file = new File([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], 'logo.png', { type: 'image/png' })
      fireEvent.dragEnter(zoneOf(), carry(file))
      fireEvent.drop(zoneOf(), carry(file))
      await waitFor(() => expect(api.uploadBrandAsset).toHaveBeenCalledWith(file))
      expect(zoneOf().hasAttribute('data-over')).toBe(false)
      await waitFor(() => expect(within(preview()).getAllByRole('img', { name: 'Lullaby' }).some((img) => img.getAttribute('src') === url)).toBe(true))
    })

    it('refuses a dropped file the input would not accept, without calling the server', async () => {
      api.getBranding.mockResolvedValue(view())
      renderAt()
      await screen.findByText('Product name and logo')
      const file = new File(['x'], 'notes.txt', { type: 'text/plain' })
      fireEvent.drop(zoneOf(), carry(file))
      expect(await screen.findByText('Drop an image file.')).toBeTruthy()
      expect(api.uploadBrandAsset).not.toHaveBeenCalled()
    })
  })
})
