// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest'
import { cleanup, render } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { InputGroup, InputGroupInput } from '@/components/shadcn/input-group'
import { CardHeader, SoftField } from '@/components/soft/soft-kit'
import { SuccessMessage } from '@/components/feedback/ErrorMessage'
import { DEFAULT_BRAND, type Brand } from '@/lib/branding'
import { OtherWays, SecurityNotice, StepHeader, SubmitButton } from '@/pages/auth/signin-parts'
import { SignInFrame } from './SignInFrame'

afterEach(cleanup)

/** The public part names, as the server's CSS contract lists them (crates/common/src/branding/css.rs `PARTS`). */
const PARTS = [
  'root', 'page', 'panel', 'card-box', 'card', 'card-header', 'logo', 'title', 'subtitle', 'card-body', 'field', 'label',
  'input', 'hint', 'error', 'button', 'divider', 'alt-methods', 'security', 'card-footer', 'footer-link',
  'language-picker', 'legal', 'skeleton', 'empty',
]

function frame(brand: Partial<Brand> = {}) {
  const b: Brand = { ...DEFAULT_BRAND, termsUrl: 'https://acme.example/terms', showPoweredBy: true, layout: 'split', ...brand }
  return render(
    <MemoryRouter>
      <SignInFrame brand={b} preview>
        <StepHeader title="Sign in">to continue</StepHeader>
        <SoftField label="Email" htmlFor="email" error="Couldn't find that account.">
          <InputGroup><InputGroupInput id="email" /></InputGroup>
        </SoftField>
        <Button className="w-full">Continue</Button>
        <Button loading>Busy</Button>
        <Input disabled aria-label="Off" />
        <OtherWays>
          <Button variant="outline">Sign in with SSO</Button>
          <Button variant="link">Create account</Button>
        </OtherWays>
        <SecurityNotice><p>This browser is signed in to a different account.</p></SecurityNotice>
      </SignInFrame>
    </MemoryRouter>,
  ).container
}

const part = (c: HTMLElement, name: string) => c.querySelectorAll(`[data-lx-part="${name}"]`)

describe('the hosted card\'s part API', () => {
  it('names the anatomy, and only with the contract\'s names', () => {
    const c = frame()
    for (const name of ['root', 'page', 'panel', 'card-box', 'logo', 'card', 'card-body', 'card-header', 'title', 'subtitle',
      'field', 'label', 'input', 'error', 'button', 'divider', 'alt-methods', 'security', 'card-footer', 'footer-link', 'legal']) {
      expect(part(c, name).length, name).toBeGreaterThan(0)
    }
    const used = new Set([...c.querySelectorAll('[data-lx-part]')].map((el) => el.getAttribute('data-lx-part')))
    for (const name of used) expect(PARTS, String(name)).toContain(name)
  })

  it('nests the parts as the anatomy draws them', () => {
    const c = frame()
    const root = part(c, 'root')[0]
    expect(root.querySelector('[data-lx-part="card-box"] [data-lx-part="card"] > [data-lx-part="card-body"]')).toBeTruthy()
    expect(part(c, 'card-footer')[0].querySelector('[data-lx-part="legal"]')?.textContent).toBe('Powered by Lullaby')
    // The field's box is one input part, not two.
    expect(part(c, 'field')[0].querySelectorAll('[data-lx-part="input"]').length).toBe(1)
  })

  it('shows states and button variants', () => {
    const c = frame()
    expect(part(c, 'field')[0].getAttribute('data-lx-state')).toBe('error')
    const variants = [...part(c, 'button')].map((b) => `${b.textContent}:${b.getAttribute('data-lx-variant')}:${b.getAttribute('data-lx-state') ?? ''}`)
    expect(variants).toEqual(expect.arrayContaining([
      'Continue:primary:', 'Busy:primary:loading', 'Sign in with SSO:secondary:', 'Create account:link:',
    ]))
    expect(c.querySelector('input[aria-label="Off"]')?.getAttribute('data-lx-state')).toBe('disabled')
  })

  it('marks the step\'s working button as loading, with its "…ing" label', () => {
    const c = render(<SubmitButton pending busy="Continuing…">Continue</SubmitButton>).container
    const button = part(c, 'button')[0]
    expect(button.getAttribute('data-lx-state')).toBe('loading')
    expect(button.getAttribute('aria-busy')).toBe('true')
    expect(button.textContent).toBe('Continuing…')
  })

  it('marks an outcome that worked as success', () => {
    const c = render(<><CardHeader title="Email verified" state="success" /><SuccessMessage>Saved.</SuccessMessage></>).container
    expect(part(c, 'card-header')[0].getAttribute('data-lx-state')).toBe('success')
    expect(c.querySelector('[data-lx-state="success"]:not([data-lx-part])')?.textContent).toBe('Saved.')
  })

  it('carries the brand\'s density, card and motion on the root', () => {
    const root = part(frame({ density: 'compact', elevation: 'flush', motion: 'off' }), 'root')[0] as HTMLElement
    expect([root.dataset.density, root.dataset.elevation, root.dataset.motion]).toEqual(['compact', 'flush', 'off'])
  })

  it('sets the public page id on the root and the internal step id on the card', () => {
    const c = render(
      <MemoryRouter>
        <SignInFrame brand={{ ...DEFAULT_BRAND }} preview page="sign-in" step="sign-in/password"><StepHeader title="Sign in" /></SignInFrame>
      </MemoryRouter>,
    ).container
    expect(part(c, 'root')[0].getAttribute('data-lx-page')).toBe('sign-in')
    expect(part(c, 'card')[0].getAttribute('data-lx-step')).toBe('sign-in/password')
    // The page id is on the root, never on the card (a selector scopes a part by it: `[data-lx-page] [data-lx-part]`).
    expect(part(c, 'card')[0].hasAttribute('data-lx-page')).toBe(false)
    expect(part(c, 'root')[0].hasAttribute('data-lx-step')).toBe(false)
  })

  it('puts the brand at the top of the card: a mark in the halo, a wide logo without one', () => {
    const c = frame()
    const logo = part(c, 'card')[0].querySelector(':scope > [data-lx-part="logo"]')
    expect(logo, 'the logo is the card\'s first part').toBe(part(c, 'card')[0].firstElementChild)
    expect(logo?.querySelectorAll('.sf__dots circle').length).toBe(18 + 24 + 30)
    expect(logo?.querySelector('.sf__dots')?.getAttribute('aria-hidden')).toBe('true')
    expect(logo?.textContent).toContain(DEFAULT_BRAND.name)

    const wide = part(frame({ logoUrl: 'https://acme.example/logo.svg' }), 'logo')[0]
    expect(wide.querySelector('.sf__halo')).toBeNull()
    expect(wide.querySelector('img')?.getAttribute('alt')).toBe(DEFAULT_BRAND.name)
  })

  it('plays the arrival on a live page only', () => {
    const preview = part(frame(), 'root')[0]
    expect(preview.hasAttribute('data-arrive')).toBe(false)
    const live = render(
      <MemoryRouter><SignInFrame brand={{ ...DEFAULT_BRAND }}><StepHeader title="Sign in" /></SignInFrame></MemoryRouter>,
    ).container
    expect(part(live, 'root')[0].hasAttribute('data-arrive')).toBe(true)
  })

  it('keeps one label in the rolling button\'s name while it changes', () => {
    const { container, rerender } = render(<SubmitButton busy="Continuing…">Continue</SubmitButton>)
    rerender(<SubmitButton pending busy="Continuing…">Continue</SubmitButton>)
    const shown = [...part(container, 'button')[0].querySelectorAll('span:not([aria-hidden])')].map((s) => s.textContent)
    expect(shown).toEqual(['Continuing…'])
  })

  it('carries neither attribute when the page gives no id', () => {
    const c = frame()
    expect(part(c, 'root')[0].hasAttribute('data-lx-page')).toBe(false)
    expect(part(c, 'card')[0].hasAttribute('data-lx-step')).toBe(false)
  })
})
