// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { useState } from 'react'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'

import { PressChip, PressChipGroup } from './PressChip'
import { RolePicker } from '@/pages/account/orgShared'

afterEach(cleanup)

function Harness({ disabled = false }: { disabled?: boolean }) {
  const [on, setOn] = useState<string[]>(['read'])
  return (
    <PressChipGroup label="Scopes">
      {['read', 'write'].map((s) => (
        <PressChip key={s} mono disabled={disabled} pressed={on.includes(s)} onPressedChange={(next) => setOn(next ? [...on, s] : on.filter((v) => v !== s))}>
          {s}
        </PressChip>
      ))}
    </PressChipGroup>
  )
}

describe('PressChip', () => {
  it('is a named group of toggle buttons that reflect what is chosen', () => {
    render(<Harness />)
    expect(screen.getByRole('group', { name: 'Scopes' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'read' }).getAttribute('aria-pressed')).toBe('true')
    expect(screen.getByRole('button', { name: 'write' }).getAttribute('aria-pressed')).toBe('false')
  })

  it('toggles several chips on and off independently', () => {
    render(<Harness />)
    fireEvent.click(screen.getByRole('button', { name: 'write' }))
    expect(screen.getByRole('button', { name: 'write' }).getAttribute('aria-pressed')).toBe('true')
    expect(screen.getByRole('button', { name: 'read' }).getAttribute('aria-pressed')).toBe('true')
    fireEvent.click(screen.getByRole('button', { name: 'read' }))
    expect(screen.getByRole('button', { name: 'read' }).getAttribute('aria-pressed')).toBe('false')
  })

  it('does nothing when disabled', () => {
    render(<Harness disabled />)
    fireEvent.click(screen.getByRole('button', { name: 'write' }))
    expect(screen.getByRole('button', { name: 'write' }).getAttribute('aria-pressed')).toBe('false')
  })

  it('wears the press chip class', () => {
    render(<Harness />)
    expect(screen.getByRole('button', { name: 'read' }).classList.contains('press-chip')).toBe(true)
  })
})

describe('PressChip with reduced motion', () => {
  it('still toggles when the person prefers reduced motion', () => {
    const original = window.matchMedia
    window.matchMedia = ((query: string) => ({
      matches: query.includes('reduce'), media: query, onchange: null,
      addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
    })) as unknown as typeof window.matchMedia
    try {
      render(<Harness />)
      fireEvent.click(screen.getByRole('button', { name: 'write' }))
      expect(screen.getByRole('button', { name: 'write' }).getAttribute('aria-pressed')).toBe('true')
    } finally {
      window.matchMedia = original
    }
  })

  it('keeps a disabled chip in the list, unchanged by a click', () => {
    const onChange = vi.fn()
    render(<PressChip pressed={false} disabled onPressedChange={onChange}>manage</PressChip>)
    const chip = screen.getByRole('button', { name: 'manage' }) as HTMLButtonElement
    expect(chip.disabled).toBe(true)
    fireEvent.click(chip)
    expect(onChange).not.toHaveBeenCalled()
  })
})

describe('RolePicker', () => {
  it('hands the new list of role names to onChange', () => {
    const onChange = vi.fn()
    render(<RolePicker roles={[{ name: 'admin', display_name: 'Admin' }, { name: 'member', display_name: 'Member' }]} value={['member']} onChange={onChange} />)
    expect(screen.getByRole('group', { name: 'Roles' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Admin' }))
    expect(onChange).toHaveBeenCalledWith(['member', 'admin'])
    fireEvent.click(screen.getByRole('button', { name: 'Member' }))
    expect(onChange).toHaveBeenLastCalledWith([])
  })
})
