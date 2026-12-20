// @vitest-environment jsdom
import { useState } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { OtpField } from '@/pages/auth/signin-parts'

afterEach(() => { cleanup(); vi.useRealTimers() })

function Harness({ refusals, network, onComplete }: { refusals?: number; network?: boolean; onComplete?: (c: string) => void }) {
  const [code, setCode] = useState('')
  return <OtpField value={code} onChange={setCode} onComplete={onComplete} refusals={refusals} network={network} error={undefined} />
}

describe('OtpField', () => {
  it('keeps one real input and draws one aria-hidden cell per digit', () => {
    const { container } = render(<Harness />)
    expect(container.querySelectorAll('input')).toHaveLength(1)
    const input = screen.getByLabelText('6-digit verification code') as HTMLInputElement
    expect(input.name).toBe('code')
    expect(input.autocomplete).toBe('one-time-code')
    expect(input.maxLength).toBe(6)
    const row = container.querySelector('.sf__otp-row')!
    expect(row.getAttribute('aria-hidden')).toBe('true')
    expect(row.querySelectorAll('.sf__otp-cell')).toHaveLength(6)
    fireEvent.change(input, { target: { value: '12a3' } })
    expect(Array.from(row.querySelectorAll('.sf__otp-cell')).map((c) => c.textContent)).toEqual(['1', '2', '3', '', '', ''])
  })

  it('marks the active cell while focused and completes on a pasted code', () => {
    const done = vi.fn()
    const { container } = render(<Harness onComplete={done} />)
    const input = screen.getByLabelText('6-digit verification code')
    act(() => { input.focus() })
    expect(container.querySelectorAll('[data-active]')).toHaveLength(1)
    fireEvent.paste(input, { clipboardData: { getData: () => '123 456' } })
    expect(done).toHaveBeenCalledWith('123456')
  })

  it('shakes for 400ms when the refusal count rises, and not before', () => {
    vi.useFakeTimers()
    const { container, rerender } = render(<Harness refusals={0} />)
    expect(container.querySelector('[data-otp-refused]')).toBeNull()
    rerender(<Harness refusals={1} />)
    expect(container.querySelector('[data-otp-refused]')).not.toBeNull()
    act(() => { vi.advanceTimersByTime(401) })
    expect(container.querySelector('[data-otp-refused]')).toBeNull()
  })

  it('counts a dropped connection without shaking', () => {
    const { container, rerender } = render(<Harness refusals={0} />)
    rerender(<Harness refusals={1} network />)
    expect(container.querySelector('[data-otp-refused]')).toBeNull()
    rerender(<Harness refusals={2} />)
    expect(container.querySelector('[data-otp-refused]')).not.toBeNull()
  })
})
