// @vitest-environment jsdom
import { useState } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { PeoplePicker, initialsOf, type Person } from './PeoplePicker'

const everyone: Person[] = [
  { id: 'u1', name: 'Asha Verma', detail: 'asha@example.com' },
  { id: 'u2', name: 'Ben Cole', detail: 'ben@example.com', picture: 'https://img.example/ben.png' },
  { id: 'u3', name: 'Chen Wei', detail: 'chen@example.com' },
]

function Harness({ load, unavailable }: { load: (q: string, o: number, l: number) => Promise<{ people: Person[]; total: number }>; unavailable?: Set<string> }) {
  const [chosen, setChosen] = useState<Person[]>([])
  return <PeoplePicker label="People to add" load={load} chosen={chosen} onChange={setChosen} unavailable={unavailable} pageSize={2} />
}

const serve = () => vi.fn(async (q: string, offset: number, limit: number) => {
  const hits = everyone.filter((p) => p.name.toLowerCase().includes(q.toLowerCase()))
  return { people: hits.slice(offset, offset + limit), total: hits.length }
})

afterEach(() => { cleanup(); vi.useRealTimers() })

describe('PeoplePicker', () => {
  it('takes initials from the name', () => {
    expect(initialsOf('Asha Verma')).toBe('AV')
    expect(initialsOf('  madonna ')).toBe('MA')
    expect(initialsOf('')).toBe('?')
  })

  it('lists people as checkboxes with their names and summarises the choice', async () => {
    render(<Harness load={serve()} />)
    const box = await screen.findByRole('checkbox', { name: /Asha Verma/ })
    expect(screen.getByRole('status').textContent).toBe('No one chosen yet.')
    fireEvent.click(box)
    expect((box as HTMLInputElement).checked).toBe(true)
    expect(screen.getByRole('status').textContent).toBe('1 person chosen')
    fireEvent.click(await screen.findByRole('checkbox', { name: /Ben Cole/ }))
    expect(screen.getByRole('status').textContent).toBe('2 people chosen')
    expect(screen.getByRole('button', { name: 'Remove Asha Verma' })).toBeTruthy()
  })

  it('removes a person from the stack and unticks the row', async () => {
    render(<Harness load={serve()} />)
    const box = (await screen.findByRole('checkbox', { name: /Asha Verma/ })) as HTMLInputElement
    fireEvent.click(box)
    fireEvent.click(screen.getByRole('button', { name: 'Remove Asha Verma' }))
    expect(box.checked).toBe(false)
    expect(screen.getByRole('status').textContent).toBe('No one chosen yet.')
  })

  it('searches after a pause and pages through the results', async () => {
    const load = serve()
    render(<Harness load={load} />)
    await screen.findByRole('checkbox', { name: /Asha Verma/ })
    expect(load).toHaveBeenLastCalledWith('', 0, 2)
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    await waitFor(() => expect(load).toHaveBeenLastCalledWith('', 2, 2))
    await screen.findByRole('checkbox', { name: /Chen Wei/ })
    fireEvent.change(screen.getByRole('searchbox', { name: 'Search people' }), { target: { value: 'ben' } })
    await waitFor(() => expect(load).toHaveBeenLastCalledWith('ben', 0, 2))
    await screen.findByRole('checkbox', { name: /Ben Cole/ })
  })

  it('does not offer a person who is already in', async () => {
    render(<Harness load={serve()} unavailable={new Set(['u1'])} />)
    await screen.findByRole('checkbox', { name: /Ben Cole/ })
    expect(screen.queryByRole('checkbox', { name: /Asha Verma/ })).toBeNull()
    expect(screen.getByText('Already added')).toBeTruthy()
  })

  it('says so when nobody matches', async () => {
    render(<Harness load={vi.fn(async () => ({ people: [], total: 0 }))} />)
    fireEvent.change(await screen.findByRole('searchbox', { name: 'Search people' }), { target: { value: 'zzz' } })
    expect(await screen.findByText('No one matches')).toBeTruthy()
  })

  it('moves focus to the next chip when one is removed, then the search field', async () => {
    render(<Harness load={serve()} />)
    fireEvent.click(await screen.findByRole('checkbox', { name: /Asha Verma/ }))
    fireEvent.click(await screen.findByRole('checkbox', { name: /Ben Cole/ }))
    const first = screen.getByRole('button', { name: 'Remove Asha Verma' })
    first.focus()
    fireEvent.click(first)
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Remove Ben Cole' }))
    fireEvent.click(screen.getByRole('button', { name: 'Remove Ben Cole' }))
    expect(document.activeElement).toBe(screen.getByRole('searchbox', { name: 'Search people' }))
  })
})
