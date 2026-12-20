// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'

const api = vi.hoisted(() => ({
  list: vi.fn(), members: vi.fn(), addMember: vi.fn(), users: vi.fn(),
}))

vi.mock('@/lib/api', async (original) => ({
  ...(await original<object>()),
  groupApi: { list: api.list, members: api.members, addMember: api.addMember },
  adminApi: { users: api.users },
}))

const session = vi.hoisted(() => ({ role: 'admin', caps: null as Record<string, string> | null }))
vi.mock('@/lib/auth', () => ({ useAuth: () => [{ user: { id: 'me', role: session.role } }] }))
vi.mock('@/lib/useConsoleCapabilities', () => ({ useConsoleCapabilities: () => session.caps }))

import Groups from './Groups'

const person = (id: string, name: string) => ({
  id, email: `${id}@example.com`, email_verified: true, name, status: 'active', role: 'user',
  created_at: '2026-11-01T00:00:00Z', mfa_enabled: false, failed_login_attempts: 0,
})

afterEach(() => { cleanup(); vi.clearAllMocks(); session.role = 'admin'; session.caps = null })

describe('Groups, adding people', () => {
  it('adds each chosen person to the group with the same call as before, and keeps the one that failed', async () => {
    api.list.mockResolvedValue([{ id: 'g1', name: 'Admins', created_at: '2026-11-01T00:00:00Z' }])
    api.members.mockResolvedValue([])
    api.users.mockResolvedValue({ users: [person('u1', 'Asha Verma'), person('u2', 'Ben Cole')], total: 2 })
    api.addMember.mockImplementation(async (_g: string, id: string) => { if (id === 'u2') throw new Error('Already a member.') })
    render(<MemoryRouter><Groups /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: 'Admins' }))
    fireEvent.click(await screen.findByRole('checkbox', { name: /Asha Verma/ }))
    fireEvent.click(await screen.findByRole('checkbox', { name: /Ben Cole/ }))
    fireEvent.click(screen.getByRole('button', { name: /Add 2 people/ }))
    await waitFor(() => expect(api.addMember).toHaveBeenCalledTimes(2))
    expect(api.addMember).toHaveBeenNthCalledWith(1, 'g1', 'u1')
    expect(api.addMember).toHaveBeenNthCalledWith(2, 'g1', 'u2')
    expect(await screen.findByText('Already a member.')).toBeTruthy()
    expect(screen.getByRole('status').textContent).toBe('1 person chosen')
    expect(screen.getByRole('button', { name: 'Remove Ben Cole' })).toBeTruthy()
  })

  it('does not carry a slow add into the next group that opens', async () => {
    api.list.mockResolvedValue([
      { id: 'g1', name: 'Admins', created_at: '2026-11-01T00:00:00Z' },
      { id: 'g2', name: 'Editors', created_at: '2026-11-01T00:00:00Z' },
    ])
    api.members.mockImplementation(async (g: string) => (g === 'g1' ? [] : [{ user_id: 'u2', role: 'member', joined_at: '2026-11-01T00:00:00Z' }]))
    api.users.mockResolvedValue({ users: [person('u1', 'Asha Verma'), person('u2', 'Ben Cole')], total: 2 })
    let release: () => void = () => {}
    api.addMember.mockImplementation(() => new Promise<void>((_, reject) => { release = () => reject(new Error('Too slow.')) }))
    render(<MemoryRouter><Groups /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: 'Admins' }))
    fireEvent.click(await screen.findByRole('checkbox', { name: /Asha Verma/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(api.addMember).toHaveBeenCalledTimes(1))
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Add' })).toBeNull())
    fireEvent.click(screen.getByRole('button', { name: 'Editors' }))
    await screen.findByRole('checkbox', { name: /Asha Verma/ })
    release()
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.getByRole('status').textContent).toBe('No one chosen yet.')
    expect(screen.queryByText('Too slow.')).toBeNull()
    // Editors' own member list stands: Ben is marked, not replaced by Admins' empty list.
    expect(screen.getByText('In this group')).toBeTruthy()
  })

  it('explains why there is no picker when the role cannot list people', async () => {
    session.role = 'read_only'
    session.caps = { 'users.read': 'support' }
    api.list.mockResolvedValue([{ id: 'g1', name: 'Admins', created_at: '2026-11-01T00:00:00Z' }])
    api.members.mockResolvedValue([])
    render(<MemoryRouter><Groups /></MemoryRouter>)
    fireEvent.click(await screen.findByRole('button', { name: 'Admins' }))
    expect(await screen.findByText(/can't list people/)).toBeTruthy()
    expect(api.users).not.toHaveBeenCalled()
  })
})
