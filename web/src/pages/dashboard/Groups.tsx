import { useState, useEffect, useCallback, useRef } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { adminApi, groupApi, type Group, type GroupMember } from '@/lib/api'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/shadcn/table'
import { EmptyState, RowActions, SoftPage, SoftPageHeader } from '@/components/soft/soft-kit'
import { fmt } from '@/lib/utils'
import { Link } from 'react-router'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, linkClass } from '@/components/dashboard/shared'
import { Plus, UserPlus } from 'lucide-react'
import { PeoplePicker, type Person } from '@/components/dashboard/PeoplePicker'
import { useAuth } from '@/lib/auth'
import { can } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'

export default function Groups() {
  const [{ user: me }] = useAuth()
  const capabilities = useConsoleCapabilities()
  // Listing people is a Support capability. While the matrix is unknown the server decides, as it does for every call.
  const mayListPeople = !capabilities || can(me?.role, 'users.read', capabilities)
  // The group whose dialog is open now, so a slow add for a group that was closed does not touch the next one.
  const openId = useRef<string | null>(null)
  // Bumped on every open and close, so work begun for one opening never lands in a later one of the same group.
  const opening = useRef(0)
  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [creating, setCreating] = useState(false)
  const [selectedGroup, setSelectedGroup] = useState<Group | null>(null)
  const [members, setMembers] = useState<GroupMember[]>([])
  const [loadingMembers, setLoadingMembers] = useState(false)
  const [chosen, setChosen] = useState<Person[]>([])
  const [adding, setAdding] = useState(false)
  const [groups, setGroups] = useState<Group[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [createError, setCreateError] = useState('')
  const [memberError, setMemberError] = useState('')
  const [toDelete, setToDelete] = useState<Group | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [deleteError, setDeleteError] = useState('')

  const fetchGroups = useCallback(() => {
    setLoading(true)
    groupApi.list().then((g) => { setGroups(g); setError('') }).catch((err) => setError(err?.message || "Couldn't load groups.")).finally(() => setLoading(false))
  }, [])

  useEffect(() => { fetchGroups() }, [fetchGroups])

  const handleCreate = async () => {
    setCreating(true); setCreateError('')
    try {
      await groupApi.create({ name: name.trim(), description: desc.trim() || undefined })
      setShowCreate(false); setName(''); setDesc('')
      fetchGroups()
    } catch (err: any) {
      setCreateError(err?.message || "Couldn't create the group.")
    } finally { setCreating(false) }
  }

  const handleDelete = async () => {
    if (!toDelete) return
    setDeleting(true); setDeleteError('')
    try {
      await groupApi.delete(toDelete.id)
      setToDelete(null)
      fetchGroups()
    } catch (err: any) {
      setDeleteError(err?.message || "Couldn't delete the group.")
    } finally { setDeleting(false) }
  }

  const openGroup = async (group: Group) => {
    openId.current = group.id
    opening.current += 1
    setSelectedGroup(group); setChosen([]); setMembers([])
    setLoadingMembers(true); setMemberError('')
    try {
      const list = await groupApi.members(group.id)
      if (openId.current === group.id) setMembers(list)
    }
    catch (err: any) { if (openId.current === group.id) { setMembers([]); setMemberError(err?.message || "Couldn't load members.") } }
    finally { if (openId.current === group.id) setLoadingMembers(false) }
  }

  const loadPeople = useCallback(async (q: string, offset: number, limit: number) => {
    const r = await adminApi.users({ q: q || undefined, offset, limit })
    return {
      total: r.total,
      people: r.users.map((u): Person => ({ id: u.id, name: u.name || u.email, detail: u.name ? u.email : u.phone})),
    }
  }, [])

  // One request per person, in the order chosen. Whoever could not be added stays chosen, with the reason.
  const addMembers = async () => {
    if (!selectedGroup || chosen.length === 0) return
    setAdding(true); setMemberError('')
    const groupId = selectedGroup.id
    const mine = opening.current
    const failed: Person[] = []
    let reason = ''
    for (const person of chosen) {
      try { await groupApi.addMember(selectedGroup.id, person.id) }
      catch (err: any) { failed.push(person); reason = err?.message || `Couldn't add ${person.name}.` }
    }
    let list: GroupMember[] | null = null
    try { list = await groupApi.members(groupId) } catch { /* the list keeps what it had */ }
    // The dialog may have closed, or another group opened, while this ran: then none of this is for what is on screen.
    if (openId.current !== groupId || opening.current !== mine) return
    setChosen(failed)
    if (failed.length) setMemberError(failed.length === 1 ? reason : `Couldn't add ${failed.length} people: ${reason}`)
    if (list) setMembers(list)
    setAdding(false)
  }

  const removeMember = async (userId: string) => {
    if (!selectedGroup) return
    setMemberError('')
    try {
      await groupApi.removeMember(selectedGroup.id, userId)
      setMembers(m => m.filter(x => x.user_id !== userId))
    } catch (err: any) { setMemberError(err?.message || "Couldn't remove the member.") }
  }

  return (
    <SoftPage className="soft-skin">
      <SoftPageHeader
        title="Groups"
        subtitle="Groups you belong to or created. Search for people to add."
        actions={<Button onClick={() => { setCreateError(''); setShowCreate(true) }}><Plus /> New Group</Button>}
      />

      <ErrorMessage error={error} />

      {loading ? (
        <ListSkeleton rows={5} label="Loading groups" />
      ) : groups.length === 0 ? (
        <EmptyState title="No groups yet" action={<Button onClick={() => { setCreateError(''); setShowCreate(true) }}><Plus /> New Group</Button>}>
          A group collects people so they can be managed together.
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Group</TableHead>
              <TableHead className="hidden md:table-cell">Description</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="w-32"><span className="sr-only">Actions</span></TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {groups.map((group) => (
              <TableRow key={group.id}>
                <TableCell>
                  <button type="button" onClick={() => openGroup(group)} className={`${linkClass} cursor-pointer rounded-md text-body`}>{group.name}</button>
                </TableCell>
                <TableCell className="hidden max-w-[26rem] truncate text-body-sm text-[var(--lx-fg-muted)] md:table-cell" title={group.description ?? undefined}>{group.description || '—'}</TableCell>
                <TableCell className="text-body-sm text-[var(--lx-fg-muted)]">{fmt.date(group.created_at)}</TableCell>
                <TableCell className="text-right">
                  <RowActions
                    label={group.name}
                    qualifySingle
                    actions={[{ label: 'Delete group', allowed: true, destructive: true, onSelect: () => { setDeleteError(''); setToDelete(group) } }]}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}

      <FormDialog open={showCreate} title="Create Group" formId="create-group" submitLabel="Create" busy={creating} error={createError} onSubmit={handleCreate} onClose={() => setShowCreate(false)}>
        <Field label="Group Name"><Input placeholder="e.g. Admins" value={name} onChange={(e) => setName(e.target.value)} required /></Field>
        <Field label="Description"><Input placeholder="Optional description" value={desc} onChange={(e) => setDesc(e.target.value)} /></Field>
      </FormDialog>

      <Dialog open={!!selectedGroup} onOpenChange={(o) => { if (!o) { openId.current = null; opening.current += 1; setSelectedGroup(null); setAdding(false) } }}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="pr-8">{selectedGroup?.name ?? 'Group'}</DialogTitle>
          </DialogHeader>
          {selectedGroup && (
            <div className="flex min-w-0 flex-col gap-4">
              {selectedGroup.description && <p className="m-0 text-body-sm leading-5 text-[var(--lx-fg-muted)]">{selectedGroup.description}</p>}
              {mayListPeople ? (<>
              <PeoplePicker
                label="People to add"
                load={loadPeople}
                chosen={chosen}
                onChange={setChosen}
                unavailable={new Set(members.map((m) => m.user_id))}
                unavailableNote="In this group"
                disabled={adding || loadingMembers}
              />
              <div className="flex justify-end">
                <Button onClick={addMembers} disabled={chosen.length === 0 || adding} loading={adding}>
                  <UserPlus /> {chosen.length > 1 ? `Add ${chosen.length} people` : 'Add'}
                </Button>
              </div>
              </>) : (
                <p className="m-0 text-body-sm text-[var(--lx-fg-muted)]">Your console role can't list people, so you can't add anyone here.</p>
              )}
              <ErrorMessage error={memberError} />
              {loadingMembers ? (
                <ListSkeleton rows={2} label="Loading members" />
              ) : members.length === 0 ? (
                <EmptyState compact title="No members" />
              ) : (
                <div className="flex max-h-64 flex-col overflow-y-auto [&>*+*]:border-t [&>*+*]:border-[var(--lx-border)]">
                  {members.map((m) => (
                    <div key={m.user_id} className="flex items-center justify-between gap-3 py-2">
                      <div className="min-w-0">
                        <Link to={`/dashboard/users/${m.user_id}`} className={`${linkClass} block truncate font-mono text-label`}>{m.user_id}</Link>
                        <p className="m-0 text-label text-[var(--lx-fg-muted)]">{m.role} · joined {fmt.date(m.joined_at)}</p>
                      </div>
                      <RowActions
                        label={m.user_id}
                        qualifySingle
                        actions={[{ label: 'Remove', allowed: true, destructive: true, onSelect: () => removeMember(m.user_id) }]}
                      />
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        isOpen={!!toDelete}
        title={`Delete group "${toDelete?.name ?? ''}"?`}
        confirmLabel="Delete group"
        pending={deleting}
        error={deleteError}
        onConfirm={handleDelete}
        onCancel={() => setToDelete(null)}
      >
        <p>The group and its memberships are removed. The users themselves aren't changed.</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
