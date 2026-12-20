import { useCallback, useEffect, useState } from 'react'
import { Plus, ShieldAlert } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Textarea } from '@/components/shadcn/textarea'
import { PressChip, PressChipGroup } from '@/components/soft/PressChip'
import { EmptyState, Notice, RowActions, SoftList, SoftListRow, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, Field, FormDialog, type MintProof } from '@/components/dashboard/shared'
import { accountOrgs, type AccountOrgInvitation, type AccountOrgScopes } from '@/lib/api-helpers'
import { orgRolesApi } from '@/lib/api/orgs'
import { describeError } from '@/lib/errors'
import { toast } from '@/lib/toast'
import {
  adminScopesIn, diffScopes, diffText, groupScopes, involvesAdministrative, isAdministrative, MAX_CUSTOM_ROLES,
  pendingInvitationsNaming, roleProblem, slugFromName, vocabularyOf, type CustomRole, type RoleDraft,
} from '@/lib/customRoles'

/**
 * The Roles tab of an organization: the template roles read-only with their scopes, and the
 * organization's own custom roles, which an owner or admin writes as bundles of those same scopes. A custom role is
 * only scopes in a token; it is never an owner or admin seat. A role that holds, or held, an administrative scope is an
 * owner's change with a step-up proof; the server decides, the form only says so first. The rules are in
 * `lib/customRoles.ts`.
 */

const PURPOSE = 'console_org_role_change' as const
const OWNER_ONLY = 'Only an owner of the organization can save a role with these permissions.'

interface Form {
  /** The role being edited; none when creating. */
  role: CustomRole | null
  draft: RoleDraft
  /** The slug follows the name until the person edits it. */
  slugTouched: boolean
}

function ScopeTags({ scopes }: { scopes: string[] }) {
  if (scopes.length === 0) return <span className="text-label text-[var(--lx-fg-muted)]">No permissions</span>
  return (
    <span className="flex flex-wrap gap-1.5">
      {scopes.map((s) => (
        <TintTag key={s} tone={isAdministrative(s) ? 'warning' : 'neutral'}>
          <span className="font-mono">{s}</span>
        </TintTag>
      ))}
    </span>
  )
}

function ScopePicker({ vocabulary, held, anyScope, value, onChange }: {
  vocabulary: string[]
  /** The scopes the caller holds: a role never carries one its editor lacks. */
  held: string[]
  /** A platform admin acting by console power is not held to their own scopes. */
  anyScope: boolean
  value: string[]
  onChange: (next: string[]) => void
}) {
  const toggle = (s: string) => onChange(value.includes(s) ? value.filter((v) => v !== s) : [...value, s])
  return (
    <div className="flex flex-col gap-3" role="group" aria-label="Permissions">
      {groupScopes(vocabulary).map((g) => (
        <div key={g.id} className="flex flex-col gap-1.5">
          <p className="m-0 text-label font-semibold text-[var(--lx-fg-muted)]">{g.label}</p>
          <PressChipGroup label={g.label}>
            {g.scopes.map((s) => {
              const allowed = anyScope || held.includes(s) || value.includes(s)
              return (
                <PressChip
                  key={s}
                  mono
                  pressed={value.includes(s)}
                  disabled={!allowed}
                  onPressedChange={() => toggle(s)}
                  title={allowed ? undefined : 'You don\'t hold this permission, so you can\'t put it in a role'}
                >
                  {isAdministrative(s) && <ShieldAlert aria-label="Manages the organization" />}
                  {s}
                </PressChip>
              )
            })}
          </PressChipGroup>
        </div>
      ))}
    </div>
  )
}

export default function RolesEditor({ orgId, scopes, canEdit, isOwner, isPlatformAdmin, onChanged }: {
  orgId: string
  scopes: AccountOrgScopes
  /** Holds `org:settings:write` here, or is a platform admin. The server decides. */
  canEdit: boolean
  /** The organization's owner, a co-owner or a platform admin: who may write an administrative role. */
  isOwner: boolean
  isPlatformAdmin: boolean
  /** Called after a role was created, changed or deleted, so the caller reloads `scopes`. */
  onChanged: () => void | Promise<void>
}) {
  const roles = scopes.custom_roles ?? []
  const vocabulary = vocabularyOf(scopes)
  const [form, setForm] = useState<Form | null>(null)
  const [busy, setBusy] = useState(false)
  const [formError, setFormError] = useState('')
  const [removing, setRemoving] = useState<CustomRole | null>(null)
  const [removeError, setRemoveError] = useState('')
  const [invitations, setInvitations] = useState<AccountOrgInvitation[]>([])

  // Pending invitations that name a role are part of what an edit reaches; read them when the editor first opens.
  const loadInvitations = useCallback(() => {
    accountOrgs.invitations(orgId).then(setInvitations).catch(() => { /* the preview then counts members only */ })
  }, [orgId])
  useEffect(() => { if (form?.role) loadInvitations() }, [form?.role, loadInvitations])

  const openCreate = () => {
    setFormError('')
    setForm({ role: null, draft: { slug: '', display_name: '', description: '', scopes: [] }, slugTouched: false })
  }
  const openEdit = (role: CustomRole) => {
    setFormError('')
    setForm({
      role,
      draft: { slug: role.slug, display_name: role.display_name, description: role.description ?? '', scopes: [...role.scopes] },
      slugTouched: true,
    })
  }

  const before = form?.role?.scopes ?? []
  const needsProof = form ? involvesAdministrative(before, form.draft.scopes) : false

  const submit = async (mintProof: MintProof) => {
    if (!form) return
    const problem = roleProblem(form.draft, { editing: !!form.role })
    if (problem) { setFormError(problem); return }
    if (needsProof && !isOwner) { setFormError(OWNER_ONLY); return }
    setBusy(true); setFormError('')
    try {
      // Minting spends the person's code or passkey: only after the form passed.
      const proof = await mintProof()
      const d = form.draft
      if (form.role) {
        await orgRolesApi.update(orgId, form.role.id, form.role.version, {
          display_name: d.display_name.trim(),
          description: d.description.trim(),
          scopes: d.scopes,
        }, proof)
        toast.success('Role updated')
      } else {
        await orgRolesApi.create(orgId, {
          slug: d.slug, display_name: d.display_name.trim(),
          ...(d.description.trim() ? { description: d.description.trim() } : {}),
          scopes: d.scopes,
        }, proof)
        toast.success('Role created')
      }
      setForm(null)
      await onChanged()
    } catch (err) {
      setFormError(describeError(err, 'Couldn\'t save the role.'))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (proof?: string) => {
    if (!removing) return
    setBusy(true); setRemoveError('')
    try {
      await orgRolesApi.remove(orgId, removing.id, proof)
      setRemoving(null)
      toast.success('Role deleted')
      await onChanged()
    } catch (err) {
      setRemoveError(describeError(err, 'Couldn\'t delete the role.'))
    } finally {
      setBusy(false)
    }
  }

  const diff = form?.role ? diffScopes(before, form.draft.scopes) : null
  const preview = form?.role && diff && (diff.added.length > 0 || diff.removed.length > 0)
    ? diffText(diff, { members: form.role.member_count, invitations: pendingInvitationsNaming(form.role.id, invitations) })
    : null
  const removeAdmin = removing ? adminScopesIn(removing.scopes).length > 0 : false

  return (
    <div className="flex flex-col gap-7">
      <SoftSection
        title="Custom roles"
        action={canEdit && roles.length < MAX_CUSTOM_ROLES ? (
          <Button onClick={openCreate}><Plus /> New role</Button>
        ) : undefined}
        footnote={`A custom role is a set of permissions you choose, given to members next to their template role. It never makes anyone an owner or admin. A role with a permission that manages the organization (shown in yellow) can be written only by an owner. Up to ${MAX_CUSTOM_ROLES} roles.`}
      >
        {roles.length === 0 ? (
          <EmptyState
            title="No custom roles yet"
            action={canEdit ? <Button onClick={openCreate}><Plus /> New role</Button> : undefined}
          >
            Make a role such as "Front desk with billing view" from the permissions below.
          </EmptyState>
        ) : (
          <SoftList>
            {roles.map((r) => (
              <SoftListRow
                key={r.id}
                title={
                  <span className="flex min-w-0 flex-wrap items-center gap-2">
                    <span>{r.display_name}</span>
                    <TintTag><span className="font-mono">{r.name}</span></TintTag>
                    <TintTag tone="blue">{r.member_count} {r.member_count === 1 ? 'member' : 'members'}</TintTag>
                  </span>
                }
                subtitle={
                  <span className="flex flex-col gap-1.5">
                    {r.description && <span>{r.description}</span>}
                    <ScopeTags scopes={r.scopes} />
                  </span>
                }
                trailing={(
                  <RowActions
                    label={r.display_name}
                    actions={[
                      { label: 'Edit', allowed: canEdit, onSelect: () => openEdit(r) },
                      { label: 'Delete', allowed: canEdit, destructive: true, onSelect: () => { setRemoveError(''); setRemoving(r) } },
                    ]}
                  />
                )}
              />
            ))}
          </SoftList>
        )}
      </SoftSection>

      <SoftSection title="Template roles" footnote="These come with every organization of this kind and can't be changed here.">
        <SoftList>
          {scopes.roles.map((r) => (
            <SoftListRow
              key={r.id}
              title={<span className="flex flex-wrap items-center gap-2"><span>{r.display_name || r.name}</span><TintTag><span className="font-mono">{r.name}</span></TintTag></span>}
              subtitle={<ScopeTags scopes={[...r.scopes].sort()} />}
            />
          ))}
        </SoftList>
      </SoftSection>

      <FormDialog
        open={!!form}
        wide
        title={form?.role ? `Edit ${form.role.display_name}` : 'New custom role'}
        formId="custom-role"
        submitLabel={form?.role ? 'Save role' : 'Create role'}
        busy={busy}
        error={formError}
        stepUp={needsProof && isOwner ? PURPOSE : undefined}
        onSubmit={submit}
        onClose={() => setForm(null)}
      >
        {form && (
          <>
            <Field label="Name" hint="What members see, such as Front desk with billing view.">
              <Input
                value={form.draft.display_name}
                maxLength={60}
                required
                onChange={(e) => {
                  const display_name = e.target.value
                  setForm({
                    ...form,
                    draft: { ...form.draft, display_name, slug: form.slugTouched ? form.draft.slug : slugFromName(display_name) },
                  })
                }}
              />
            </Field>
            <Field
              label="Slug"
              hint={form.role ? 'The slug never changes.' : 'Its wire name is custom:<slug>. 2 to 40 lower-case letters, digits and single hyphens.'}
            >
              <Input
                value={form.draft.slug}
                maxLength={40}
                className="font-mono"
                disabled={!!form.role}
                onChange={(e) => setForm({ ...form, slugTouched: true, draft: { ...form.draft, slug: e.target.value } })}
              />
            </Field>
            <Field label="Description" hint="Optional, up to 300 characters.">
              <Textarea
                value={form.draft.description}
                maxLength={300}
                rows={2}
                onChange={(e) => setForm({ ...form, draft: { ...form.draft, description: e.target.value } })}
              />
            </Field>
            <Field label="Permissions" hint="Only permissions you hold can go in a role. A marked one manages the organization.">
              <ScopePicker
                vocabulary={vocabulary}
                held={scopes.my_scopes}
                anyScope={isPlatformAdmin}
                value={form.draft.scopes}
                onChange={(next) => setForm({ ...form, draft: { ...form.draft, scopes: next } })}
              />
            </Field>
            {preview && <Notice tone="info">{preview}</Notice>}
            {needsProof && (
              <Notice tone={isOwner ? 'warning' : 'error'}>
                {isOwner
                  ? 'This role manages the organization, so saving it asks you to confirm it\'s you.'
                  : OWNER_ONLY}
              </Notice>
            )}
          </>
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={!!removing}
        title={removing ? `Delete ${removing.display_name}?` : 'Delete this role?'}
        confirmLabel="Delete role"
        pending={busy}
        error={removeError}
        stepUp={removeAdmin && isOwner ? PURPOSE : undefined}
        onConfirm={remove}
        onCancel={() => setRemoving(null)}
      >
        <p>
          {removing && removing.member_count > 0
            ? `${removing.member_count} ${removing.member_count === 1 ? 'member holds' : 'members hold'} this role. Take it from them first; a held role can't be deleted.`
            : 'Nobody holds this role. This can\'t be undone.'}
        </p>
        {removeAdmin && !isOwner && <p>{OWNER_ONLY}</p>}
      </ConfirmDialog>
    </div>
  )
}
