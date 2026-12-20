import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Plus, ShieldAlert, Tag, UserCog, Users } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { PressChip, PressChipGroup } from '@/components/soft/PressChip'
import { Notice, RowActions, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag } from '@/components/soft/soft-kit'
import { ConfirmDialog, Field, FormDialog, ListSkeleton, type MintProof } from '@/components/dashboard/shared'
import {
  adminErrorText, createGlobalRole, createOrgScope, createTemplateRole, deleteGlobalRole, deleteOrgScope,
  deleteTemplateRole, listGlobalRoles, listOrgScopes, listTemplateRoles, updateGlobalRole, updateOrgScope,
  updateTemplateRole,
} from '@/lib/api-helpers'
import {
  CATALOG_PURPOSE, holdersText, missingOwnerScopes, orgScopeNameProblem, roleNameProblem, WRITE_CAPABILITY,
  type GlobalRole, type OrgScope, type TemplateRole,
} from '@/lib/accessCatalog'
import { isAdministrative } from '@/lib/customRoles'
import { can } from '@/lib/consoleRoles'
import { useConsoleCapabilities } from '@/lib/useConsoleCapabilities'
import { useAuth } from '@/lib/auth'

type Mode = 'create' | 'edit'
type RoleForm = { mode: Mode; name: string; display_name: string; description: string }
type TemplateForm = RoleForm & { scopes: string[] }
type ScopeForm = { mode: Mode; name: string; description: string }
type Removing = { kind: 'global' | 'template' | 'scope'; name: string }

const KIND_TEXT: Record<Removing['kind'], string> = {
  global: 'global role', template: 'organization role', scope: 'scope',
}

/** The facts under a row's title, on one wrapping line: built in, counts, text. */
function Meta({ builtIn, parts }: { builtIn: boolean; parts: (string | null | undefined | false)[] }) {
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
      {builtIn && <TintTag tone="neutral">Built in</TintTag>}
      <span>{parts.filter(Boolean).join(' · ')}</span>
    </span>
  )
}

function ScopeTags({ scopes }: { scopes: string[] }) {
  if (scopes.length === 0) return <span>No scopes</span>
  return (
    <span className="flex min-w-0 flex-wrap gap-1.5">
      {scopes.map((s) => (
        <TintTag key={s} tone={isAdministrative(s) ? 'warning' : 'neutral'} className="max-w-full" title={s}><span className="truncate font-mono">{s}</span></TintTag>
      ))}
    </span>
  )
}

function ScopePicker({ scopes, value, onChange }: { scopes: OrgScope[]; value: string[]; onChange: (next: string[]) => void }) {
  const toggle = (s: string) => onChange(value.includes(s) ? value.filter((v) => v !== s) : [...value, s])
  return (
    <PressChipGroup label="Scopes">
      {scopes.map((s) => (
        <PressChip
          key={s.name}
          mono
          pressed={value.includes(s.name)}
          onPressedChange={() => toggle(s.name)}
          title={s.description || undefined}
        >
          {isAdministrative(s.name) && <ShieldAlert aria-label="Manages the organization" />}
          {s.name}
        </PressChip>
      ))}
    </PressChipGroup>
  )
}

/**
 * Roles and scopes: the access catalog (server `handlers/access_catalog.rs`). Global roles are names apps read from
 * the `global_roles` claim; organization roles are the template every organization uses; organization scopes are the
 * permissions those roles hold. Built-in rows cannot be deleted, and nothing in use is deleted: the server says what
 * still uses it. Every change needs Admin and a `console_access_catalog_change` step-up proof.
 */
export default function RolesAndScopes() {
  const [auth] = useAuth()
  const capabilities = useConsoleCapabilities()
  const mayWrite = can(auth.user?.role, WRITE_CAPABILITY, capabilities)

  const [globals, setGlobals] = useState<GlobalRole[] | null>(null)
  const [templates, setTemplates] = useState<TemplateRole[] | null>(null)
  const [scopes, setScopes] = useState<OrgScope[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [globalForm, setGlobalForm] = useState<RoleForm | null>(null)
  const [templateForm, setTemplateForm] = useState<TemplateForm | null>(null)
  const [scopeForm, setScopeForm] = useState<ScopeForm | null>(null)
  const [removing, setRemoving] = useState<Removing | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(() => {
    Promise.all([listGlobalRoles(), listTemplateRoles(), listOrgScopes()])
      .then(([g, t, s]) => { setGlobals(g.roles); setTemplates(t.roles); setScopes(s.scopes); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  /** Run a write, then close the dialog, say what changed and reload. */
  const run = async (write: () => Promise<unknown>, done: string, close: () => void) => {
    setBusy(true); setFormError(null)
    try {
      await write()
      setNotice(done)
      close()
      load()
    } catch (err) { setFormError(adminErrorText(err)) } finally { setBusy(false) }
  }

  const saveGlobal = async (mintProof: MintProof) => {
    if (!globalForm) return
    const f = globalForm
    const problem = f.mode === 'create' ? roleNameProblem(f.name) : null
    if (problem) { setFormError(problem); return }
    const display = f.display_name.trim()
    await run(async () => {
      const proof = await mintProof()
      if (f.mode === 'create') {
        await createGlobalRole({ name: f.name.trim(), display_name: display || undefined, description: f.description.trim() || undefined }, proof)
      } else {
        await updateGlobalRole(f.name, { display_name: display || f.name, description: f.description.trim() || null }, proof)
      }
    }, f.mode === 'create' ? `Global role ${f.name.trim()} is defined.` : `Global role ${f.name} is saved.`, () => setGlobalForm(null))
  }

  const saveTemplate = async (mintProof: MintProof) => {
    if (!templateForm) return
    const f = templateForm
    const problem = f.mode === 'create' ? roleNameProblem(f.name, true) : null
    if (problem) { setFormError(problem); return }
    if (!f.display_name.trim()) { setFormError('Give the role a display name.'); return }
    if (f.name === 'owner' && missingOwnerScopes(f.scopes).length > 0) {
      setFormError(`The owner role always holds ${missingOwnerScopes(f.scopes).join(', ')}.`); return
    }
    await run(async () => {
      const proof = await mintProof()
      const body = { display_name: f.display_name.trim(), description: f.description.trim() || undefined, scopes: f.scopes }
      if (f.mode === 'create') await createTemplateRole({ name: f.name.trim(), ...body }, proof)
      else await updateTemplateRole(f.name, { ...body, description: f.description.trim() || null }, proof)
    }, f.mode === 'create' ? `Organization role ${f.name.trim()} is defined.` : `Organization role ${f.name} is saved.`, () => setTemplateForm(null))
  }

  const saveScope = async (mintProof: MintProof) => {
    if (!scopeForm) return
    const f = scopeForm
    const problem = f.mode === 'create' ? orgScopeNameProblem(f.name) : null
    if (problem) { setFormError(problem); return }
    await run(async () => {
      const proof = await mintProof()
      if (f.mode === 'create') await createOrgScope({ name: f.name.trim(), description: f.description.trim() }, proof)
      else await updateOrgScope(f.name, { description: f.description.trim() }, proof)
    }, f.mode === 'create' ? `Scope ${f.name.trim()} is defined. Give it to an organization role to use it.` : `Scope ${f.name} is saved.`, () => setScopeForm(null))
  }

  const remove = async (proof?: string) => {
    if (!removing) return
    const { kind, name } = removing
    const del = kind === 'global' ? deleteGlobalRole : kind === 'template' ? deleteTemplateRole : deleteOrgScope
    await run(() => del(name, proof), `The ${KIND_TEXT[kind]} ${name} is deleted.`, () => setRemoving(null))
  }

  const open = <T,>(set: (v: T) => void, value: T) => { setFormError(null); set(value) }
  const editButtons = (label: string, onEdit: () => void, onDelete?: () => void) => (
    <RowActions
      label={label}
      qualifySingle
      actions={[
        { label: 'Edit', allowed: mayWrite, onSelect: onEdit },
        { label: 'Delete', allowed: mayWrite && !!onDelete, destructive: true, onSelect: () => onDelete?.() },
      ]}
    />
  )

  const header = <SoftPageHeader title="Roles and scopes" subtitle="What people can be given, across your apps and within organizations" />

  if (loadError) {
    return <SoftPage className="soft-skin">{header}<ErrorMessage error={`Couldn't load roles and scopes: ${loadError}`} /></SoftPage>
  }
  if (!globals || !templates || !scopes) {
    return <SoftPage className="soft-skin">{header}<ListSkeleton rows={4} label="Loading roles and scopes" /></SoftPage>
  }

  const addAction = (label: string, onClick: () => void) => mayWrite
    ? <Button variant="outline" onClick={onClick}><Plus /> {label}</Button>
    : undefined

  return (
    <SoftPage className="soft-skin">
      {header}
      {notice && <Notice tone="positive">{notice}</Notice>}

      <SoftSection
        title="Global roles"
        action={addAction('Add role', () => open(setGlobalForm, { mode: 'create', name: '', display_name: '', description: '' }))}
        footnote="Your apps read these from the global_roles claim of a token; the console doesn't use them. Machine clients with the global_roles:write scope grant and revoke them. A role someone holds can't be deleted."
      >
        <SoftList>
          {globals.map((r) => (
            <SoftListRow
              key={r.name}
              leading={<UserCog />}
              title={<>{r.display_name} <code className="font-mono text-label text-[var(--lx-fg-muted)]">{r.name}</code></>}
              subtitle={<Meta builtIn={r.built_in} parts={[holdersText(r.holders, 'account'), r.description]} />}
              trailing={editButtons(r.name,
                () => open(setGlobalForm, { mode: 'edit', name: r.name, display_name: r.display_name, description: r.description ?? '' }),
                r.built_in ? undefined : () => open(setRemoving, { kind: 'global', name: r.name }))}
            />
          ))}
        </SoftList>
      </SoftSection>

      <SoftSection
        title="Organization roles"
        action={addAction('Add role', () => open(setTemplateForm, { mode: 'create', name: '', display_name: '', description: '', scopes: [] }))}
        footnote="Every organization uses these roles, whatever its kind. An organization's own custom roles can carry only scopes one of these roles holds. Owner always keeps the built-in scopes. A role someone holds, or that an auto-join rule, directory group or pending invitation names, can't be deleted."
      >
        <SoftList>
          {templates.map((r) => (
            <SoftListRow
              key={r.name}
              leading={<Users />}
              title={<>{r.display_name} <code className="font-mono text-label text-[var(--lx-fg-muted)]">{r.name}</code></>}
              subtitle={(
                <span className="flex flex-col gap-1.5">
                  <Meta builtIn={r.built_in} parts={[holdersText(r.holders, 'seat'), r.description]} />
                  <ScopeTags scopes={r.scopes} />
                </span>
              )}
              trailing={editButtons(r.name,
                () => open(setTemplateForm, { mode: 'edit', name: r.name, display_name: r.display_name, description: r.description ?? '', scopes: [...r.scopes] }),
                r.built_in ? undefined : () => open(setRemoving, { kind: 'template', name: r.name }))}
            />
          ))}
        </SoftList>
      </SoftSection>

      <SoftSection
        title="Organization scopes"
        action={addAction('Add scope', () => open(setScopeForm, { mode: 'create', name: '', description: '' }))}
        footnote="The permissions organization roles hold. Your apps check them in tenants[].scopes and active_org.permissions of a token. Names starting with org: are Lullaby's own. A scope a custom role carries can't be deleted."
      >
        <SoftList>
          {scopes.map((s) => (
            <SoftListRow
              key={s.name}
              leading={<Tag />}
              title={<code className="font-mono text-body-sm">{s.name}</code>}
              subtitle={<Meta builtIn={s.built_in} parts={[
                s.description || 'No description',
                s.roles.length ? `Held by ${s.roles.join(', ')}` : 'No organization role holds it',
                s.custom_roles ? `${s.custom_roles} custom role${s.custom_roles === 1 ? '' : 's'}` : null,
              ]} />}
              trailing={editButtons(s.name,
                () => open(setScopeForm, { mode: 'edit', name: s.name, description: s.description }),
                s.built_in ? undefined : () => open(setRemoving, { kind: 'scope', name: s.name }))}
            />
          ))}
        </SoftList>
      </SoftSection>

      <FormDialog
        open={!!globalForm}
        title={globalForm?.mode === 'edit' ? `Edit ${globalForm.name}` : 'Add a global role'}
        formId="global-role"
        submitLabel={globalForm?.mode === 'edit' ? 'Save role' : 'Add role'}
        stepUp={CATALOG_PURPOSE}
        busy={busy}
        error={formError}
        onSubmit={saveGlobal}
        onClose={() => setGlobalForm(null)}
      >
        {globalForm && (
          <>
            {globalForm.mode === 'create' && (
              <Field label="Name" hint="What tokens carry, such as reviewer. It can't change later.">
                <Input value={globalForm.name} onChange={(e) => setGlobalForm({ ...globalForm, name: e.target.value })} className="font-mono" required />
              </Field>
            )}
            <Field label="Display name" hint="Shown in the console. The name is used when left empty.">
              <Input value={globalForm.display_name} maxLength={60} onChange={(e) => setGlobalForm({ ...globalForm, display_name: e.target.value })} />
            </Field>
            <Field label="Description">
              <Input value={globalForm.description} maxLength={300} onChange={(e) => setGlobalForm({ ...globalForm, description: e.target.value })} />
            </Field>
          </>
        )}
      </FormDialog>

      <FormDialog
        open={!!templateForm}
        title={templateForm?.mode === 'edit' ? `Edit ${templateForm.name}` : 'Add an organization role'}
        formId="template-role"
        submitLabel={templateForm?.mode === 'edit' ? 'Save role' : 'Add role'}
        stepUp={CATALOG_PURPOSE}
        busy={busy}
        error={formError}
        onSubmit={saveTemplate}
        onClose={() => setTemplateForm(null)}
        wide
      >
        {templateForm && (
          <>
            {templateForm.mode === 'create' && (
              <Field label="Name" hint="What tokens carry in tenants[].roles, such as editor. It can't change later.">
                <Input value={templateForm.name} onChange={(e) => setTemplateForm({ ...templateForm, name: e.target.value })} className="font-mono" required />
              </Field>
            )}
            <Field label="Display name">
              <Input value={templateForm.display_name} maxLength={60} onChange={(e) => setTemplateForm({ ...templateForm, display_name: e.target.value })} required />
            </Field>
            <Field label="Description">
              <Input value={templateForm.description} maxLength={300} onChange={(e) => setTemplateForm({ ...templateForm, description: e.target.value })} />
            </Field>
            <Field label="Scopes" htmlFor="template-role-scopes" hint="A changed role applies to everyone who holds it, in every organization.">
              <div id="template-role-scopes">
                <ScopePicker scopes={scopes} value={templateForm.scopes} onChange={(next) => setTemplateForm({ ...templateForm, scopes: next })} />
              </div>
            </Field>
          </>
        )}
      </FormDialog>

      <FormDialog
        open={!!scopeForm}
        title={scopeForm?.mode === 'edit' ? `Edit ${scopeForm.name}` : 'Add an organization scope'}
        formId="org-scope"
        submitLabel={scopeForm?.mode === 'edit' ? 'Save scope' : 'Add scope'}
        stepUp={CATALOG_PURPOSE}
        busy={busy}
        error={formError}
        onSubmit={saveScope}
        onClose={() => setScopeForm(null)}
      >
        {scopeForm && (
          <>
            {scopeForm.mode === 'create' && (
              <Field label="Name" hint="Lowercase words joined by colons, such as projects:write. It can't change later.">
                <Input value={scopeForm.name} onChange={(e) => setScopeForm({ ...scopeForm, name: e.target.value })} className="font-mono" required />
              </Field>
            )}
            <Field label="Description" hint="Shown to the people who build roles with it.">
              <Input value={scopeForm.description} maxLength={300} onChange={(e) => setScopeForm({ ...scopeForm, description: e.target.value })} />
            </Field>
          </>
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={!!removing}
        title={removing ? `Delete this ${KIND_TEXT[removing.kind]}?` : ''}
        confirmLabel="Delete"
        stepUp={CATALOG_PURPOSE}
        pending={busy}
        error={formError}
        onConfirm={remove}
        onCancel={() => setRemoving(null)}
      >
        <p>
          {removing?.kind === 'scope'
            ? `${removing.name} is taken from every organization role that holds it.`
            : removing ? `${removing.name} can no longer be given to anyone.` : ''}
        </p>
      </ConfirmDialog>
    </SoftPage>
  )
}
