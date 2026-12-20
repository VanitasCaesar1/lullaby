import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { Plus, SquareTerminal } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { PressChip, PressChipGroup } from '@/components/soft/PressChip'
import {
  EmptyState, Notice, RowActions, SoftList, SoftListRow, SoftPage, SoftPageHeader, SoftSection, TintTag,
} from '@/components/soft/soft-kit'
import {
  ConfirmDialog, CopyValue, Field, FormDialog, ListSkeleton, SelectField, type MintProof,
} from '@/components/dashboard/shared'
import { adminErrorText, createManagementKey, getManagementKeys, revokeManagementKey } from '@/lib/api-helpers'
import {
  CREATE_PURPOSE, createRequest, DEFAULT_DAYS, EXPIRY_OPTIONS, MAX_NAME_CHARS, sortKeys, statusTag, toggleScope,
  type ManagementKeyList, type ManagementKeyRow,
} from '@/lib/managementKeys'
import { fmt } from '@/lib/utils'

/**
 * Management keys: bearer credentials for the admin API, for scripts and infrastructure as code
 * (site/content/docs/operations/management-api.mdx). Owner only. Creating one asks the person to confirm it is them; the secret is
 * shown once. A key acts as the Owner who made it, capped at the Admin role and at its scopes.
 */
export default function ManagementKeys() {
  const [data, setData] = useState<ManagementKeyList | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [form, setForm] = useState<{ name: string; scopes: string[]; days: string } | null>(null)
  const [secret, setSecret] = useState<{ name: string; value: string } | null>(null)
  const [revoking, setRevoking] = useState<ManagementKeyRow | null>(null)
  const [busy, setBusy] = useState(false)
  const [dialogError, setDialogError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(() => {
    getManagementKeys()
      .then((d) => { setData(d); setLoadError(null) })
      .catch((err) => setLoadError(adminErrorText(err)))
  }, [])
  useEffect(() => { load() }, [load])

  const create = async (mintProof: MintProof) => {
    if (!form) return
    const request = createRequest(form.name, form.scopes, form.days)
    if (!request.ok) { setDialogError(request.error); return }
    setBusy(true); setDialogError(null)
    try {
      const proof = await mintProof()
      const made = await createManagementKey(request.body, proof)
      setForm(null)
      setSecret({ name: made.management_key.name, value: made.key })
      load()
    } catch (err) {
      setDialogError(adminErrorText(err))
    } finally { setBusy(false) }
  }

  const revoke = async () => {
    if (!revoking) return
    setBusy(true); setDialogError(null)
    try {
      await revokeManagementKey(revoking.id)
      setNotice(`"${revoking.name}" is revoked. Every request made with it is refused from now on.`)
      setRevoking(null)
      load()
    } catch (err) {
      setDialogError(adminErrorText(err))
    } finally { setBusy(false) }
  }

  const header = (
    <SoftPageHeader
      title="Management keys"
      subtitle="Keys for scripts and infrastructure as code to call the admin API without the console."
      actions={data ? (
        <Button onClick={() => { setDialogError(null); setForm({ name: '', scopes: [], days: String(DEFAULT_DAYS) }) }}>
          <Plus /> Create key
        </Button>
      ) : undefined}
    />
  )

  if (loadError) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <ErrorMessage error={`Couldn't load the management keys: ${loadError}`} />
      </SoftPage>
    )
  }
  if (!data) {
    return (
      <SoftPage className="soft-skin">
        {header}
        <ListSkeleton rows={3} label="Loading management keys" />
      </SoftPage>
    )
  }

  const keys = sortKeys(data.keys)
  return (
    <SoftPage className="soft-skin">
      {header}
      {notice && <Notice tone="positive">{notice}</Notice>}

      <SoftSection
        title="Keys"
        footnote="A key acts as the Owner who created it, never above the Admin role, and only within its scopes. It stops working when it expires, when it's revoked, or when that Owner loses console access. Changes made with a key are in the audit log with the key's id."
      >
        {keys.length === 0 ? (
          <EmptyState compact title="No management keys">Create one for a deployment script or a CI job. Send it as <code className="font-mono">Authorization: Bearer lsa_…</code>.</EmptyState>
        ) : (
          <SoftList>
            {keys.map((k) => {
              const tag = statusTag(k)
              const used = k.last_used_at ? `last used ${fmt.relative(k.last_used_at)}` : 'never used'
              const detail = k.status === 'revoked'
                ? `revoked ${k.revoked_at ? fmt.date(k.revoked_at) : ''}`.trim()
                : k.status === 'expired' ? `expired ${fmt.date(k.expires_at)}` : `expires ${fmt.date(k.expires_at)} · ${used}`
              return (
                <SoftListRow
                  key={k.id}
                  className="min-h-14"
                  leading={<SquareTerminal />}
                  title={<span>{k.name} <span className="font-mono text-label text-[var(--lx-fg-muted)]">{k.display}</span></span>}
                  subtitle={(
                    <span className="flex flex-wrap items-center gap-1">
                      <span>{detail}</span>
                      {k.scopes.map((s) => <TintTag key={s} tone="blue">{s}</TintTag>)}
                    </span>
                  )}
                  trailing={(
                    <span className="flex items-center gap-2">
                      <TintTag tone={tag.tone}>{tag.label}</TintTag>
                      <RowActions
                        label={k.name}
                        qualifySingle
                        actions={[{ label: 'Revoke', allowed: k.status === 'active', onSelect: () => { setDialogError(null); setRevoking(k) } }]}
                      />
                    </span>
                  )}
                />
              )
            })}
          </SoftList>
        )}
      </SoftSection>

      <FormDialog
        open={!!form}
        wide
        title="Create management key"
        formId="create-management-key"
        submitLabel="Create key"
        busy={busy}
        error={dialogError}
        stepUp={CREATE_PURPOSE}
        onSubmit={create}
        onClose={() => { if (!busy) setForm(null) }}
      >
        {form && (
          <>
            <Field label="Name" hint="What the key is for, such as the pipeline that uses it.">
              <Input value={form.name} maxLength={MAX_NAME_CHARS} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            </Field>
            <Field label="Scopes" hint="What the key may do. Each scope opens one area of the console's API.">
              <div className="flex flex-col gap-2" role="group" aria-label="Scopes">
                <PressChipGroup>
                  {data.scopes.map((s) => (
                    <PressChip
                      key={s.scope}
                      mono
                      pressed={form.scopes.includes(s.scope)}
                      onPressedChange={() => setForm({ ...form, scopes: toggleScope(data.scopes, form.scopes, s.scope) })}
                      title={s.description}
                    >
                      {s.scope}
                    </PressChip>
                  ))}
                </PressChipGroup>
                <ul className="m-0 flex list-none flex-col gap-0.5 p-0 text-label leading-5 text-[var(--lx-fg-muted)]">
                  {data.scopes.filter((s) => form.scopes.includes(s.scope)).map((s) => (
                    <li key={s.scope}><span className="font-mono">{s.scope}</span>: {s.description}</li>
                  ))}
                </ul>
              </div>
            </Field>
            <SelectField
              label="Expires after"
              value={form.days}
              options={EXPIRY_OPTIONS}
              onChange={(days) => setForm({ ...form, days })}
              hint="A key always expires. Make a new one before it does."
            />
          </>
        )}
      </FormDialog>

      <Dialog open={!!secret} onOpenChange={(open) => { if (!open) setSecret(null) }}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="pr-8">{secret ? `Key for ${secret.name}` : 'Key'}</DialogTitle>
          </DialogHeader>
          {secret && (
            <div className="flex flex-col gap-3 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
              <Notice tone="warning">Copy it now. This is the only time it's shown, and it can't be shown again. Lullaby keeps only a fingerprint of it.</Notice>
              <CopyValue value={secret.value} label="Copy key" data-testid="one-time-secret" />
              <p className="m-0">Send it as <code className="font-mono">Authorization: Bearer …</code> to the console's API routes its scopes open.</p>
            </div>
          )}
          <DialogFooter>
            <Button onClick={() => setSecret(null)}>I have copied it</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <ConfirmDialog
        isOpen={!!revoking}
        title="Revoke this management key?"
        confirmLabel="Revoke key"
        pending={busy}
        error={dialogError}
        onConfirm={revoke}
        onCancel={() => setRevoking(null)}
      >
        <p>{revoking ? `"${revoking.name}" stops working at once for every script that uses it. This can't be undone.` : ''}</p>
      </ConfirmDialog>
    </SoftPage>
  )
}
