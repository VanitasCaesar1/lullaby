import { useCallback, useEffect, useState } from 'react'
import { ErrorMessage, SuccessMessage } from '@/components/feedback/ErrorMessage'
import { Cpu, KeyRound, Plus } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/shadcn/dialog'
import { Input } from '@/components/shadcn/input'
import { PressChip, PressChipGroup } from '@/components/soft/PressChip'
import { Card, EmptyState, ListSkeleton, Notice, SoftList, SoftListRow, SoftSection, TintTag, Tray, RowActions } from '@/components/soft/soft-kit'
import { ConfirmDialog, CopyValue, Field, FormDialog, SelectField, type MintProof } from '@/components/dashboard/shared'
import { ApiError } from '@/lib/api'
import { orgDevelopers, type AccountOrgScopes } from '@/lib/api-helpers'
import {
  appRequest, CREDENTIAL_EXPIRY, CREDENTIAL_PURPOSE, createBlock, expiryLabel, KEY_EXPIRY, keyRequest, liveCredentials,
  markKeyRevoked, MAX_NAME_CHARS, scopeOptions, secretFromCredential, secretFromKey, splitApps, splitKeys, standing,
  statusTag, toggleScope, type ApiKeyRow, type DeveloperScope, type MachineAppRow, type OneTimeSecret, type ScopeOption,
} from '@/lib/developerCredentials'
import { useAuth } from '@/lib/auth'
import { fmt } from '@/lib/utils'
import { OrgWebhooksSection } from './OrgWebhooksSection'
import { errText } from './orgShared'

/**
 * The organization's API keys and machine apps. A key lets a service ask Lullaby whether it is valid; a
 * machine app trades a secret for a short-lived JWT. Creating needs a seat held directly in this organization and a fresh
 * proof; a platform administrator can list, revoke and disable. The rules are in `lib/developerCredentials.ts`.
 */

function ScopePicker({ options, value, onChange }: { options: ScopeOption[]; value: string[]; onChange: (next: string[]) => void }) {
  if (options.length === 0) {
    return <EmptyState compact title="No scopes are registered yet">A platform administrator registers them.</EmptyState>
  }
  return (
    <div className="flex flex-col gap-2" role="group" aria-label="Scopes">
      <PressChipGroup>
        {options.map((o) => (
          <PressChip
            key={o.name}
            mono
            pressed={value.includes(o.name)}
            onPressedChange={() => onChange(toggleScope(value, o.name))}
            title={o.description}
          >
            {o.name}
          </PressChip>
        ))}
      </PressChipGroup>
      <ul className="m-0 flex list-none flex-col gap-0.5 p-0 text-label leading-5 text-[var(--lx-fg-muted)]">
        {options.filter((o) => value.includes(o.name) && o.description).map((o) => <li key={o.name}><span className="font-mono">{o.name}</span>: {o.description}</li>)}
      </ul>
    </div>
  )
}

function ScopeTags({ scopes }: { scopes: string[] }) {
  return <span className="inline-flex flex-wrap gap-1 align-middle">{scopes.map((s) => <TintTag key={s} tone="blue">{s}</TintTag>)}</span>
}

function keyDetail(k: ApiKeyRow): string {
  const used = k.last_used_at ? `last used ${fmt.relative(k.last_used_at)}` : 'never used'
  if (k.status === 'revoked') return `revoked ${k.revoked_at ? fmt.date(k.revoked_at) : ''}`.trim()
  if (k.status === 'expired') return `expired ${fmt.date(k.expires_at)}`
  return `expires ${fmt.date(k.expires_at)} · ${used}`
}

export function OrgDevelopersTab({ orgId, scopes }: { orgId: string; scopes: AccountOrgScopes }) {
  const [auth] = useAuth()
  const who = standing(scopes.my_scopes, auth.isAdmin)
  const block = createBlock(who)
  const canCreate = who === 'seat'

  const [keys, setKeys] = useState<ApiKeyRow[]>([])
  const [apps, setApps] = useState<MachineAppRow[]>([])
  const [registry, setRegistry] = useState<DeveloperScope[]>([])
  const [loading, setLoading] = useState(true)
  const [refused, setRefused] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  // The secret of the key, app credential just made: set from a create answer, cleared when the dialog closes.
  const [secret, setSecret] = useState<OneTimeSecret | null>(null)

  const [keyForm, setKeyForm] = useState<{ name: string; scopes: string[]; days: string } | null>(null)
  const [appForm, setAppForm] = useState<{ name: string; scopes: string[] } | null>(null)
  const [credentialFor, setCredentialFor] = useState<{ app: MachineAppRow; days: string } | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const [revokeKey, setRevokeKey] = useState<ApiKeyRow | null>(null)
  const [disableApp, setDisableApp] = useState<MachineAppRow | null>(null)
  const [revokeCredential, setRevokeCredential] = useState<{ app: MachineAppRow; id: string; display: string } | null>(null)
  const [confirmError, setConfirmError] = useState<string | null>(null)

  const options = scopeOptions(registry)

  const load = useCallback(() => {
    setError('')
    Promise.all([orgDevelopers.keys(orgId), orgDevelopers.apps(orgId), orgDevelopers.scopes(orgId)])
      .then(([k, a, s]) => { setKeys(k.api_keys); setApps(a.machine_apps); setRegistry(s.scopes); setRefused(false) })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 403) setRefused(true)
        else setError(errText(err))
      })
      .finally(() => setLoading(false))
  }, [orgId])
  useEffect(() => { load() }, [load])

  const createKey = async (mintProof: MintProof) => {
    if (!keyForm) return
    const request = keyRequest({ name: keyForm.name, scopes: keyForm.scopes, days: Number(keyForm.days) }, options)
    if (!request.ok) { setFormError(request.error); return }
    setBusy(true); setFormError(null)
    try {
      const proof = await mintProof()
      const created = await orgDevelopers.createKey(orgId, request.body, proof)
      const split = secretFromKey(created)
      setSecret(split.secret)
      setKeys((list) => [split.row, ...list])
      setKeyForm(null)
    } catch (err) {
      setFormError(errText(err))
    } finally { setBusy(false) }
  }

  const createApp = async (mintProof: MintProof) => {
    if (!appForm) return
    const request = appRequest(appForm, options)
    if (!request.ok) { setFormError(request.error); return }
    setBusy(true); setFormError(null)
    try {
      const proof = await mintProof()
      const created = await orgDevelopers.createApp(orgId, request.body, proof)
      setApps((list) => [created.machine_app, ...list])
      setAppForm(null)
      setSuccess(`Machine app "${created.machine_app.name}" is created. Add a secret to let it sign in.`)
    } catch (err) {
      setFormError(errText(err))
    } finally { setBusy(false) }
  }

  const createCredential = async (mintProof: MintProof) => {
    if (!credentialFor) return
    const { app } = credentialFor
    setBusy(true); setFormError(null)
    try {
      const proof = await mintProof()
      const created = await orgDevelopers.createCredential(orgId, app.client_id, Number(credentialFor.days), proof)
      const split = secretFromCredential(created, app)
      setSecret(split.secret)
      setApps((list) => list.map((a) => (a.client_id === app.client_id ? { ...a, credentials: [split.row, ...a.credentials] } : a)))
      setCredentialFor(null)
    } catch (err) {
      setFormError(errText(err))
    } finally { setBusy(false) }
  }

  const doRevokeKey = async () => {
    if (!revokeKey) return
    setBusy(true); setConfirmError(null)
    try {
      await orgDevelopers.revokeKey(orgId, revokeKey.id)
      setKeys((list) => markKeyRevoked(list, revokeKey.id, auth.user?.id ?? '', new Date().toISOString()))
      setSuccess(`Key "${revokeKey.name}" is revoked. It stops working at once.`)
      setRevokeKey(null)
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  const doDisableApp = async () => {
    if (!disableApp) return
    setBusy(true); setConfirmError(null)
    try {
      await orgDevelopers.disableApp(orgId, disableApp.client_id)
      setSuccess(`Machine app "${disableApp.name}" is disabled and its secrets are revoked.`)
      setDisableApp(null)
      load()
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  const doRevokeCredential = async () => {
    if (!revokeCredential) return
    setBusy(true); setConfirmError(null)
    try {
      await orgDevelopers.revokeCredential(orgId, revokeCredential.app.client_id, revokeCredential.id)
      setSuccess('The secret is revoked. A service that uses it can no longer get a token.')
      setRevokeCredential(null)
      load()
    } catch (err) { setConfirmError(errText(err)) } finally { setBusy(false) }
  }

  if (loading) return <ListSkeleton rows={3} />

  if (refused) {
    return (
      <Notice tone="info" title="Managed by a seat in this organization">
        API keys and machine apps are managed by an Owner or Admin who holds a seat in this organization itself. A seat in a parent organization doesn't carry over.
      </Notice>
    )
  }

  const { live, past } = splitKeys(keys)
  const { live: liveApps, disabled: disabledApps } = splitApps(apps)

  return (
    <div className="flex flex-col gap-7">
      <SuccessMessage>{success}</SuccessMessage>
      <ErrorMessage error={error} />
      {block && <Notice tone="info">{block}</Notice>}

      <SoftSection
        title="API keys"
        footnote="A service sends the key as a bearer token and asks Lullaby whether it's valid, so revoking works at once. Keys belong to the organization, not to a person."
      >
        <div className="mb-3 flex justify-end">
          <Button disabled={!canCreate} title={block ?? undefined} onClick={() => { setFormError(null); setKeyForm({ name: '', scopes: [], days: String(KEY_EXPIRY.default) }) }}>
            <Plus /> Create key
          </Button>
        </div>
        {live.length === 0 ? (
          <EmptyState compact title="No live API keys">Create a key for a service that needs to call an API for this organization.</EmptyState>
        ) : (
          <Tray>
            <SoftList>
              {live.map((k) => (
                <SoftListRow
                  key={k.id}
                  leading={<KeyRound />}
                  title={k.name}
                  subtitle={<span><span className="font-mono">{k.display}</span> · {keyDetail(k)} · <ScopeTags scopes={k.scopes} /></span>}
                  trailing={(
                    <RowActions label={`key ${k.name}`} qualifySingle actions={[{ label: 'Revoke', allowed: true, destructive: true, onSelect: () => { setConfirmError(null); setRevokeKey(k) } }]} />
                  )}
                />
              ))}
            </SoftList>
          </Tray>
        )}
        {past.length > 0 && (
          <details className="mt-3">
            <summary className="cursor-pointer text-body-sm text-[var(--lx-fg-muted)]">Revoked and expired keys ({past.length})</summary>
            <Tray className="mt-2">
              <SoftList>
                {past.map((k) => (
                  <SoftListRow
                    key={k.id}
                    leading={<KeyRound />}
                    title={k.name}
                    subtitle={<span className="font-mono">{k.display} · {keyDetail(k)}</span>}
                    trailing={<TintTag tone={statusTag(k.status).tone}>{statusTag(k.status).label}</TintTag>}
                  />
                ))}
              </SoftList>
            </Tray>
          </details>
        )}
      </SoftSection>

      <SoftSection
        title="Machine apps"
        footnote="A machine app trades a secret at the token endpoint for a JWT that lives 15 minutes, for a service that verifies tokens itself. Each app can hold two live secrets, so one can be replaced without downtime."
      >
        <div className="mb-3 flex justify-end">
          <Button disabled={!canCreate} title={block ?? undefined} onClick={() => { setFormError(null); setAppForm({ name: '', scopes: [] }) }}>
            <Plus /> Create app
          </Button>
        </div>
        {liveApps.length === 0 ? (
          <EmptyState compact title="No machine apps">Create an app for a service that signs in with its own secret.</EmptyState>
        ) : (
          <div className="flex flex-col gap-4">
            {liveApps.map((app) => {
              const secrets = liveCredentials(app)
              return (
                <Card key={app.client_id} className="flex flex-col gap-3 p-5">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="m-0 flex items-center gap-2 text-body font-medium leading-5"><Cpu size={16} aria-hidden /> {app.name}</p>
                      <p className="m-0 mt-1"><ScopeTags scopes={app.scopes} /></p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="outline" disabled={!canCreate || secrets.length >= 2} title={secrets.length >= 2 ? 'Revoke a secret first: an app holds two at most.' : block ?? undefined} onClick={() => { setFormError(null); setCredentialFor({ app, days: String(CREDENTIAL_EXPIRY.default) }) }}>
                        <Plus /> New secret
                      </Button>
                      <Button variant="ghost" className="text-[var(--lx-danger-fg)] hover:text-[var(--lx-danger-fg)]" onClick={() => { setConfirmError(null); setDisableApp(app) }}>
                        Disable
                      </Button>
                    </div>
                  </div>
                  <CopyValue value={app.client_id} label={`Copy client id of ${app.name}`} />
                  {app.credentials.length === 0 ? (
                    <EmptyState compact title="No secret yet">The app can't get a token until you add one.</EmptyState>
                  ) : (
                    <SoftList>
                      {app.credentials.map((c) => (
                        <SoftListRow
                          key={c.id}
                          title={<span className="font-mono text-body-sm">{c.display}</span>}
                          subtitle={c.status === 'revoked' ? 'revoked' : c.status === 'expired' ? `expired ${fmt.date(c.expires_at)}` : `expires ${fmt.date(c.expires_at)} · ${c.last_used_at ? `last used ${fmt.relative(c.last_used_at)}` : 'never used'}`}
                          trailing={c.status === 'active' ? (
                            <RowActions label={`secret ${c.hint} of ${app.name}`} qualifySingle actions={[{ label: 'Revoke', allowed: true, destructive: true, onSelect: () => { setConfirmError(null); setRevokeCredential({ app, id: c.id, display: c.display }) } }]} />
                          ) : <TintTag tone={statusTag(c.status).tone}>{statusTag(c.status).label}</TintTag>}
                        />
                      ))}
                    </SoftList>
                  )}
                </Card>
              )
            })}
          </div>
        )}
        {disabledApps.length > 0 && (
          <details className="mt-3">
            <summary className="cursor-pointer text-body-sm text-[var(--lx-fg-muted)]">Disabled apps ({disabledApps.length})</summary>
            <Tray className="mt-2">
              <SoftList>
                {disabledApps.map((a) => (
                  <SoftListRow key={a.client_id} leading={<Cpu />} title={a.name} subtitle={<span className="font-mono">{a.client_id}</span>} trailing={<TintTag tone="neutral">Disabled</TintTag>} />
                ))}
              </SoftList>
            </Tray>
          </details>
        )}
      </SoftSection>

      <OrgWebhooksSection orgId={orgId} myScopes={scopes.my_scopes} />

      <FormDialog
        open={!!keyForm}
        wide
        title="Create API key"
        formId="create-api-key"
        submitLabel="Create key"
        busy={busy}
        error={formError}
        stepUp={CREDENTIAL_PURPOSE}
        onSubmit={createKey}
        onClose={() => setKeyForm(null)}
      >
        {keyForm && (
          <>
            <Field label="Name" hint="What the key is for, such as the service that uses it.">
              <Input value={keyForm.name} maxLength={MAX_NAME_CHARS} onChange={(e) => setKeyForm({ ...keyForm, name: e.target.value })} required />
            </Field>
            <Field label="Scopes" hint="What the key may do. Only registered scopes are offered.">
              <ScopePicker options={options} value={keyForm.scopes} onChange={(next) => setKeyForm({ ...keyForm, scopes: next })} />
            </Field>
            <SelectField
              label="Expires after"
              value={keyForm.days}
              options={KEY_EXPIRY.options.map((d) => ({ id: String(d), label: expiryLabel(d) }))}
              onChange={(days) => setKeyForm({ ...keyForm, days })}
              hint="A key always expires. Make a new one before it does."
            />
          </>
        )}
      </FormDialog>

      <FormDialog
        open={!!appForm}
        wide
        title="Create machine app"
        formId="create-machine-app"
        submitLabel="Create app"
        busy={busy}
        error={formError}
        stepUp={CREDENTIAL_PURPOSE}
        onSubmit={createApp}
        onClose={() => setAppForm(null)}
      >
        {appForm && (
          <>
            <Field label="Name" hint="The service that will sign in as this app.">
              <Input value={appForm.name} maxLength={MAX_NAME_CHARS} onChange={(e) => setAppForm({ ...appForm, name: e.target.value })} required />
            </Field>
            <Field label="Scopes" hint="What its tokens may do. Only registered scopes are offered.">
              <ScopePicker options={options} value={appForm.scopes} onChange={(next) => setAppForm({ ...appForm, scopes: next })} />
            </Field>
          </>
        )}
      </FormDialog>

      <FormDialog
        open={!!credentialFor}
        title={credentialFor ? `New secret for ${credentialFor.app.name}` : 'New secret'}
        formId="create-machine-secret"
        submitLabel="Create secret"
        busy={busy}
        error={formError}
        stepUp={CREDENTIAL_PURPOSE}
        onSubmit={createCredential}
        onClose={() => setCredentialFor(null)}
      >
        {credentialFor && (
          <SelectField
            label="Expires after"
            value={credentialFor.days}
            options={CREDENTIAL_EXPIRY.options.map((d) => ({ id: String(d), label: expiryLabel(d) }))}
            onChange={(days) => setCredentialFor({ ...credentialFor, days })}
            hint="The secret is shown once, right after you create it."
          />
        )}
      </FormDialog>

      <ConfirmDialog
        isOpen={!!revokeKey}
        title="Revoke this API key?"
        confirmLabel="Revoke key"
        pending={busy}
        error={confirmError}
        onConfirm={doRevokeKey}
        onCancel={() => setRevokeKey(null)}
      >
        <p>{revokeKey ? `"${revokeKey.name}" stops working at once for every service that uses it. This can't be undone.` : ''}</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={!!disableApp}
        title="Disable this machine app?"
        confirmLabel="Disable app"
        pending={busy}
        error={confirmError}
        onConfirm={doDisableApp}
        onCancel={() => setDisableApp(null)}
      >
        <p>{disableApp ? `"${disableApp.name}" can no longer get a token and all its secrets are revoked. Tokens it already holds work until they expire, within 15 minutes.` : ''}</p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={!!revokeCredential}
        title="Revoke this secret?"
        confirmLabel="Revoke secret"
        pending={busy}
        error={confirmError}
        onConfirm={doRevokeCredential}
        onCancel={() => setRevokeCredential(null)}
      >
        <p>{revokeCredential ? `A service that uses ${revokeCredential.display} can no longer get a token for ${revokeCredential.app.name}.` : ''}</p>
      </ConfirmDialog>

      <Dialog open={!!secret} onOpenChange={(open) => { if (!open) setSecret(null) }}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="pr-8">{secret?.title ?? 'Secret'}</DialogTitle>
          </DialogHeader>
          {secret && (
            <div className="flex flex-col gap-3 text-body-sm leading-5 text-[var(--lx-fg-muted)]">
              <Notice tone="warning">Copy it now. This is the only time it's shown, and it can't be shown again. Lullaby keeps only a fingerprint of it.</Notice>
              <CopyValue value={secret.value} label="Copy secret" data-testid="one-time-secret" />
              <p className="m-0">{secret.howTo}</p>
            </div>
          )}
          <DialogFooter>
            <Button onClick={() => setSecret(null)}>I have copied it</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
