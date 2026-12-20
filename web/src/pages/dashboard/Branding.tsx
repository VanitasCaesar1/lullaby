import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { ErrorMessage } from '@/components/feedback/ErrorMessage'
import { CATALOGUES, LOCALE_NAMES, LOCALES, type Locale } from '@/lib/i18n'
import { useNavigate, useSearchParams } from 'react-router'
import { ImageUp, RotateCcw, Trash2, Upload } from 'lucide-react'
import { Button } from '@/components/shadcn/button'
import { Input } from '@/components/shadcn/input'
import { Switch } from '@/components/shadcn/switch'
import { Textarea } from '@/components/shadcn/textarea'
import {
  Notice, SegmentedControl, SoftPage, SoftPageHeader, SoftSection,
} from '@/components/soft/soft-kit'
import {
  ChoiceSelect, ConfirmDialog, Field, ListSkeleton, SelectField,
} from '@/components/dashboard/shared'
import { DropThumb, DropZone, useFileDropGuard } from '@/components/dashboard/DropZone'
import { BrandPreview, type PreviewWidth } from '@/components/dashboard/BrandPreview'
import {
  AdminApiError, adminErrorText, getAppBranding, getBranding, previewAppBranding, previewBranding, resetAppBranding,
  resetBranding, saveAppBranding, saveBranding, uploadBrandAsset,
} from '@/lib/api-helpers'
import { clientApi } from '@/lib/api'
import { DEFAULT_PAGE, DEFAULT_PAGE_DARK, DEFAULT_PRIMARY, parseBrand, safeColor, safeImageUrl, type Brand, type FontId } from '@/lib/branding'
import {
  BUTTONS, CHANGE_PURPOSE, CORNERS, DENSITIES, ELEVATIONS, LAYOUTS, MOTIONS, SCHEMES, draftOf, draftProblems,
  groupedKeys, isDirty, previewApp, previewDeployment, saveBody, withServerColours, type AppBrandingView,
  type BrandPreviewAnswer, type BrandSettings, type CssIssue, type DeploymentBrandingView, type Draft, type GateProblem,
  type TextField,
} from '@/lib/brandEditor'
import { toast } from '@/lib/toast'
import { safeUrl } from '@/lib/safeUrl'

type Scope = { kind: 'deployment' } | { kind: 'app'; clientId: string }

/** A colour: the system picker beside a hex field. Empty inherits. */
function ColorField({ label, value, placeholder, error, hint, onChange }: {
  label: string
  value: string
  placeholder: string
  error?: string
  hint?: string
  onChange: (v: string) => void
}) {
  const swatch = safeColor(value) ?? safeColor(placeholder) ?? DEFAULT_PRIMARY
  return (
    <Field label={label} error={error} hint={hint}>
      <div className="flex items-center gap-2">
        <input
          type="color"
          aria-label={`${label}: pick`}
          value={swatch}
          onChange={(e) => onChange(e.target.value)}
          className="size-11 shrink-0 cursor-pointer rounded-3 border border-[var(--lx-border-interactive)] bg-transparent p-1 [corner-shape:squircle]"
        />
        <Input
          value={value}
          placeholder={placeholder}
          spellCheck={false}
          className="min-w-0 flex-1 font-mono tabular-nums"
          onChange={(e) => onChange(e.target.value)}
          aria-invalid={error ? true : undefined}
        />
      </div>
    </Field>
  )
}

/** An image or font: an uploaded file or an https address. Empty inherits. */
function AssetField({ label, value, placeholder, error, hint, accept, dark, onChange }: {
  label: string
  /** Show the thumbnail on the dark theme's tray (a logo for dark pages). */
  dark?: boolean
  value: string
  placeholder?: string
  error?: string
  hint?: string
  accept: string
  onChange: (v: string) => void
}) {
  const file = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [uploadError, setUploadError] = useState<string | null>(null)
  // The picture just dropped or chosen, shown while it uploads and until the field's value moves on.
  const [preview, setPreview] = useState<{ src: string; url: string | null; n: number } | null>(null)
  const isImage = accept.startsWith('image')
  const image = isImage ? safeUrl(safeImageUrl(value)) : null
  const shown = preview && (preview.url === null || preview.url === value) ? preview.src : image
  useEffect(() => {
    const src = preview?.src
    return () => { if (src) URL.revokeObjectURL(src) }
  }, [preview?.src])
  const upload = async (f: File) => {
    setBusy(true); setUploadError(null)
    let src: string | null = null
    try { src = isImage ? URL.createObjectURL(f) : null } catch { /* no preview; the upload goes on */ }
    if (src) setPreview((p) => ({ src: src!, url: null, n: (p?.n ?? 0) + 1 }))
    try {
      const asset = await uploadBrandAsset(f)
      setPreview((p) => (p ? { ...p, url: asset.url } : p))
      onChange(asset.url)
    } catch (err) {
      setPreview(null)
      setUploadError(adminErrorText(err))
    } finally {
      setBusy(false)
      if (file.current) file.current.value = ''
    }
  }
  return (
    <Field label={label} error={uploadError ?? error} hint={hint}>
      <DropZone
        accept={accept}
        label={label.toLowerCase()}
        disabled={busy}
        onFile={(f) => void upload(f)}
        onReject={() => setUploadError(isImage ? 'Drop an image file.' : 'Drop a WOFF2 or WOFF font file.')}
        className="flex items-center gap-2"
      >
        <DropThumb
          src={shown}
          fresh={preview?.n ?? 0}
          className={`${dark ? 'dark ' : ''}grid size-11 shrink-0 place-items-center overflow-hidden rounded-3 bg-[var(--lx-bg-subtle)] [corner-shape:squircle]`}
        >
          <ImageUp aria-hidden className="size-5 text-[var(--lx-fg-muted)]" />
        </DropThumb>
        <Input
          className="min-w-0 flex-1"
          value={value}
          placeholder={placeholder ?? 'https://… or upload'}
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
          aria-invalid={error ? true : undefined}
        />
        <input ref={file} type="file" accept={accept} hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f) }} />
        <Button type="button" variant="outline" size="sm" loading={busy} aria-label={`Upload ${label.toLowerCase()}`} onClick={() => file.current?.click()}>
          <Upload aria-hidden /> <span className="max-sm:sr-only">Upload</span>
        </Button>
        {value ? (
          <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove ${label.toLowerCase()}`} onClick={() => onChange('')}>
            <Trash2 aria-hidden />
          </Button>
        ) : null}
      </DropZone>
    </Field>
  )
}

/** The colour fields, by the names the server's gate uses. */
const COLOR_LABELS: Record<string, string> = {
  primary_color: 'Primary',
  primary_color_dark: 'Primary on dark',
  background_color: 'Page background',
  background_color_dark: 'Page background on dark',
}

/**
 * The contrast gate's refusal: what fails, by how much, and for a page colour the nearest one that passes, as one
 * click. Saving stays off until every pair passes.
 */
function GateNotice({ problems, onFix }: { problems: GateProblem[]; onFix: (field: string, colour: string) => void }) {
  if (problems.length === 0) return null
  return (
    <Notice tone="error" title="Can't publish these colours">
      <ul className="m-0 flex list-none flex-col gap-2 p-0">
        {problems.map((p) => (
          <li key={`${p.field}:${p.message}`} className="flex flex-wrap items-center justify-between gap-2">
            <span>
              <span className="font-medium">{COLOR_LABELS[p.field] ?? p.field}:</span> {p.message}.
            </span>
            {p.suggestion ? (
              <Button type="button" variant="outline" size="sm" onClick={() => onFix(p.field, p.suggestion!)}>
                Use <span className="font-mono tabular-nums">{p.suggestion}</span>
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
    </Notice>
  )
}

/**
 * What the part contract says about the stylesheet: rules it refuses now, and rules that still work but a later
 * release refuses, each with the part selector to use instead.
 */
function CssIssues({ refused, warnings }: { refused: CssIssue[]; warnings: CssIssue[] }) {
  if (refused.length === 0 && warnings.length === 0) return null
  const row = (i: CssIssue) => (
    <li key={`${i.line}:${i.found}:${i.message}`} className="flex flex-col gap-0.5">
      <span>
        <span className="font-medium tabular-nums">Line {i.line}</span>{' '}
        <code className="break-all font-mono text-label">{i.found}</code>
      </span>
      <span className="text-[var(--lx-fg-muted)]">
        {i.message}
        {i.replacement ? <> Use <code className="break-all font-mono text-label text-[var(--lx-fg)]">{i.replacement}</code>.</> : null}
      </span>
    </li>
  )
  return (
    <div className="flex flex-col gap-3">
      {refused.length > 0 ? (
        <Notice tone="error" title="Can't publish this stylesheet">
          <ul className="m-0 flex list-none flex-col gap-2 p-0">{refused.map(row)}</ul>
        </Notice>
      ) : null}
      {warnings.length > 0 ? (
        <Notice tone="warning" title="Rules a later release refuses">
          <p className="m-0 mb-2">They work today. Rewrite them with the part selectors before the next major release.</p>
          <ul className="m-0 flex list-none flex-col gap-2 p-0">{warnings.map(row)}</ul>
        </Notice>
      ) : null}
    </div>
  )
}

/** Issues the same rule twice (a warning the server repeats among the refusals) shown once. */
function distinct(issues: CssIssue[], without: CssIssue[] = []): CssIssue[] {
  const key = (i: CssIssue) => `${i.line}\n${i.found}\n${i.message}`
  const skip = new Set(without.map(key))
  const seen = new Set<string>()
  return issues.filter((i) => {
    const k = key(i)
    if (skip.has(k) || seen.has(k)) return false
    seen.add(k)
    return true
  })
}

/** A row of choices that scrolls sideways on a narrow screen instead of overflowing the section. */
function Choices({ children }: { children: ReactNode }) {
  return <div className="-mx-1 max-w-[calc(100%+0.5rem)] overflow-x-auto px-1 py-0.5 [scrollbar-width:none] [&>*]:w-max [&_button]:whitespace-nowrap">{children}</div>
}

function Group({ title, children, footnote }: { title: string; children: ReactNode; footnote?: ReactNode }) {
  return (
    <SoftSection title={title} footnote={footnote}>
      <div className="flex flex-col gap-4">{children}</div>
    </SoftSection>
  )
}

/**
 * Branding: how the hosted sign-in pages, the emails and the console look and what they say, for the whole deployment
 * or for one app, with a live preview of the sign-in page (light or dark, desktop or phone) that follows every edit.
 * Publishing asks the person to confirm it is them (`console_branding_change`); it takes effect at once on this
 * server and within ten seconds on the others. The rules are in `lib/brandEditor.ts`.
 */
export default function Branding() {
  useFileDropGuard()
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const appId = params.get('app') ?? ''
  const scope: Scope = appId ? { kind: 'app', clientId: appId } : { kind: 'deployment' }

  const [deployment, setDeployment] = useState<DeploymentBrandingView | null>(null)
  const [app, setApp] = useState<AppBrandingView | null>(null)
  const [apps, setApps] = useState<{ id: string; label: string }[]>([])
  const [draft, setDraft] = useState<Draft | null>(null)
  // The language whose words the editor shows and saves (the rest of the brand is one for every language).
  const [textLocale, setTextLocale] = useState<Locale>('en')
  const [loadError, setLoadError] = useState<string | null>(null)
  const [dark, setDark] = useState(false)
  const [width, setWidth] = useState<PreviewWidth>('desktop')
  const [publishing, setPublishing] = useState(false)
  const [confirmPublish, setConfirmPublish] = useState(false)
  const [confirmReset, setConfirmReset] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  // The server's answer for the current draft (its colours, the gate, the CSS contract), and a refusal at save time.
  const [answer, setAnswer] = useState<BrandPreviewAnswer | null>(null)
  const [serverBrand, setServerBrand] = useState<Brand | null>(null)
  const [saveGate, setSaveGate] = useState<GateProblem[]>([])
  const [saveCss, setSaveCss] = useState<CssIssue[]>([])

  const load = useCallback(() => {
    setLoadError(null)
    setDraft(null)
    const deploymentRead = getBranding().then((d) => { setDeployment(d); return d })
    if (appId) {
      Promise.all([deploymentRead, getAppBranding(appId)])
        .then(([, a]) => { setApp(a); setDraft(draftOf(a.settings)) })
        .catch((err) => setLoadError(adminErrorText(err)))
    } else {
      deploymentRead
        .then((d) => { setApp(null); setDraft(draftOf(d.settings, d.texts, textLocale)) })
        .catch((err) => setLoadError(adminErrorText(err)))
    }
  }, [appId])
  useEffect(() => { load() }, [load])
  useEffect(() => {
    clientApi.list()
      .then((list) => setApps(list.map((c) => ({ id: c.client_id, label: c.client_name || c.client_id }))))
      .catch(() => setApps([]))
  }, [])

  const set = <K extends TextField>(field: K, value: BrandSettings[K]) =>
    setDraft((d) => (d ? { ...d, settings: { ...d.settings, [field]: value } } : d))
  const setText = (key: string, value: string) => setDraft((d) => (d ? { ...d, texts: { ...d.texts, [key]: value } } : d))

  // Ask the server what the draft makes: the scales and labels are its maths, not the console's. A short pause after
  // typing; an answer for an older draft is dropped.
  const settingsKey = draft ? JSON.stringify(saveBody(draft).settings) : ''
  const asked = useRef(0)
  useEffect(() => {
    if (!settingsKey || (appId ? !app : !deployment)) return
    const settings = JSON.parse(settingsKey) as BrandSettings
    const n = ++asked.current
    const timer = setTimeout(() => {
      const read = appId ? previewAppBranding(appId, settings) : previewBranding(settings)
      read
        .then((a) => {
          if (n !== asked.current) return
          setAnswer(a)
          setServerBrand(parseBrand(a.resolved))
        })
        // A draft the server can't read yet (a half-typed colour) keeps the last answer; the field says what's wrong.
        .catch(() => undefined)
    }, 250)
    return () => clearTimeout(timer)
  }, [settingsKey, appId, app, deployment])
  useEffect(() => { setSaveGate([]); setSaveCss([]) }, [settingsKey])
  useEffect(() => { setAnswer(null); setServerBrand(null) }, [appId])

  const preview = useMemo(() => {
    if (!draft) return null
    const local = scope.kind === 'app' ? (app ? previewApp(app, draft) : null) : (deployment ? previewDeployment(deployment, draft) : null)
    return local ? withServerColours(local, serverBrand) : null
  }, [draft, app, deployment, scope.kind, serverBrand])

  const problems = draft ? draftProblems(draft) : {}
  const view = scope.kind === 'app' ? app : deployment
  const warnings = answer?.warnings ?? view?.warnings ?? []
  const gate = saveGate.length ? saveGate : answer?.gate ?? []
  const cssRefused = distinct([...saveCss, ...(answer?.css_refused ?? [])])
  const cssWarnings = distinct(answer?.css_warnings ?? view?.css_warnings ?? [], cssRefused)
  const gateBy = Object.fromEntries(gate.map((g) => [g.field, g.message])) as Record<string, string | undefined>
  const dirty = !!draft && (scope.kind === 'app'
    ? !!app && isDirty(draft, app.settings)
    : !!deployment && isDirty(draft, deployment.settings, deployment.texts, textLocale))
  const hasProblems = Object.keys(problems).length > 0 || gate.length > 0 || cssRefused.length > 0

  // A refusal at save time (the draft changed on the server's side, or the preview hadn't answered yet): shown where
  // the preview's would be, so the one-click fix is there too.
  const refusal = (err: unknown): boolean => {
    if (!(err instanceof AdminApiError)) return false
    const body = (err.body ?? {}) as { problems?: GateProblem[]; css_issues?: CssIssue[] }
    if (err.code === 'contrast_too_low' && Array.isArray(body.problems)) {
      setSaveGate(body.problems)
      return true
    }
    if (err.code === 'invalid_branding' && Array.isArray(body.css_issues)) {
      setSaveCss(body.css_issues)
      return true
    }
    return false
  }

  const publish = async (proof?: string) => {
    if (!draft) return
    setPublishing(true); setActionError(null)
    try {
      if (scope.kind === 'app') {
        const saved = await saveAppBranding(scope.clientId, saveBody(draft).settings, proof)
        setApp(saved); setDraft(draftOf(saved.settings))
      } else {
        const saved = await saveBranding(saveBody(draft, deployment?.texts, textLocale), proof)
        setDeployment(saved); setDraft(draftOf(saved.settings, saved.texts, textLocale))
      }
      setConfirmPublish(false)
      toast.success('Branding published. Sign-in pages show it now.')
    } catch (err) {
      if (refusal(err)) setConfirmPublish(false)
      else setActionError(adminErrorText(err))
    } finally { setPublishing(false) }
  }

  const reset = async (proof?: string) => {
    setPublishing(true); setActionError(null)
    try {
      if (scope.kind === 'app') {
        const saved = await resetAppBranding(scope.clientId, proof)
        setApp(saved); setDraft(draftOf(saved.settings))
      } else {
        const saved = await resetBranding(proof)
        setDeployment(saved); setDraft(draftOf(saved.settings, saved.texts, textLocale))
      }
      setConfirmReset(false)
      toast.success(scope.kind === 'app' ? 'The app uses the deployment’s branding again.' : 'Branding is back to the defaults.')
    } catch (err) {
      setActionError(adminErrorText(err))
    } finally { setPublishing(false) }
  }

  const scopeOptions = [{ id: '', label: 'Every sign-in page' }, ...apps.map((a) => ({ id: a.id, label: a.label }))]
  const header = (
    <SoftPageHeader
      title="Branding"
      onBack={scope.kind === 'app' ? () => navigate('/dashboard/applications') : undefined}
      subtitle={scope.kind === 'app' && app ? `${app.app_name}’s sign-in pages, over the deployment’s brand.` : 'Sign-in pages, emails and the console.'}
      actions={(
        <div className="w-64 max-sm:w-full">
          <ChoiceSelect
            label="Branding for"
            value={appId}
            options={scopeOptions}
            onChange={(id: string) => setParams(id ? { app: id } : {})}
          />
        </div>
      )}
    />
  )

  if (loadError) return <SoftPage>{header}<ErrorMessage error={`Couldn't load the branding: ${loadError}`} /></SoftPage>
  if (!draft || !preview || !deployment) return <SoftPage>{header}<ListSkeleton rows={5} label="Loading branding" /></SoftPage>

  const s = draft.settings
  const under = scope.kind === 'app' && app ? previewApp(app, draftOf({})) : previewDeployment(deployment, draftOf({}))
  const str = (f: TextField) => (typeof s[f] === 'string' ? (s[f] as string) : '')
  const fonts = deployment.fonts.map((f) => ({ id: f.id, label: f.label }))
  const savedAt = scope.kind === 'app' ? app?.updated_at : deployment.updated_at
  const hasSaved = scope.kind === 'app' ? Object.keys(app?.settings ?? {}).length > 0 : Object.keys(deployment.settings).length > 0 || Object.keys(deployment.texts).length > 0

  return (
    <SoftPage>
      {header}

      <div className="grid grid-cols-1 gap-7 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <div className="flex min-w-0 flex-col gap-7">
          <Group title={scope.kind === 'app' ? 'Name and logo' : 'Product name and logo'}>
            <Field
              label={scope.kind === 'app' ? 'Name on its pages' : 'Product name'}
              error={problems.product_name}
              hint={scope.kind === 'app' ? undefined : 'In tab titles, emails, SMS codes, authenticator apps and passkey prompts.'}
            >
              <Input value={str('product_name')} placeholder={under.name} maxLength={64} onChange={(e) => set('product_name', e.target.value)} />
            </Field>
            <AssetField label="Logo" accept="image/*" value={str('logo_url')} placeholder={under.logoUrl ?? undefined} error={problems.logo_url} hint="Above the card. SVG or PNG, at most 512 KB." onChange={(v) => set('logo_url', v)} />
            <AssetField label="Logo on dark" dark accept="image/*" value={str('logo_dark_url')} placeholder={under.logoDarkUrl ?? undefined} error={problems.logo_dark_url} onChange={(v) => set('logo_dark_url', v)} />
            <AssetField label="Icon" accept="image/*" value={str('icon_url')} placeholder={under.iconUrl ?? undefined} error={problems.icon_url} hint="Square: the browser tab and the console." onChange={(v) => set('icon_url', v)} />
          </Group>

          <Group title="Colours">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <ColorField label="Primary" value={str('primary_color')} placeholder={under.colors.primary} error={problems.primary_color ?? gateBy.primary_color} onChange={(v) => set('primary_color', v)} />
              <ColorField label="Primary on dark" value={str('primary_color_dark')} placeholder={preview.colors.primaryDark} error={problems.primary_color_dark ?? gateBy.primary_color_dark} hint="Empty: lightened from the primary" onChange={(v) => set('primary_color_dark', v)} />
              <ColorField label="Page background" value={str('background_color')} placeholder={under.colors.background ?? DEFAULT_PAGE} error={problems.background_color ?? gateBy.background_color} onChange={(v) => set('background_color', v)} />
              <ColorField label="Page background on dark" value={str('background_color_dark')} placeholder={under.colors.backgroundDark ?? DEFAULT_PAGE_DARK} error={problems.background_color_dark ?? gateBy.background_color_dark} onChange={(v) => set('background_color_dark', v)} />
              <ColorField label="Grey tint" value={str('gray_tint')} placeholder={preview.colors.primary} error={problems.gray_tint} hint="The colour the greys lean toward. Empty: the primary." onChange={(v) => set('gray_tint', v)} />
            </div>
            <GateNotice problems={gate} onFix={(field, colour) => set(field as TextField, colour)} />
            {warnings.length > 0 ? (
              <Notice tone="warning" title="Hard to read">
                <ul className="m-0 list-none p-0">{warnings.map((w) => <li key={w.message}>{w.message}</li>)}</ul>
              </Notice>
            ) : null}
          </Group>

          <Group title="Layout and type">
            <Field label="Layout">
              <Choices><SegmentedControl label="Layout" items={LAYOUTS} value={s.layout ?? under.layout} onChange={(v) => set('layout', v)} /></Choices>
            </Field>
            {(s.layout ?? under.layout) !== 'centered' ? (
              <AssetField label="Background image" accept="image/*" value={str('background_image_url')} placeholder={under.backgroundImageUrl ?? undefined} error={problems.background_image_url} hint={(s.layout ?? under.layout) === 'split' ? 'The panel beside the card. Without one, the primary colour.' : 'Behind the whole page.'} onChange={(v) => set('background_image_url', v)} />
            ) : null}
            <Field label="Corners">
              <Choices><SegmentedControl label="Corners" items={CORNERS} value={s.corners ?? under.corners} onChange={(v) => set('corners', v)} /></Choices>
            </Field>
            <Field label="Buttons">
              <Choices><SegmentedControl label="Buttons" items={BUTTONS} value={s.button_style ?? under.buttonStyle} onChange={(v) => set('button_style', v)} /></Choices>
            </Field>
            <Field label="Density" hint="How much room the card's fields and buttons take.">
              <Choices><SegmentedControl label="Density" items={DENSITIES} value={s.density ?? under.density} onChange={(v) => set('density', v)} /></Choices>
            </Field>
            <Field label="Card" hint="Flush drops the shadow for a hairline, for a page with its own background.">
              <Choices><SegmentedControl label="Card" items={ELEVATIONS} value={s.elevation ?? under.elevation} onChange={(v) => set('elevation', v)} /></Choices>
            </Field>
            <Field label="Motion" hint="Off stops the card's animations. Visitors who ask for less motion never get it either way.">
              <Choices><SegmentedControl label="Motion" items={MOTIONS} value={s.motion ?? under.motion} onChange={(v) => set('motion', v)} /></Choices>
            </Field>
            <SelectField label="Typeface" value={(s.font ?? under.font) as FontId} options={fonts} hint="System fonts, or the bundled Instrument Sans with Fraunces titles; nothing is loaded from another site." onChange={(v) => set('font', v)} />
            {(s.font ?? under.font) === 'custom' ? (
              <AssetField label="Font file" accept=".woff2,.woff,font/woff2,font/woff" value={str('custom_font_url')} error={problems.custom_font_url} hint="WOFF2 or WOFF, at most 1 MB, served by this server." onChange={(v) => set('custom_font_url', v)} />
            ) : null}
            <Field label="Light or dark">
              <Choices><SegmentedControl label="Light or dark" items={SCHEMES} value={s.color_scheme ?? under.colorScheme} onChange={(v) => set('color_scheme', v)} /></Choices>
            </Field>
          </Group>

          <Group title="Words">
            {scope.kind === 'deployment' ? (
              <Field label="Language" hint={dirty ? 'Save or discard this language\'s changes before you switch.' : 'The hosted pages show the words of the language each person reads them in; an empty field shows Lullaby\'s own text in that language.'}>
                <Choices>
                  <SegmentedControl
                    label="Language"
                    items={LOCALES.map((l) => ({ value: l, label: LOCALE_NAMES[l] }))}
                    value={textLocale}
                    onChange={(l) => {
                      if (dirty || !deployment) return
                      setTextLocale(l)
                      setDraft(draftOf(deployment.settings, deployment.texts, l))
                    }}
                  />
                </Choices>
              </Field>
            ) : null}
            <Field label="Line above the card" error={problems.login_message}>
              <Input value={str('login_message')} placeholder={under.loginMessage ?? 'None'} maxLength={280} onChange={(e) => set('login_message', e.target.value)} />
            </Field>
            {scope.kind === 'deployment' ? (
              <>
                {groupedKeys(deployment.text_keys).map(([group, keys]) => (
                  <details key={group} className="group rounded-4 bg-[var(--lx-bg-subtle)] px-4 py-3 [corner-shape:squircle]">
                    <summary className="cursor-pointer text-body font-semibold text-[var(--lx-fg)] outline-none">
                      {group}
                      {keys.some((k) => draft.texts[k.key]?.trim()) ? <span className="ms-2 text-label font-medium text-[var(--lx-accent-fg)]">Changed</span> : null}
                    </summary>
                    <div className="mt-3 flex flex-col gap-3">
                      {keys.map((k) => (
                        <Field key={k.key} label={k.label} hint={k.placeholders.length ? `Can use ${k.placeholders.join(' and ')}` : undefined}>
                          <Input value={draft.texts[k.key] ?? ''} lang={textLocale} placeholder={(textLocale === 'en' ? k.default : CATALOGUES[textLocale][k.key]) || k.default || 'None'} maxLength={300} onChange={(e) => setText(k.key, e.target.value)} />
                        </Field>
                      ))}
                    </div>
                  </details>
                ))}
                <ErrorMessage error={problems.texts} />
              </>
            ) : null}
          </Group>

          <Group title="Links">
            <Field label="Privacy policy" error={problems.privacy_url}>
              <Input type="url" value={str('privacy_url')} placeholder={under.privacyUrl ?? 'https://'} onChange={(e) => set('privacy_url', e.target.value)} />
            </Field>
            <Field label="Terms" error={problems.terms_url}>
              <Input type="url" value={str('terms_url')} placeholder={under.termsUrl ?? 'https://'} onChange={(e) => set('terms_url', e.target.value)} />
            </Field>
            <Field label="Help" error={problems.support_url}>
              <Input type="url" value={str('support_url')} placeholder={under.supportUrl ?? 'https://'} onChange={(e) => set('support_url', e.target.value)} />
            </Field>
            <label className="flex items-center justify-between gap-4 text-body text-[var(--lx-fg)]">
              Show “Powered by Lullaby”
              <Switch checked={s.show_powered_by ?? under.showPoweredBy} onCheckedChange={(on) => set('show_powered_by', on)} />
            </label>
          </Group>

          <Group
            title="Custom CSS"
            footnote="Sign-in pages only. Select parts with [data-lx-part], [data-lx-state] and [data-lx-variant]. url() takes uploaded files only, @import is refused, and the security and legal parts can't be hidden."
          >
            <Field label="Stylesheet" error={problems.custom_css}>
              <Textarea
                value={str('custom_css')}
                spellCheck={false}
                placeholder={'[data-lx-part="card"] { box-shadow: none; }'}
                className="min-h-32 font-mono text-label"
                onChange={(e) => set('custom_css', e.target.value)}
              />
            </Field>
            <CssIssues refused={cssRefused} warnings={cssWarnings} />
          </Group>
        </div>

        <div className="min-w-0 lg:sticky lg:top-4 lg:self-start">
          <section className="flex min-w-0 flex-col gap-3" aria-label="Preview">
            <div className="flex min-h-9 flex-wrap items-center justify-between gap-2 px-1">
              <h2 className="m-0 text-title-sm font-semibold leading-6">Preview</h2>
              <div className="flex flex-wrap items-center gap-2">
                <SegmentedControl label="Theme" items={[{ value: 'light', label: 'Light' }, { value: 'dark', label: 'Dark' }]} value={dark ? 'dark' : 'light'} onChange={(v) => setDark(v === 'dark')} />
                <SegmentedControl label="Width" items={[{ value: 'desktop', label: 'Desktop' }, { value: 'phone', label: 'Phone' }]} value={width} onChange={setWidth} />
              </div>
            </div>
            <div className={width === 'phone' ? 'mx-auto w-full max-w-[300px]' : undefined}>
              <BrandPreview brand={preview} dark={dark} width={width} />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 px-1">
              <p className="m-0 text-label leading-5 text-[var(--lx-fg-muted)]">
                {dirty ? 'Not published yet.' : savedAt ? `Published ${new Date(savedAt).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}.` : 'Nothing changed here yet.'}
              </p>
              <div className="flex flex-wrap items-center justify-end gap-2">
                {hasSaved ? (
                  <Button variant="ghost" onClick={() => { setActionError(null); setConfirmReset(true) }}>
                    <RotateCcw aria-hidden /> {scope.kind === 'app' ? 'Use deployment branding' : 'Reset'}
                  </Button>
                ) : null}
                {dirty ? <Button variant="outline" onClick={load}>Discard</Button> : null}
                <Button className="h-11" disabled={!dirty || hasProblems} onClick={() => { setActionError(null); setConfirmPublish(true) }}>
                  Publish
                </Button>
              </div>
            </div>
          </section>
        </div>
      </div>

      <ConfirmDialog
        isOpen={confirmPublish}
        title="Publish branding"
        confirmLabel="Publish"
        danger={false}
        stepUp={CHANGE_PURPOSE}
        pending={publishing}
        error={actionError}
        onConfirm={(proof) => void publish(proof)}
        onCancel={() => setConfirmPublish(false)}
      >
        <p>
          {scope.kind === 'app' && app
            ? `${app.app_name}’s sign-in pages change for everyone who opens them.`
            : 'Every sign-in page, email and the console change for everyone, within ten seconds on every server.'}
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        isOpen={confirmReset}
        title={scope.kind === 'app' ? 'Use the deployment’s branding' : 'Reset branding'}
        confirmLabel={scope.kind === 'app' ? 'Remove app branding' : 'Reset'}
        stepUp={CHANGE_PURPOSE}
        pending={publishing}
        error={actionError}
        onConfirm={(proof) => void reset(proof)}
        onCancel={() => setConfirmReset(false)}
      >
        <p>
          {scope.kind === 'app'
            ? 'The app’s own branding is removed; its pages show the deployment’s brand and its registration’s logo and links.'
            : 'Everything set here is removed; the pages go back to config.toml and the defaults. Uploaded files are kept.'}
        </p>
      </ConfirmDialog>

    </SoftPage>
  )
}
