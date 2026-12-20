/* eslint-disable no-console */
// Screenshot harness for Lullaby screens. WebKit headless (never Chrome), the Vite dev server on a free port,
// and every API call answered from scripts/mocks (page.route). There is no backend: never start one.
//
//   node scripts/shots.mjs --name <you> [options] <route> [<route> ...]
//
//   node scripts/shots.mjs --name auth-foundation /dashboard /account/profile@admin /universal-login
//
// A route may end in @admin, @support, @read_only, @member or @anon to choose who is signed in. Default: /dashboard* is admin,
// /account/* is member, everything else is signed out. The app keeps no token: it signs in with the HttpOnly session
// cookie, which mocks/session.mjs fakes per browser context (the context starts signed in as the role, and POST
// /web/session signs it in). The mock API answers /profile from that. The run fails a page that leaves a token in
// localStorage or sends an Authorization header.
//
// Options: --name <n>        output folder /tmp/<n>-shots/ (default: lullaby)
//          --widths 1280,768 --schemes light,dark --height 900
//          --no-full         the viewport only (default captures the whole scrolled page)
//          --click <text>    after the page loads, click the first element with exactly this text (repeat to click in order,
//                            e.g. --click Roles --click Edit); the screenshot is the result. Applies to every route given.
//          --out <dir>       override the output folder
//
// The visual regression run (tests/visual/states.mjs): every state at 1280 and 390 wide, light and dark, compared with
// its baseline and checked by axe (a serious or critical violation not in tests/visual/axe-known.json fails):
//   node scripts/shots.mjs --visual --check     fails when a state differs from its baseline by more than 0.3% of
//                                              its pixels; the new shot and a diff image go to /tmp/visual-shots/
//   node scripts/shots.mjs --visual --update    writes the baselines (review the diff images first)
//   node scripts/shots.mjs --visual --only console-   just the states whose name contains this
// A state may carry `check(page)` (tests/visual/checks.mjs): the primary's fill, the soft and outline text and the corners,
// read from the computed styles; a problem it returns fails the run.
// MOCK_BRAND=acme runs with a custom deployment brand ("Acme", navy, split layout); /universal-login?client_id=acme-web
// adds that app's own branding over it (scripts/mocks/branding.mjs).
// Output: <route>-<role>-<width>-<scheme>.png. The summary lists console errors and every unmocked API request:
// add those to scripts/mocks/.
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { webkit } from '@playwright/test'
import { createServer } from 'vite'
import { axeViolations } from './axe.mjs'
import { answer } from './mocks/index.mjs'
import { ADMIN_TOKEN, MEMBER_TOKEN, READ_ONLY_TOKEN, SUPPORT_TOKEN } from './mocks/fixtures.mjs'
import { createSession } from './mocks/session.mjs'
import { brandAsset, brandHead } from './mocks/branding.mjs'
import { signinRoutes } from './mocks/signin.mjs'
import { states as visualStates } from '../tests/visual/states.mjs'
import { VISUAL_DATE } from './mocks/clock.mjs'

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

const visualDir = path.join(webRoot, 'tests/visual')
const DIFF_LIMIT = 0.003

function parseArgs(argv) {
  const opts = { name: 'lullaby', widths: [1280, 768], schemes: ['light', 'dark'], height: 900, full: true, out: '', click: [], routes: [], visual: null, only: '' }
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i]
    if (a === '--visual') opts.visual ??= 'check'
    else if (a === '--check') opts.visual = 'check'
    else if (a === '--update') opts.visual = 'update'
    else if (a === '--only') opts.only = argv[++i]
    else if (a === '--name') opts.name = argv[++i]
    else if (a === '--widths') opts.widths = argv[++i].split(',').map(Number)
    else if (a === '--schemes') opts.schemes = argv[++i].split(',')
    else if (a === '--height') opts.height = Number(argv[++i])
    else if (a === '--out') opts.out = argv[++i]
    else if (a === '--click') opts.click.push(argv[++i])
    else if (a === '--no-full') opts.full = false
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`)
    else opts.routes.push(a)
  }
  if (opts.visual) {
    if (!argv.includes('--widths')) opts.widths = [1280, 390]
    opts.full = false // the first screen only: it holds what matters and keeps the baselines small
    opts.out ||= '/tmp/visual-shots'
    return opts
  }
  if (opts.routes.length === 0) throw new Error('give at least one route, e.g. /dashboard')
  opts.out ||= `/tmp/${opts.name}-shots`
  return opts
}

/** How much of two PNGs differs: decoded and compared in the browser (no image library). */
async function comparePngs(page, a, b) {
  return page.evaluate(async ([a64, b64]) => {
    const load = async (b64) => createImageBitmap(await (await fetch(`data:image/png;base64,${b64}`)).blob())
    const [ia, ib] = await Promise.all([load(a64), load(b64)])
    const w = Math.max(ia.width, ib.width)
    const h = Math.max(ia.height, ib.height)
    const pixels = (img) => {
      const c = new OffscreenCanvas(w, h)
      const x = c.getContext('2d')
      x.drawImage(img, 0, 0)
      return x.getImageData(0, 0, w, h).data
    }
    const pa = pixels(ia)
    const pb = pixels(ib)
    const out = new OffscreenCanvas(w, h)
    const ctx = out.getContext('2d')
    const diff = ctx.createImageData(w, h)
    let changed = 0
    for (let i = 0; i < pa.length; i += 4) {
      const d = Math.max(Math.abs(pa[i] - pb[i]), Math.abs(pa[i + 1] - pb[i + 1]), Math.abs(pa[i + 2] - pb[i + 2]))
      const grey = (pa[i] + pa[i + 1] + pa[i + 2]) / 3
      if (d > 16) { changed += 1; diff.data.set([255, 0, 64, 255], i) } else diff.data.set([grey, grey, grey, 70], i)
    }
    ctx.putImageData(diff, 0, 0)
    const blob = await out.convertToBlob({ type: 'image/png' })
    const bytes = new Uint8Array(await blob.arrayBuffer())
    let bin = ''
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
    return { ratio: changed / (w * h), sized: ia.width !== ib.width || ia.height !== ib.height, diff: btoa(bin) }
  }, [a.toString('base64'), b.toString('base64')])
}

function parseRoute(spec) {
  const m = spec.match(/^(.*?)(?:@(admin|member|anon|support|read_only))?$/)
  const url = m[1]
  const pathname = url.split(/[?#]/)[0]
  const role = m[2] ?? (pathname.startsWith('/dashboard') ? 'admin' : pathname.startsWith('/account/') ? 'member' : 'anon')
  const slug = (pathname.replace(/^\/|\/$/g, '').replace(/\//g, '-') || 'root') + (url.includes('?') ? '-q' : '')
  return { url, pathname, role, slug }
}

/**
 * Wait until the page has something to show: the hosted sign-in card when the page has the frame (a cold Vite
 * server can reload the page once while it optimises dependencies), then every entrance animation finished.
 * Endless animations (spinners, skeleton pulses) are not waited for.
 */
async function settled(page) {
  if (await page.locator('.sf').count()) {
    await page.locator('.sf__card').first().waitFor({ state: 'visible', timeout: 10_000 }).catch(() => undefined)
  }
  await page
    .evaluate(() =>
      Promise.race([
        Promise.all(
          document
            .getAnimations()
            .filter((a) => a.effect?.getTiming().iterations !== Infinity)
            .map((a) => a.finished.catch(() => undefined)),
        ),
        new Promise((resolve) => setTimeout(resolve, 3000)),
      ]),
    )
    .catch(() => undefined)
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address()
      srv.close(() => resolve(port))
    })
  })
}

const opts = parseArgs(process.argv.slice(2))
const chosenStates = opts.visual ? visualStates.filter((st) => !opts.only || st.name.includes(opts.only)) : []
const stateOf = new Map()
const routes = opts.visual
  ? chosenStates.map((st) => { const r = { ...parseRoute(`${st.url}@${st.role}`), slug: st.name }; stateOf.set(r, st); return r })
  : opts.routes.map(parseRoute)
const tokens = { admin: ADMIN_TOKEN, member: MEMBER_TOKEN, support: SUPPORT_TOKEN, read_only: READ_ONLY_TOKEN }

let server
let browser
let closing = false
async function shutdown(code) {
  if (closing) return
  closing = true
  await browser?.close().catch(() => undefined)
  await server?.close().catch(() => undefined)
  process.exit(code)
}
process.on('SIGINT', () => void shutdown(130))
process.on('SIGTERM', () => void shutdown(143))

const unmocked = new Set()
const problems = []
const failures = []
let current = null // the visual state the open page belongs to (its `api` and `hold`)
const axeKnown = opts.visual && existsSync(path.join(visualDir, 'axe-known.json'))
  ? new Set(JSON.parse(await readFile(path.join(visualDir, 'axe-known.json'), 'utf8')))
  : new Set()
const axeSeen = new Set()

try {
  const port = await freePort()
  server = await createServer({
    root: webRoot,
    logLevel: 'error',
    server: { host: '127.0.0.1', port, strictPort: true, hmr: false },
  })
  await server.listen()
  const origin = `http://127.0.0.1:${port}`
  console.log(`vite dev server on ${origin} (stopped on exit)`)

  await mkdir(opts.out, { recursive: true })
  browser = await webkit.launch({ headless: true })
  const written = []

  for (const scheme of opts.schemes) {
    for (const width of opts.widths) {
      // One browser context per (who is signed in, language): a state's `locale` ('hi') is the browser's language and the
      // language the hosted pages remember (`lullaby.locale`), as a visitor who picked it would have.
      const localeOf = (r) => stateOf.get(r)?.locale ?? 'en'
      for (const key of new Set(routes.map((r) => `${r.role}|${localeOf(r)}`))) {
        const [role, locale] = key.split('|')
        const context = await browser.newContext({
          viewport: { width, height: opts.height },
          colorScheme: scheme,
          deviceScaleFactor: 1,
          // Visual shots ask for reduced motion: the halo's endless turn, the rolling labels and the arrival then rest at
          // one frame, so a shot is the same on every run (pausing an endless animation stops it wherever it happens to be).
          reducedMotion: opts.visual ? 'reduce' : 'no-preference',
          locale: locale === 'en' ? 'en-US' : `${locale}-IN`,
        })
        if (locale !== 'en') await context.addInitScript((l) => { try { localStorage.setItem('lullaby.locale', l) } catch { /* private mode */ } }, locale)
        const session = createSession(tokens[role] ?? '')
        await context.clock.setFixedTime(VISUAL_DATE) // the moon and the mocks' timestamps: one fixed night (mocks/clock.mjs)
        await context.route('**/*', async (route) => {
          const req = route.request()
          const url = new URL(req.url())
          if (url.origin !== origin) return route.abort() // no network outside the dev server
          const type = req.resourceType()
          if (type === 'document') {
            // The dev proxy would send /account/*, /device and friends to a backend that is not there.
            const html = await (await fetch(`${origin}/index.html`)).text()
            // The brand, injected as the server does (crates/api/src/brand_page.rs); MOCK_BRAND picks it.
            const branded = html.replace('</head>', `${brandHead(url.pathname, url.searchParams.get('client_id'))}</head>`)
            return route.fulfill({ status: 200, contentType: 'text/html', body: await server.transformIndexHtml(url.pathname, branded) })
          }
          if (url.pathname.startsWith('/branding/assets/')) {
            const asset = brandAsset(url.pathname)
            return asset ? route.fulfill({ status: 200, contentType: asset.contentType, body: asset.body }) : route.fulfill({ status: 404, body: '' })
          }
          if (type === 'fetch' || type === 'xhr') {
            if (req.headers().authorization) problems.push(`${req.method()} ${url.pathname} sent an Authorization header`)
            const key = `${req.method()} ${url.pathname}`
            if (current?.hold?.includes(key)) return undefined // never answered: the page stays loading
            let body
            try { body = req.postDataJSON() } catch { body = undefined }
            const token = session.tokenOf(req.headers())
            let res = current?.api && key in current.api
              ? (current.api[key]?.status ? current.api[key] : { status: 200, body: current.api[key] })
              : session.handle(req.method(), url.pathname, body)
            if (!res && opts.visual) for (const [m, pattern, handler] of signinRoutes) {
              if (m !== req.method()) continue
              const match = url.pathname.match(pattern)
              if (match) { res = handler(match, { token, body, search: url.search }); break }
            }
            res ??= answer(req.method(), url.pathname, token, url.search, body)
            if (!res) {
              unmocked.add(`${req.method()} ${url.pathname}`)
              return route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: `not mocked: ${req.method()} ${url.pathname}` }) })
            }
            return route.fulfill({ status: res.status, contentType: 'application/json', body: res.body === undefined ? undefined : JSON.stringify(res.body) })
          }
          return route.continue()
        })

        for (const r of routes.filter((x) => x.role === role && localeOf(x) === locale)) {
          current = stateOf.get(r) ?? null
          const page = await context.newPage()
          const label = `${current?.name ?? r.url} [${role} ${width} ${scheme}${locale === 'en' ? '' : ` ${locale}`}]`
          page.on('pageerror', (e) => problems.push(`${label} pageerror: ${e.message}`))
          page.on('console', (m) => {
            if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) problems.push(`${label} console: ${m.text().slice(0, 200)}`)
          })
          await page.goto(origin + r.url, { waitUntil: 'load' })
          await page.waitForLoadState('networkidle').catch(() => undefined)
          await page.evaluate(() => document.fonts.ready)
          await page.waitForTimeout(500)
          await settled(page)
          // A state's own checks (tests/visual/checks.mjs): what a pixel diff can't say, read once the fonts have loaded.
          if (current?.check) {
            try { for (const problem of await current.check(page)) failures.push(`${label} check: ${problem}`) } catch (err) { failures.push(`${label} check failed: ${String(err.message).split('\n')[0]}`) }
          }
          for (const text of opts.click) {
            await page.getByText(text, { exact: true }).first().click()
            await page.waitForTimeout(400)
          }
          if (current?.steps) {
            try { await current.steps(page) } catch (err) { failures.push(`${label} steps failed: ${String(err.message).split('\n')[0]}`) }
            await page.waitForTimeout(300)
          }
          // Carets blink and a running skeleton pulses: freeze both so a shot is the same every time.
          // A click in an earlier state can leave the pointer resting on a button: park it in the corner so no shot
          // catches a hover (and let the hover's transition finish).
          if (opts.visual) { await page.mouse.move(0, 0); await page.waitForTimeout(250) }
          if (opts.visual) await page.addStyleTag({ content: '*,*::before,*::after{caret-color:transparent!important;animation-play-state:paused!important;animation-delay:0s!important}' })
          const stored = await page.evaluate(() => Object.keys(localStorage).filter((k) => /token/i.test(k)))
          if (stored.length) problems.push(`${label} localStorage holds ${stored.join(', ')}`)
          const landed = new URL(page.url()).pathname
          if (landed !== r.pathname && !current?.steps) problems.push(`${label} landed on ${landed} (a guard redirected it)`)
          if (opts.full) {
            const h = await page.evaluate(() => {
              const main = document.querySelector('main')
              return Math.max(document.documentElement.scrollHeight, main ? main.scrollHeight + main.getBoundingClientRect().top : 0)
            })
            if (h > opts.height) {
              await page.setViewportSize({ width, height: Math.min(h, 4000) })
              await page.waitForTimeout(250)
            }
          }
          if (opts.visual) {
            const shotName = `${current.name}-${width}-${scheme}.png`
            const shot = await page.screenshot({ path: path.join(opts.out, shotName) })
            written.push(path.join(opts.out, shotName))
            for (const v of await axeViolations(page).catch((e) => [`axe-error: ${e.message}`])) {
              const id = `${current.name}-${scheme} ${v}`
              axeSeen.add(id)
              if (!axeKnown.has(id)) failures.push(`${label} axe ${v}`)
            }
            const baseline = path.join(visualDir, 'baselines', shotName)
            if (opts.visual === 'update') {
              await mkdir(path.dirname(baseline), { recursive: true })
              await writeFile(baseline, shot)
            } else if (!existsSync(baseline)) {
              failures.push(`${label} has no baseline (run --update)`)
            } else {
              const cmp = await comparePngs(page, await readFile(baseline), shot)
              if (cmp.ratio > DIFF_LIMIT || cmp.sized) {
                await writeFile(path.join(opts.out, shotName.replace('.png', '.diff.png')), Buffer.from(cmp.diff, 'base64'))
                failures.push(`${label} differs from its baseline: ${(cmp.ratio * 100).toFixed(2)}% of pixels${cmp.sized ? ', and its size' : ''}`)
              }
            }
          } else {
            const file = path.join(opts.out, `${r.slug}-${role}-${width}-${scheme}.png`)
            await page.screenshot({ path: file })
            written.push(file)
          }
          await page.close()
        }
        await context.close()
      }
    }
  }

  console.log(`\n${written.length} screenshots in ${opts.out}:`)
  for (const f of written) console.log(`  ${f}`)
  if (unmocked.size) console.log(`\nUnmocked API requests (answered 404; add them to scripts/mocks/):\n${[...unmocked].map((u) => `  ${u}`).join('\n')}`)
  if (problems.length) console.log(`\nProblems:\n${[...new Set(problems)].map((p) => `  ${p}`).join('\n')}`)
  await writeFile(path.join(opts.out, 'summary.txt'), `${written.join('\n')}\n`)
  if (opts.visual === 'update' && !opts.only) {
    await writeFile(path.join(visualDir, 'axe-known.json'), `${JSON.stringify([...axeSeen].sort(), null, 2)}\n`)
    console.log(`\nBaselines written to ${path.join(visualDir, 'baselines')}; axe-known.json lists ${axeSeen.size} known violations.`)
  }
  if (failures.length) {
    console.log(`\nFailures:\n${failures.map((f) => `  ${f}`).join('\n')}`)
    await shutdown(opts.visual === 'check' ? 1 : 0)
  }
  await shutdown(0)
} catch (err) {
  console.error(err)
  await shutdown(1)
}
