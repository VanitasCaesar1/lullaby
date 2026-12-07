/**
 * A sign-in through Google, Apple or an upstream provider that owes the app's consent or terms continues on the hosted
 * page. The main server has no social provider, so the handoff the provider callback would leave is planted the way
 * `social.rs` makes it (a session with no organization, a one-time handoff of hashes, the browser token in the
 * `lullaby_sso_handoff` cookie) and the person arrives at `/sign-in/sso?<app's request>#h=<secret>` as the callback's
 * redirect sends them. The Rust tests (`social_tests.rs`) cover the callback itself.
 */
import { execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { MAIN_DB, MAIN_ORIGIN, TERMS_CLIENT_ID, THIRD_PARTY_CLIENT_ID } from '../env'
import { expect, test } from '../fixtures'
import { Hosted } from '../fixtures/hosted'

const sha256 = (v: string) => createHash('sha256').update(v).digest('hex')
const pgBase = (process.env.E2E_PG || 'postgres://localhost').replace(/\/+$/, '')

/** A handoff for `email`'s account as the callback leaves it: its secret (for the fragment) and browser token (cookie). */
function plantHandoff(email: string): { secret: string; browser: string } {
  const secret = randomBytes(32).toString('base64url')
  const browser = randomBytes(32).toString('base64url')
  const sql = `WITH s AS (
      INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at)
      SELECT gen_random_uuid(), id, '${sha256(randomBytes(16).toString('hex'))}', now() + interval '20 minutes'
        FROM users WHERE lower(email) = lower('${email}') RETURNING id)
    INSERT INTO sso_handoffs (handoff_hash, browser_hash, session_id, initiated, flow_id, expires_at)
    SELECT '${sha256(secret)}', '${sha256(browser)}', id, 'sp', NULL, now() + interval '60 seconds' FROM s`
  execFileSync('psql', [`${pgBase}/${MAIN_DB}`, '-q', '-v', 'ON_ERROR_STOP=1', '-c', sql], { stdio: 'inherit' })
  return { secret, browser }
}

test.describe('social sign-in handoff', () => {
  test('a person who owes consent lands on the consent step and the app gets its code', async ({ page, app, account }) => {
    const a = await account()
    const { secret, browser } = plantHandoff(a.email)
    await page.context().addCookies([{ name: 'lullaby_sso_handoff', value: browser, url: `${MAIN_ORIGIN}/sso/` }])
    const req = app.request({}, THIRD_PARTY_CLIENT_ID)
    await page.goto(`${MAIN_ORIGIN}/sign-in/sso?${req.params}#h=${secret}`)
    await expect(page).toHaveURL(/\/authorize\/consent/)
    expect(page.url()).not.toContain(secret)
    await expect(page.getByText('This app will be able to:')).toBeVisible()
    await new Hosted(page).button('Allow').click()
    const back = await app.returned(page, req)
    expect(back.error).toBeNull()
    expect((await app.exchange(req, back.code!, THIRD_PARTY_CLIENT_ID)).access_token).toBeTruthy()
  })

  test('a person who owes the app\'s terms lands on the terms step', async ({ page, app, account }) => {
    const a = await account()
    const { secret, browser } = plantHandoff(a.email)
    await page.context().addCookies([{ name: 'lullaby_sso_handoff', value: browser, url: `${MAIN_ORIGIN}/sso/` }])
    const req = app.request({}, TERMS_CLIENT_ID)
    await page.goto(`${MAIN_ORIGIN}/sign-in/sso?${req.params}#h=${secret}`)
    const hosted = new Hosted(page)
    await expect(hosted.heading('Before you continue')).toBeVisible()
    await page.getByRole('checkbox').click()
    await hosted.button('Continue').click()
    expect((await app.returned(page, req)).code).toBeTruthy()
  })

  test('a handoff opened without its browser\'s cookie, or a second time, is refused', async ({ page, app, account }) => {
    const a = await account()
    const { secret, browser } = plantHandoff(a.email)
    const req = app.request({}, THIRD_PARTY_CLIENT_ID)
    const hosted = new Hosted(page)
    // No cookie: refused, and the handoff is spent.
    await page.goto(`${MAIN_ORIGIN}/sign-in/sso?${req.params}#h=${secret}`)
    await expect(hosted.alert).toBeVisible()
    await expect(page.getByText('Couldn\'t finish this sign-in').first()).toBeVisible()
    await expect(page).not.toHaveURL(/\/authorize\/consent/)
    // The right cookie after that does not bring it back.
    await page.context().addCookies([{ name: 'lullaby_sso_handoff', value: browser, url: `${MAIN_ORIGIN}/sso/` }])
    await page.goto(`${MAIN_ORIGIN}/sign-in/sso?${req.params}#h=${secret}`)
    await expect(hosted.alert).toBeVisible()
    await expect(page).not.toHaveURL(/\/authorize\/consent/)
  })
})
