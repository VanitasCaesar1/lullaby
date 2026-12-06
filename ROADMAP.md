# Roadmap

Where Lullaby stands and what is left before a 1.0 release. A 1.0 means: someone who has never seen the code can deploy
it from a published artifact, connect their apps, rely on the wire formats not changing under them, and upgrade to the
next release without losing data. The compatibility promise is the gate: from 1.0 `site/content/docs/reference/compatibility.mdx`
applies as written (names leave only through `contracts/deprecations.toml`, a major release and 90 days; error codes are
never renamed; behaviour changes ship behind switches), so every item under "Before 1.0" that changes a public name
or shape lands first.

## Where it stands

Built and covered by tests: every feature listed in `README.md` (sign-in methods, MFA and step-up, OAuth 2.0 / OIDC,
organizations, SAML and OIDC SSO, SCIM, machine clients and API keys, webhooks, events, log streams, the admin console,
abuse protection, privacy features, the optional OpenFGA mirror). The workspace has a large in-process and
database-backed test suite, and `scripts/smoke.sh` drives a real server end to end (sign-up, sign-in, the first
Owner, the console session, authorization code with PKCE, refresh, introspection, revocation and what it
refuses afterwards, a machine client).
Nothing in the code or the seeded data is tied to one company, country or provider.

Done for 1.0 (28 Nov 2026), from `docs/designs/flows-and-contracts.md`:

- **One error shape.** Every route answers errors as `{error, message, retry_after?}` with a code from the one list
  (`ErrorCode`, `contracts/errors.json`, `site/content/docs/reference/errors.mdx`); the hosted pages read codes, not words.
- **The contract registry.** `contracts/` lists the public names (authorize parameters, webhook events and the payload
  schema of each, headers, token claims, scopes and discovery fields, CSS names, tokens, metrics, hosted pages,
  auth-client exports), checked in CI, with `deprecations.toml`, `oasdiff` on the OpenAPI documents, and the promise
  written in `site/content/docs/reference/compatibility.mdx` and `site/content/docs/getting-started/upgrading.mdx`.
- **Flow definitions and the browser suite.** The hosted pages run from flow definitions (`site/content/docs/reference/flows.mdx`),
  guarded by a Playwright suite against a real server.
- **Sign-in counters** in `/metrics`, and the sign-up and magic-link MFA step.

Still open from that design before the freeze: typed `metadata` for the 21 webhook events other than `Security.Alert`
(it is built at about a hundred audit call sites; `contracts/README.md`, "Not yet listed"); the environment variables read
outside configuration loading in `config.txt`; the legacy webhook headers through a deprecation.

Done for 1.0 (27 Nov 2026):

- **Redirect URI validation.** Every way of registering a client checks redirect URIs against OAuth 2.1, RFC 8252
  and RFC 7591, and the authorization endpoint matches exactly (a native app's loopback port excepted)
  (`site/content/docs/clients/custom-clients.mdx`).
- **Admin API for automation.** Management keys (`lsa_...`) call the console's API with scopes, expiry, revocation,
  audit and a rate limit; step-up gated actions open to a key only where a documented scope allows
  (`site/content/docs/operations/management-api.mdx`). Next: OpenAPI coverage beyond the management keys and applications.
- **Per-organization branding.** An organization's logo, icon, colours, message, help link and name go over the app's
  and the deployment's on its sign-ins (`organization` on `/authorize`, invitations, its SSO), edited in the console
  and by its own admins in the account center (`site/content/docs/operations/branding.mdx`, "Organizations").
- **Languages.** The hosted sign-in pages and the sign-in emails in English and Hindi, negotiated from
  `ui_locales`, the picker, `Accept-Language` and `default_locale`; the console edits words per language
  (`site/content/docs/operations/languages.mdx`). Left: the account pages, the console, the other emails, the server-rendered
  consent page, and server error messages are English; a per-user saved language.
- **Okta and Microsoft Entra ID.** SAML and OIDC setup guides for both (`site/content/docs/enterprise/sso-okta-entra.mdx`). SAML
  reads Entra's claim URIs and the common OIDs without a mapping, accepts an assertion-only signature (Entra's default)
  and a double signature (Okta's), flags Entra's groups overage instead of reading it as no groups, and refuses a
  transient NameID without an id attribute. Documented and tested against synthetic responses; not yet tested
  against live tenants.
- **Design system** (`docs/designs/design-system.md`, `site/content/docs/design/`). Tokens in three layers generated from one
  table, one type scale, one component per job, the brand contract (server-generated OKLCH scales, the contrast gate,
  density, elevation, motion, public part names, custom CSS in its own cascade layer under a part contract), emails
  and the consent and signed-out pages on the same tokens, every hosted page translated, a neutral console, and
  `npm run check:design` plus a WebKit visual run with axe to keep it so. Left: the account pages' re-authentication
  still asks for the password or a code (the design's step-up replacement needs a server change the founder has
  not decided); the console and account pages are English only.

## Before 1.0

### Release and distribution

- **Releases.** Versioning is in place: one server version (workspace `Cargo.toml`, `web/package.json`, `GET /version`),
  `CHANGELOG.md` from 0.1.0, OCI labels, and `.github/workflows/release.yml`, which builds a multi-arch image and pushes
  it to `ghcr.io/vanitascaesar1/lullaby` on a `v*` tag (`site/content/docs/getting-started/upgrading.mdx`). CI runs on every push
  and pull request. Left: no tag exists yet, so the release workflow has never run, and `@lullaby/auth-client` is
  not published.
- **Upgrades.** Lullaby has one baseline migration and no deployment that applied it. From the first release on,
  migrations are append-only; add an upgrade test that applies release N's schema and data, then N+1's migrations.

### Branding

- **Per-app texts.** Words are deployment-wide; an app can change its name and login message, not every key.
- **Every email body line by key.** Each kind's subject and an opening line can be changed; the rest of a body is the
  built-in text.

### Correctness and hardening

- **Flaky tests.** The suite passes, but a few DB-backed tests are flaky only when the whole suite shares one database
  (for example `scim_queue::a_retry_of_a_superseded_row...`); make each independent of the others' rows.
- **Live identity providers.** SAML and SCIM are verified against Keycloak and authentik only. Run Microsoft Entra ID
  and Okta (SAML and OIDC, following `site/content/docs/enterprise/sso-okta-entra.mdx`), ADFS and Shibboleth, and Microsoft's and
  Okta's SCIM validators. Entra's groups overage is flagged, not resolved through Microsoft Graph.
- **SAML gaps.** SP-initiated single logout is not built; AES-256-GCM and SHA-256 OAEP encrypted assertions are refused
  until `samael` supports them.
- **The end-to-end test covers the console without MFA.** `scripts/smoke.sh` signs the Owner in with
  `ADMIN_MFA_REQUIRED=false`; add the TOTP enrolment and MFA sign-in to it, and a passkey path with a soft
  authenticator.
- **Defaults that should be configuration.** The one-year floor on security-log retention and the
  30-day rights-request deadline are constants. The built-in relying-party step-up purposes (`emergency_access`,
  `billing_cancel`, `billing_refund`) should become ordinary `[step_up] app_purposes` with a per-purpose switch for
  IdP re-authentication.
- **Legacy surfaces.** The `X-Lullaby-Signature`, `X-Lullaby-Event` and `X-Lullaby-Delivery` webhook headers (superseded
  by Standard Webhooks), the HS256 access-token path (RS256 is what production uses), and personal API keys (they answer
  `501`; organization API keys are the real ones) should be removed before the wire format freezes, each through a `contracts/deprecations.toml` entry (the legacy webhook
  headers are in `contracts/headers.txt`).
- **A security review by someone outside the project**, and `cargo audit` / `npm audit` clean at release time.

### Product

- **Phone invitations.** An invitation to a phone-only account sends nothing yet.
- **Message templates and routing.** Every message goes through its channel's one provider (set in the console or the
  environment) with the built-in wording. Next: per-kind subject and body overrides (keyed by `EmailTemplate::kind`)
  as part of branding, per-kind routing to another provider (the `messaging_providers.slot` column), a way to turn a
  channel off from the console, and the guarded resolver for a provider's webhook (today a private IP literal is
  refused on production, but a host name that resolves to one is not).
- **Operator onboarding.** A first-run page in the console (instead of `lullaby grant-owner`) would make the first Owner
  discoverable; keep the command for recovery.

### Documentation

- The book's API prose pages (`site/content/docs/api/*`) and integration guides predate parts of the current code; the OpenAPI
  document (`/openapi.json`) is authoritative. Check each page against it, and generate the endpoint reference from it.
- A minority of code comments still mention internal design identifiers woven into prose (for example "rows
  written before phase C", "§A.1"); reword them as plain reasons or links to the book.
- A deployment guide for Kubernetes and a backup and restore runbook.

## After 1.0

- Organization-level audit-log streams.
- More SMS and email providers (each is a small adapter behind the existing traits).
- WebAuthn attestation policies and enterprise passkey controls.
- A hosted demo.
