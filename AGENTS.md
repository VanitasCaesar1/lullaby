---
inclusion: always
---

# Lullaby

A self-hostable identity and sign-in service in Rust (Axum, PostgreSQL, Redis or Dragonfly): OAuth 2.0 and OpenID
Connect provider, hosted sign-in pages and admin console, SAML and OIDC single sign-on, SCIM, passkeys, TOTP, email
and SMS codes. Apps connect over OAuth 2.0 and OpenID Connect; keep public endpoint shapes stable.

Documentation is the website's MDX pages in `site/content/docs` (`cd site && npm run build`; one folder per sidebar
group, ordered by each folder's `meta.json`); it describes current behaviour and is the place to update when behaviour
changes. Rules: `site/content/docs/contributing/rust-rules.mdx`. What is planned: `ROADMAP.md`. Skills for agents:
`.claude/skills/` (also used by Cursor and opencode).

## Project structure

- `crates/api/` (`lullaby-api`, binary `lullaby`): Axum handlers, routes, middleware, workers, the in-process test
  harness (`test_support.rs`, `test_http.rs`)
- `crates/auth/` (`lullaby-core`): JWT, passwords, TOTP, WebAuthn, SAML, OTP services, SMS and email providers
- `crates/common/` (`lullaby-common`): configuration, types, errors, audit keys
- `crates/storage/` (`lullaby-storage`): PostgreSQL repositories (sqlx) and the cache
- `migrations/`: `001_baseline.sql` (the whole schema and its seed rows) plus numbered changes after it, embedded and
  applied at boot; see `site/content/docs/reference/database.mdx`
- `web/`: the React app (hosted sign-in, account pages, admin console), built into `static/`
- `packages/auth-client/`: `@lullaby/auth-client`, generated from the OpenAPI document
- `site/`: the website (Next.js and Fumadocs, a static export for GitHub Pages): the landing page and the docs in
  `site/content/docs`; `docs/designs/`: the design docs
- `deploy/`: the example Docker Compose stack and the OpenFGA model; `scripts/`: `smoke.sh`, `e2e.sh`

## Commands

```bash
cargo build --workspace --all-targets
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p lullaby-api --all-targets --features openfga -- -D warnings
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 \
  cargo test --workspace -- --test-threads=4          # DB-backed tests; the name must start with lullaby_test_
UPDATE_OPENAPI=1 cargo test -p lullaby-api openapi    # after changing a documented route
UPDATE_CONTRACTS=1 cargo test -p lullaby-api contracts_tests   # after adding to a public list (contracts/README.md); writes the lists and contracts/webhooks/
UPDATE_DOCS=1 cargo test -p lullaby-api docs_tests     # after changing ErrorCode (site/content/docs/reference/errors.mdx)
LULLABY_SMOKE_DATABASE_URL=postgres://localhost/lullaby_test_smoke scripts/smoke.sh   # end to end
cargo audit
cargo deny check bans licenses sources            # licences, banned crates, sources (deny.toml)
cd web && npm ci && npm run typecheck && npm test && npm run check:design && npm run check:contracts && npm run build
cd packages/auth-client && npm ci && npm run build && npm test
cd web && npm run e2e                                  # the browser suite (WebKit); needs Postgres and Redis, see the testing skill
cd site && npm ci && npm run build                     # the website and docs; fails on a page that is not valid MDX
```

Build prerequisites (SAML, `samael` with libxmlsec1): pkg-config, OpenSSL, libxml2, libxmlsec1 and libclang. macOS:
`brew install pkg-config libxml2 libxmlsec1`. Debian: the `apt-get install` line in `Dockerfile`. A Mac binary that
links the system libxml2 next to Homebrew's crashes with SIGSEGV; `.cargo/config.toml` prevents that.

## Repo rules

1. Check `git branch --show-current` before committing; work where you were asked to.
2. One task per commit. Stage only the paths the task touched (`git add <paths>`, never `-A`). Commit message: what was
   broken, what changed, how it was tested.
3. Never push or deploy unless asked. Never run anything against a production database or service.
4. Tests only accept databases named `lullaby_test_*`; never point them at an app database or `.env`.
5. Secrets live in the environment or the platform's secret store. Nothing in `.env*` is committed; do not print env
   files. `config.toml` never holds a secret (`*_env` keys name variables instead).
6. Nothing in this repository is specific to one company, product, country or provider. Names, sign-in methods,
   message providers, clients, retention periods and compliance clocks are configuration; keep new features that way.
7. Before any UI work in `web/` or the emails, read the design system in `site/content/docs/design/` (the rules), or its digest
   `.claude/skills/auth-ui/SKILL.md`. The skill is generated from those pages by `scripts/gen-agent-skill.mjs`: change
   the pages and run `node scripts/gen-agent-skill.mjs`, never edit the skill by hand (`npm run check:design` fails
   while it is stale).
8. Definition of done: the gates above green locally, a test that failed before the fix, a reviewed diff, and the
   docs in `site/content/docs` updated when behaviour changes.
9. Use the Git identity of the person you work for. No AI author or co-author: no `Co-authored-by` trailer for an AI,
   and no "Generated with" line in commits, pull request descriptions or issues. `scripts/check-attribution.sh` checks
   it, and CI runs it on every pull request.

## Public names and contracts

`contracts/` lists what integrators can depend on (`contracts/README.md`; the promise is `site/content/docs/reference/compatibility.mdx`).

- A public name is an error code, an authorize parameter, a webhook event or its payload, a header, a token claim, a
  scope or a discovery field, a custom-CSS part, state, variant or page id, a design token, a metric, a hosted page path,
  an `@lullaby/auth-client` export, or an HTTP operation in the public or management OpenAPI document. Adding one means
  adding it to its source in the code and running `UPDATE_CONTRACTS=1` (`UPDATE_OPENAPI=1` for operations, `UPDATE_DOCS=1`
  for error codes); the diff of the list is part of the review. Never edit a list by hand to make a check pass.
- Removing or splitting a public name needs an entry in `contracts/deprecations.toml` first (`surface`, `name`,
  `replacement`, `deprecated_in`, `deprecated_on`, `removed_in`, `reason`), a line in the changelog's Deprecated section
  and, from 1.0, a major release and 90 days. Before 1.0 the removal lands in the next minor release.
- An error code is never renamed once 1.0 ships. Pick the name once; a new code is for a situation that did not exist
  before. Every code has one status, a meaning, an audience and, for the hosted and account codes, text in the catalogues.
- A change to how a flow behaves updates its definition in `web/src/flows` and adds or changes a browser test
  (`web/e2e/flows`). From 1.0 a behaviour change ships behind a named switch; a security fix or a fix that makes a flow
  match its definition needs none but gets an advisory in the changelog's Behaviour section.
- The changelog's Unreleased section is edited with the change: Breaking, Behaviour, Deprecated, Changed, Fixed, Added.

## Working with agents

- Load the skill that matches the task before starting: `repo-workflow` for any change, `rust-rules` for Rust,
  `testing` for tests, `security-review` before committing anything in handlers, middleware, auth or storage, `auth-ui`
  for `web/`.
- Builds and the full test suite are heavy: run one at a time.

## Conventions

- Clients: native apps hold tokens directly (PKCE); web apps use a backend-for-frontend with httpOnly cookies.
- Revoke the refresh token (not the access token) on sign-out, with `token_type_hint: 'refresh_token'`.
- Wire names are `lullaby`-prefixed: the `lullaby` claim block, `urn:lullaby:*`, `X-Lullaby-*` headers, `LULLABY_*`
  environment, `lsk_`/`lsm_`/`lscim_`/`lsl_` secret prefixes.
