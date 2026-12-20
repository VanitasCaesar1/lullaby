# Changelog

Every release of Lullaby: the server, its hosted pages and console (`web/`), and the database migrations they carry.
The version is the one in the workspace `Cargo.toml` (`[workspace.package] version`); `web/package.json` carries the
same number, and the server answers it at `GET /version` and in `GET /health/detailed`. This file follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) with the project's own section names (Breaking, Behaviour,
Deprecated, Changed, Fixed, Added), and versions follow [Semantic Versioning](https://semver.org/): before 1.0 a minor
version may change a wire format, and the notes say so. How entries are written: [RELEASING.md](RELEASING.md#the-changelog).
How to upgrade between releases: [site/content/docs/getting-started/upgrading.mdx](site/content/docs/getting-started/upgrading.mdx).

## Unreleased

### Breaking

- LDAP refuses a plain `ldap://` URL unless `[ldap.tls]` sets `starttls = true` (STARTTLS before the bind) or, unsafe,
  `allow_plaintext = true`; any other URL scheme is refused too. Before, the service account's password and every
  user's password crossed the network in clear text. Use `ldaps://`, or set one of the two keys. New keys:
  `ldap.tls.starttls` and `ldap.tls.allow_plaintext`, both `false`.
- Every route answers every error in one shape, `{"error": "<code>", "message": "<text>",
  "retry_after"?: <seconds>}` (`docs/designs/flows-and-contracts.md` §3). `error` is a stable code from the error-code
  list (`crates/api/src/error_code.rs`); `message` is English for logs and developers, and nothing should branch on it.
  OAuth (`{error, error_description}`), SCIM and `/v1/security/*` keep their own shapes. A refusal whose body used to
  be only its code (`step_up_required`, `admin_mfa_required`, `admin_mfa_sign_in_required`,
  `console_session_required`, `console_role_required`) now carries an English `message` too.
- Codes that were sent before and are renamed: `reauth_rate_limited` is `rate_limited`; a malformed `org_id` is
  `invalid_organization` (`organization_not_found` is the 404); role-slug errors are `role_slug_taken` and
  `invalid_role_slug`; console throttles without a code of their own are `rate_limited`. `sso_busy` is always 503,
  `setup_link_unavailable` always 410, and a console refusal for an account that is not active is
  `403 account_not_active` (it was 409).
- A server error is `{"error": "internal_error", "message": "Internal error"}` on every route, and a refusal that left
  without a body (a missing bearer, a rate limit) now carries its code: `{"error": "unauthorized", "message":
  "Unauthorized"}`, `forbidden`, `not_found`, `rate_limited` with `retry_after`, and so on.
- A lockout is `403 account_locked` on password sign-in and `429 rate_limited` on `/login/phone`, each with
  `retry_after` in the body and `Retry-After`; the sentence "Try again in N seconds" is gone. Every throttle
  (`rate_limited`, and the setup-link and SSO-test limits) carries `retry_after`.
- A wrong or expired one-time or authenticator code answers `400` (`invalid_code`, `code_expired`,
  `code_attempts_exceeded`) where it answered `401`. A second-factor challenge burned by wrong answers is
  `429 mfa_attempts_exceeded`.
- The hosted pages read the code and show text from their own catalogue (English and Hindi), with waits written in
  the page's language. `@lullaby/auth-client` 0.5.0 recognises the new bare 401 as a token refusal and still accepts
  the old one until 0.6.0.
- An app's access token no longer opens Lullaby's own account routes (`/profile`, `/credentials`, `POST /authorize`
  and `/authorize/consent` with a bearer, device approval, sessions, and the other routes that act for the signed-in
  account): they answer `401 invalid_access_token`. Only `/userinfo`, introspection, revocation and token exchange
  accept it. The tokens that the direct sign-in endpoints return (`/login`, one-time codes, passkeys, social and
  single sign-on sign-in) are addressed to the issuer, unless the client is first-party, and keep working on those
  routes. A token from the OAuth endpoints, or from `/refresh` for a session an app holds, is addressed to the app.
- `POST /credentials` (add a sign-in email or phone) needs proof of the current sign-in in the body, as an email
  change does: `password`, or `request_id` and `otp` from a code sent to a method the account already has. Without
  it the answer is `400`; a wrong proof is `401`. A stolen access token alone can no longer add a sign-in method.
- `POST /refresh` refuses a refresh token that was issued to a confidential client with `400 invalid_client`, and does
  not spend the token. That endpoint takes no client authentication; refresh such a token at `POST /token` with the
  client's secret. Public clients and sessions from the hosted sign-in refresh at `/refresh` as before.
- The refresh grant at `POST /token` needs a token that was issued to the authenticated client, with its grant
  recorded: a token of another client, or one of a session that names no client (the hosted sign-in), is
  `invalid_grant`. A `scope` wider than the original grant is `invalid_scope`; a narrower one narrows the new access
  token, and leaving it out repeats the original grant. A token from a client's own direct sign-in (code, passkey,
  social) records no grant: its grant is the standard OpenID scopes (`openid profile email offline_access`) the
  client is registered for, where it used to be all four whatever the client's registration.

### Behaviour

Changes to how a flow behaves, with no switch (before 1.0 they ship without one; see
[the compatibility promise](site/content/docs/reference/compatibility.mdx)).

- Access-token verification refuses HS256 tokens while a signing key ring is attached, which the server always does.
  Before, a token signed HS256 with `JWT_SECRET` verified. An HS256 access token issued before the upgrade stops
  working; it lasts at most one access TTL (15 minutes by default) and the client's next refresh (opaque refresh
  tokens, not JWTs) returns an RS256 one. `JWT_SECRET` still loads and is ignored by the server's verifier.

- The signed-in account routes (`/profile`, `/account/*`, `/authorize/consent`, the organization routes and the rest
  behind the sign-in check) answer `429 rate_limited` with `Retry-After` past 600 requests a minute per account. Before,
  they had no limit. A request with a missing or invalid token is still `401` and is not counted.

- Apps that send `prompt=consent` now see the consent screen every time, also right after the hosted sign-in, as the
  specification says. `POST /authorize` takes an optional `prompt` field; only `consent` acts there.
- **Availability, security (ASVS 15.2.2):** a request body over its route's limit is refused with `413` and
  `{"error": "payload_too_large"}` before the handler runs: 64 KiB for an ordinary route, and larger ceilings for the
  SAML response, SAML configuration, brand uploads, branding, SCIM and `/internal/*` routes. Before, axum's 2 MiB
  extractor default applied and a handler could answer `400` for it. A request that has not produced its response head
  in 30 seconds, including one whose upload is slow, is answered `408` with `{"error": "request_timeout"}`; a streamed
  response body is not cut. Set both under `[server]` (below). The server still has no header-read timeout: set one in
  the reverse proxy (`site/content/docs/operations/rate-limiting.mdx`).
- **SMS pumping, security:** the SMS hourly ceiling now refuses. A code send past `[sms] hourly_ceiling` (default 2000,
  the old constant) answers `429 rate_limited` with `Retry-After` on every route that sends one (phone sign-in and
  sign-up, password reset, recovery, phone change, merge, step-up and account deletion by SMS); a sign-in send used to
  be only delayed. With the cache not connected or erroring, an SMS is refused (`503 rate_limit_unavailable`) instead of
  sent uncounted; `[sms] fail_open_when_cache_down = true` restores the old behaviour, and e-mail codes still fail
  open. Phone change, merge, step-up and account deletion by SMS now count against the budget too (they did not).
  Captcha is still off by default. See [Limit SMS destinations](site/content/docs/operations/messaging.mdx#limit-sms-destinations).

- **Social and upstream sign-in, security:** a browser sign-in through Google, Apple or an upstream provider now ends
  in a code only through the checks `GET /authorize` applies (the same functions). A third-party app gets a code only
  for scopes the person already granted it; first time, the sign-in is handed to the hosted page, which asks for consent
  and the app's terms (see Fixed). A scope the client is not registered for is `invalid_scope`, and a public client without
  PKCE (`code_challenge`, `S256`) is `invalid_request`, back to the app's `redirect_uri` before the provider is asked.
  The start routes take `scope`, `state` (social; upstream already did), `code_challenge`, `code_challenge_method`,
  `nonce` and `prompt` as `/authorize` does, and the code and the ID token carry the PKCE challenge and the nonce.
  Apps that start these routes without PKCE must add it. See
  [Sign-in methods](site/content/docs/concepts/sign-in-methods.mdx).
- **Abuse signals, security:** the credential-stuffing signals count over the last hour instead of the clock hour, so an attack that
  spans the top of the hour is no longer counted from zero again (`docs/designs/protection-sliding-window.md`). The
  distinct signals (accounts failing from one address or device, addresses failing against one account, identifiers
  asked about from one address) are exact; the failure and wrong-code counters weigh the previous hour by how much of
  it is still inside the last hour. So `recent_failures` and the `signed_in_after_failures` alert hold for up to an
  hour after the failures where they used to stop at the top of the hour, a hard-level refusal answers
  `Retry-After: 3600`, and the distinct signals start from empty once when this version is deployed.
- **Night design system, tokens:** the hosted pages and emails change look by default: Instrument Sans for text and
  Fraunces for titles replace Manrope; the default night greys and the default `rounded` corners (a 16px card, 8px fields)
  follow the website; grey step 8 is nudged to 3:1 against the surface it sits on. The primary button is Lullaby's cream
  and navy until a brand sets its own accent; then it is that accent. Stored scales carry a generator version, and rows
  saved before it are regenerated at read time (nothing is rewritten). To roll back, pin the previous release; a brand's
  own font, accent and greys are untouched.
- **Night design system, the kit:** the parts the console, the account center and the hosted pages are built from take the
  new look: ruled sections, rows and tables instead of cards and trays, bordered fields with 8px corners, outline
  buttons and tabs with an underline, a 2px leading rule on notices and errors, menus and dialogs on the new radius
  steps, titles (cards, dialogs, sheets, empty states and the wordmark) in Fraunces, and `code` in JetBrains Mono
  (the system monospace on the hosted pages). The unbranded hosted pages preload Instrument Sans and the Fraunces cut;
  a brand with its own font loads neither. Tailwind's `rounded-xl`, `-2xl` and `-3xl` follow the corner steps. No route,
  field, accessible name or flow changes. To roll back, pin the previous release.
- **Night design system, the shell:** every console and account page opens on a sky panel, a picture of the website's
  night sky with the page title on it (in the full variable Fraunces, loaded only after sign-in) and tonight's moon,
  and the sidebar shows the same phase in one line above the account menu. The sidebar sits on the page ground, the
  page on an inset panel with a 1px rule instead of a shadow, and the current page is marked in gold instead of the
  accent's fill. The top bar scrolls with the page and changes its look once the panel has passed under it. Hosted
  pages never request the console's font file. No route, permission, accessible name or flow changes. To roll back, pin
  the previous release.
- **Night design system, the hosted pages and the emails:** the hosted card (and the email-change link page) is the new
  look's: a 16px card, 8px fields, its heading in Fraunces; saved `square`, `subtle` and `pill` corners keep their radii.
  Every email takes the same look: a paper-white card (`#fffdf7`), a cream and navy button (cream with an ink label in
  dark mode) until the brand sets its own accent, a 1px edge on the button (its label 40% over its fill) so clients that
  invert colours keep it, a cream-toned dark mode, and the product name in a book serif at weight 500. What an email says
  and links to is unchanged. The visual run now also covers the pages in Hindi. To roll back, pin the previous release.
- **Security:** `POST /register/email/complete` no longer issues tokens to an account an organization requires to use
  MFA: when an organization that owns the address's domain requires MFA, it answers the enrolment challenge instead
  (`requires_mfa`, `enrollment_required`, `mfa_token`), as a password sign-in does, and the hosted sign-up goes on to
  the enrolment step. The global `mandatory` policy does not block sign-up: the answer carries tokens and
  `mfa_prompt: true` (as the `prompt_*` policies do; `no_prompt` adds nothing), and the app or site decides whether to
  ask for a passkey. The hosted sign-up shows its skippable passkey step then.
- `/authorize` refuses what it cannot honour, as a redirect to the app: `prompt=none` with `interaction_required`,
  `prompt=select_account` with `account_selection_required`, a signed `request` object with `request_not_supported`
  (PAR refuses a pushed one with `400 request_not_supported`).
- A client that asks for the terms gets no authorization code until the person has accepted the current ones: `POST
  /authorize` and `POST /authorize/consent` answer `403 terms_required`, and `GET /authorize` and the browser social
  sign-in send the person to the hosted page, whose terms step runs first. The hosted sign-in, SSO and magic-link
  pages show the terms instead of a refusal.
- The hosted pages run from flow definitions (`web/src/flows`; `site/content/docs/reference/flows.mdx` lists them). A refresh or
  Back on a step that cannot resume goes to the flow's lost-state step with "your sign-in took too long, sign in again";
  focus moves to the new step's heading. Differences from the old pages: SSO and magic-link sign-ins end with the
  passkey nudge too; a failed finish returns to the identify step with the error; the invitation page sends a refresh or
  Back to `/account/organizations`; a magic-link token leaves the address after it is verified, and a link of an app
  client opened in another browser tells the person to go back to their device. The recovery, consent, device and
  organization-setup pages run on flows too: a refresh or Back in the middle of a recovery starts it again with a
  notice (nothing typed stays in the history), the ladder's captcha shows up front, and a refused consent or device
  session leaves with `location.replace`.
- The console's rows no longer carry a row of icon buttons (night design system, phase 5b,
  `docs/designs/night-design-system.md`). A row's actions are one "Actions for {name}" menu where the viewer may use two or
  more (Users, Applications, Providers, Roles and scopes, custom roles), the destructive one last; one allowed action is
  a labelled text action ("Revoke", "Remove", "Delete group"); none draws nothing. Each action keeps its permission
  check, confirmation and step-up. A role is written as text (the Owner in the foreground colour, every other role
  muted, no pills) and a status as a word (the normal state in the muted colour, only a warning or an error coloured).
  The console's Sessions page moves "Revoke All Others" from the page header into a last "Danger zone" section, as the
  account center's pages already do. The accessible names of a few row buttons change (for example "Revoke session"
  is "Revoke {device}", and the Users row's "Suspend {name}" is the menu item "Suspend" under "Actions for {name}").
  The account center's rows follow the same rule (phase 5c): API keys, Credentials, Security (passkeys), Sessions,
  Trusted devices, Recovery contacts, Connected apps and the organization tabs (Members, Invitations, Developers,
  Auto-join) draw one "Actions for {name}" menu for two or more allowed actions (a member's "Edit roles" and
  "Remove member" or "Leave", an invitation's "Send again" and "Revoke", a credential's "Set as primary" and
  "Remove"), or one labelled text action, in place of icon buttons. An organization member's roles are text
  (the Owner in the foreground colour, the others muted) instead of pills. The accessible names of a few row buttons
  change (for example "Revoke session" is "Revoke {device}", "Remove device" is "Remove {device}", "Remove passkey"
  is "Remove {passkey}" and "Revoke API key" is "Revoke {key}").

### Deprecated

Nothing yet. A deprecation is an entry in `contracts/deprecations.toml` (the register is empty) and is announced here;
the first one also brings the server's warnings (`site/content/docs/reference/compatibility.mdx`, "The lifecycle"). The legacy
webhook headers `X-Lullaby-Signature`, `X-Lullaby-Event` and `X-Lullaby-Delivery` (superseded by the Standard
Webhooks headers) are planned to go through one before 1.0 (`ROADMAP.md`).

### Changed

- Website: the landing page's top navigation has a Docs mega menu (one column per docs group), a search button with
  the Cmd K hint that opens the docs search, and a menu sheet under 640px. Escape closes each and returns focus.
- The website's footer ends in a giant "Lullaby" in the title face, cream on ink, whose letters rise into place once
  when it scrolls into view (not with reduced motion). The licence in the footer now links to the `LICENSE` file.
- The console and the account center choose several scopes or roles with press chips (toggle buttons that press into
  the surface) instead of flat pills: role and key scopes, an organization's role permissions, an app's developer
  scopes, a member's roles. Same buttons, same `aria-pressed`, same data; reduced motion keeps them still.
- The console's group dialog picks people from a searchable, paged list instead of asking for a user ID. Chosen faces
  fly into a stack, and each person is still added with the same request as before.
- The console's quick search (⌘K) opens as the search field grown into the results card, with the pages settling in one after another and closing in 70% of the time (no movement with reduced motion). Empty, it lists the last five pages opened from it, kept in this browser only (`lullaby.quick-search.recent`, page paths only), with a Clear button.
- The hosted page that waits for an emailed sign-in link shows a tile in the accent's soft colour that drops in on a
  spring, with an envelope of five pieces that pop in one after another; "Email me a sign-in link" rolls its label to
  "Sending link…" while it works. Reduced motion and `data-motion="off"` fade the tile in without movement.
- The hosted code field draws one cell per digit over the same single input, so paste, SMS autofill and screen
  readers work as before. The active cell has a steady caret, a digit springs into its cell, and a refused code shakes the
  cells for 400ms (a danger flash of their border with reduced motion or `motion = "off"`). Part names are unchanged.
- The hosted card has the halo look. The brand's logo moves from above the card to its top: an icon, the deployment's
  initial or Lullaby's mark sits in a field of dots that turns once every 90 seconds, with the name under it (a wide
  logo shows as it is). The card sits in a tray, fields are filled wells with a lock or address icon, and the rule
  before the other ways in is dashed. The first page arrives in order (the card, the dots, the mark, then each row),
  the primary's label rolls to its "…ing" label, and the password's eye turns as it swaps. Reduced motion and
  `motion = "off"` keep the page still. Custom CSS that placed the `logo` part above the card gets it inside `card`
  now; part names are unchanged. The web app adds `motion` 14 for the label roll and the icon swap.
- The hosted recovery page "How can we check it's you?" offers its ways as snap rows: an icon tile and a label held a
  few pixels apart close on each other when one is picked, and the label's fill wipes in. The row stays together while
  the call runs and springs apart if it is refused. The rows are still buttons and what picking reports is unchanged.
  On this page the `button` part (`secondary`) wraps both halves and the gap between them, so custom CSS that gives
  secondary buttons a background or border paints one block behind the whole row; the label's own fill has no part
  name yet. Reduced motion and `motion = "off"` skip the travel and show the picked state at once.
- `totp-rs` 6; codes, secrets and otpauth URLs are unchanged.
- `openidconnect` 4.1 (was 4.0.1). With it, `p256` and `p384` 0.13, `crypto-bigint` 0.5 and `curve25519-dalek` 4 leave
  the build, so their advisories (RUSTSEC-2026-0387, RUSTSEC-2026-0620) are no longer waived. `rsa` 0.9 stays only
  through `openidconnect`, which uses it to verify upstream ID tokens with the provider's public key, so
  RUSTSEC-2023-0071 is still waived.
- `jsonwebtoken` 12 (was 10.3). The tokens minted, and the tokens accepted or refused, are unchanged: same algorithms
  list, required claims, leeway, issuer and audience checks. RS256 output is byte for byte what it was (a known-answer
  test pins it against `rsa` 0.10). Our own signing (RS256 access and ID tokens, and the Sign in with Apple ES256 client
  secret) now runs on `rsa` 0.10 and `p256` 0.14. One check is stricter: a token whose `iss` or `aud` has the wrong JSON type is refused
  instead of having that check skipped.
- `hmac` 0.13 and `sha2`/`sha1` 0.11; no change to any MAC or hash output (webhook signatures, protection keys and
  code hashes are byte for byte what they were).
- **Sign in with Apple, security:** the ES256 `client_secret` is signed once and reused for its five-minute life
  (signed again a minute before it expires) instead of on every Apple sign-in. The `.p8` key now signs at most once
  every four minutes per app, so no request can make it sign on demand while `p256` 0.13 is in the tree
  (RUSTSEC-2026-0387, timing variability in its arithmetic).
- Signing keys use `rsa` 0.10 (the fix for RUSTSEC-2023-0071, the Marvin timing side channel) for key generation, PKCS#8
  storage and the JWKS values. Stored keys load unchanged: the `kid`, the JWKS `n` and `e`, the PKCS#8 PEM and the
  RS256 signatures are byte for byte what they were. `rsa` 0.9 remains in the build through `openidconnect` 4, so the
  advisory stays waived until it moves.
- New passwords are checked against the 3,000 most common passwords (SecLists `10k-most-common.txt`, MIT), up from
  about 100, so more passwords are refused at sign-up, password change, reset and when an administrator creates an
  account. The check is case-insensitive and needs no network. It runs only when a password is set: passwords already
  set keep working at sign-in until they are changed. Source, commit and licence:
  `crates/common/src/data/README.md`, `THIRD_PARTY_LICENSES.md`. ASVS 6.2.4 is now met.
- **Console sidebar: three tabs and a quick search.** The sidebar's list is split into a strip of three tabs under the
  logo. Console holds Overview, People, Apps and Deployment; Security holds Security and Activity; You holds the
  account pages as a plain list. The current tab is a pill with its name that slides to the next; the tab follows the
  page you are on, and clicking one only switches the list. An account that is not a console member sees only You
  and no strip. A "Search pages" field under the tabs, and ⌘K (Ctrl+K elsewhere), open a dialog that finds any page
  the person can open, across the tabs. No page, route or permission changes.
- The website reads the night token table (night design system, Phase 7): the landing page, the 404 and the docs take
  their colours, radii and motion from `site/app/lx-tokens.css`, generated by `web/scripts/gen-tokens.mjs` with the
  product's tokens. The docs' paper and night move to the product's values (warmer paper, cream text on night), and
  the gold mark on paper deepens from `#a8741c` to `#8a5a12`. `npm run check:design` fails a site CSS file that
  declares an `--lx-*` variable. No product page changes.
- **Night design system, the console's first screens:** Overview, Analytics, Users and User detail, Groups,
  Organizations, Applications and Directory lose their raised cards. Sections are ruled blocks, an empty list is the
  new empty state, and the headline numbers on Overview and Analytics sit on the page between vertical rules. A
  user's Delete action is its own "Danger zone" section at the end of the Actions tab, ruled in the danger colour.
  The same pages and permissions as before; only how they look changes.
- **Night design system, the console's security and keys screens:** Security, Audit logs, Webhooks, Providers,
  Secrets, Signing keys, Management keys, Permissions sync and Log streams lose their raised cards and trays. The
  audit filters are a ruled "Filters" section, the figures on Secrets and Permissions sync sit on the page between
  vertical rules, and empty lists inside a section use the compact empty state. The same pages and permissions as
  before; only how they look changes.
- **Night design system, the console's settings screens:** Settings (each sign-in group and each retention policy is
  a ruled section instead of a card) and Branding (its groups are ruled sections; the preview still shows the hosted
  page as it is) lose their raised cards, and the Developer scopes empty list is compact. Email and SMS, Roles and
  scopes, Impersonation, Global sessions and Security events were already in the new style. The same pages and
  permissions as before; only how they look changes.
- **Night design system, the account center:** the settings groups on every account page are hairline cards on the page
  (no tray around them), empty lists inside a section are compact, and small insets take the radius steps. "Remove
  all" on Trusted devices and "Sign out all others" on Active sessions leave the page header, which sits on the sky
  panel, and are a "Danger zone" section at the end of their page, ruled in the danger colour; the buttons, their
  names and their confirmations are unchanged. The same pages and permissions as before; only how they look changes.
- The console and the account pages use a new shell, laid out as shadcn's sidebar-08 block. The sidebar groups the
  pages into collapsible sections (Overview, People, Apps, Security, Activity, Deployment, Your account) with the same
  pages and the same role checks as before; the section holding the current page opens by itself. The deployment's
  logo and environment badge sit at the top of the sidebar, and the account menu at the bottom holds Your account,
  the colour mode and Sign out (the top bar is gone). Each page sits on an inset surface under a bar with the sidebar
  toggle and a breadcrumb. Below 768px the sidebar opens as a sheet. A page such as Security events no longer also
  lights up Security.
- The documentation is a website: the mdBook in `docs/src` became MDX pages in `site/content/docs`, built with Next.js
  and Fumadocs (`site/`) into a static site for GitHub Pages at https://vanitascaesar1.github.io/lullaby/, with search,
  `llms.txt` and `llms-full.txt`. The pages are grouped as the sidebar shows them (`clients/`, `enterprise/`,
  `operations/` replace `advanced/`). The OpenFGA model moved to `deploy/openfga/model.fga`.
- `Link: <...>; rel="deprecation"` on a deprecated operation points at the compatibility page on the website instead of
  a file in the repository.
- `GET /oauth/authorize` sends a signed-in person who has to consent to the hosted page `/authorize/consent` (with the
  same request) instead of rendering its own HTML, and `GET /oauth/end-session` with no registered redirect sends
  them to `/signed-out`; the inline pages, their Inter font and the gradient background are gone.
- The hosted pages and the sign-in emails are in English and Hindi; Spanish is no longer offered (the founder's
  decision, 27 Nov 2026). A browser or `ui_locales` asking for Spanish gets English; words an operator saved for
  Spanish stay in the database untouched and are never shown (no migration deletes them).
- The sign-in code email says "sign-in", not "login" ("Your {product} sign-in code"); the new sign-in notice is
  "New sign-in to your account".
- The brand's colours go on the hosted sign-in frame only (`.sf`, as `--b-accent-*` / `--b-gray-*` scale variables);
  the console and the account pages no longer take the deployment's colour or font on `:root`.
- The web's old token names (`--primary-fill`, `--on-primary`, `--soft-*`, `--surface-*`, `--text-*`, `--line-*`,
  `--c-*`) are aliases of the `--lx-*` tokens for one release; custom CSS that reads them keeps working, and should
  move to the new names. `--success`, `--warning`, `--radius` and `--radius-element` are defined at last.
- One focus style everywhere: a 2px ring outline at a 2px offset, on keyboard focus. Dialogs, popovers, menus and
  selects animate again (fade and grow in, quicker out; a fade only with reduced motion). The active tab's label and
  the overlays' scrim come from the tokens (`--lx-on-solid`, `--lx-overlay`), not white and black.

- Lullaby's own look follows its new app icon, a sleeping keyhole on a night sky: the mark in the console and above the
  sign-in card, the favicon, and the default palette (light: cream canvas, navy ink, primary `#2b3fd0`; dark: night
  canvas, cream ink, primary `#8fa2ff` with a dark label). Deployments and apps that set their own colours are
  unchanged; ones that relied on the default violet now get the blue.

- Saving a SAML connection with a transient NameID and no `attribute_mapping.id` is refused (`400`): the link would
  never match again.
- The hosted page shows "Sign in with SSO" only when an active organization has SSO configured (or the new
  sign-in-experience setting `show_sso_button` says always; migration `006_sign_in_sso_button.sql`), and hides
  "Create account" for a client with `passwordless_sign_up`.
- `APPLE_BUNDLE_ID`, `GOOGLE_IOS_CLIENT_ID` and `GOOGLE_ANDROID_CLIENT_ID` take comma-separated lists (an app ships
  several bundle ids).
- `web/` builds with Vite 8 (Rolldown and Oxc) instead of Vite 6, with `@vitejs/plugin-react` 6 and Tailwind CSS
  4.3. The chunks the sign-in page loads are the same four, at the same size.

### Fixed

- `lettre` 0.11.26, the email sender. It fixes RUSTSEC-2026-0669 (line breaks in SMTP command arguments allowed
  SMTP command injection), RUSTSEC-2026-0668 (CR and LF in custom header names), RUSTSEC-2026-0666 (quadratic line-ending
  conversion, a denial of service), RUSTSEC-2026-0665 (`FileTransport` path traversal; Lullaby doesn't use it) and
  RUSTSEC-2026-0667 (MIME boundaries on wasm; not a Lullaby target).
- The hosted pages load every font from their own origin. The build inlined the smallest font subset into the
  stylesheet as a `data:` URL, which the pages' `font-src 'self'` refused, logging an error on each load.
- `serde_json` 1.0.157 (RUSTSEC-2026-0649: deserializing a `RawValue` from a map skipped JSON validation). Lullaby's
  own code doesn't use `RawValue`; the update covers the libraries that might.
- The token endpoint compared the PKCE challenge with ordinary string equality; it now compares in constant time,
  like every other secret comparison.
- Anyone holding `JWT_SECRET` could mint access tokens that verified, even on a deployment that had moved to signing
  keys. HS256 verifies only when no key ring is attached (tests and a bare service).
- `prompt=consent` was dropped when a signed-out browser went through the hosted sign-in (and the social or upstream
  handoff), so a person who had consented before got a code without being asked, against OpenID Connect Core 3.1.2.1.
  The hosted page now carries `consent` through to `POST /authorize`, which answers `consent_required` for it.
  `login` is unchanged: the page's fresh sign-in satisfies it.
- `prompt=consent` from a signed-in browser sent a first-party app's sign-in to the consent page, which refuses
  first-party apps, so the person was stuck there. A first-party app has no consent screen; `prompt=consent` now has
  nothing to ask for it and the code is issued.
- Backup codes were stored as an unsalted SHA-256 of an 8-character code, so a copy of the database let anyone
  recover every user's codes offline with one precomputation (ASVS 6.5.2). New code sets are hashed with Argon2id
  (m=19,456 KiB, t=2, p=1) under one random salt per set, and a sign-in attempt costs one Argon2 run, behind the same
  concurrency limit as password hashing. Codes made before this release keep working until regenerated (they cannot
  be rehashed); ask users to regenerate to move them to the new format. The stored entries are now PHC strings in the
  same `users.backup_codes` column; no migration.
- LDAP applies its `[ldap.tls]` settings. `ca_cert_path` and `danger_accept_invalid_certs` were read but never used:
  a private CA was ignored, so its directory could not be verified. The CA file's certificates are now trusted in
  addition to the system roots, and a file that cannot be read or holds no certificate is refused with a clear error.
- A person who signs in with Google, Apple or an upstream provider for a third-party app that needs consent or the
  app's terms can now reach those steps. The callback used to send the browser to the hosted sign-in page, which has no
  social buttons, so a person with no other way in was stuck. It now hands the verified sign-in over the way SSO does: a
  session with no organization and no refresh token, a one-time handoff of 60 seconds bound to the browser by an
  `HttpOnly` cookie, and `303 /sign-in/sso?<the app's request>#h=<secret>`. The page spends it with `POST /sso/handoff`
  (`use = "authorize"` only; `web_session` and `auto` are refused, and the handoff is spent) and then `POST /authorize`,
  where consent and terms run. `account.org_name` in the handoff answer is an empty string for such a
  handoff. First-party apps and apps the person already consented to still get the code from the callback.
- Social and upstream browser sign-in issued an authorization code straight to the requesting app: a third-party app
  got a code, with scopes it was not registered for and without PKCE or its nonce, for a person who never consented.
  The code now goes through the `/authorize` checks (see Behaviour).
- An authorization code used a second time now revokes what its first exchange issued (RFC 6749 section 4.1.2). The
  second exchange still answers `invalid_grant`, and the session the first one created ends: its refresh token is
  refused and its access tokens introspect as inactive. The replay is audited as `Token.Revoked`. Before, the replay
  was refused but the tokens from the first exchange stayed valid. A used code is kept for ten minutes (migration 009
  adds `session_id` and `consumed_at` to `authorization_codes`); the retention job then removes it.
- LDAP sign-in refuses an empty password before it asks the directory. A name with an empty password is an
  unauthenticated bind, which many directories answer with success, so anyone could sign in as any directory account.
- The refresh grant at `POST /token` claims the refresh token in one transaction, as `/refresh` does: of concurrent
  requests with the same token exactly one succeeds, and presenting a token that was already rotated revokes the
  session family and answers `invalid_grant`. Before, both requests could succeed and a replayed token was not
  detected.

- A suspended, deleted or merged account no longer gets tokens on the sign-in paths that skipped the status check: an
  email code or magic link (`POST /email/otp/verify`, `/magic-link/verify`), native Google and Apple sign-in
  (`POST /social/token`, now `403 account_suspended` or `401 account_inactive` instead of `account_unavailable` for a
  retired account), the browser social and upstream callbacks (the browser goes back with `error=access_denied`
  instead of an authorization code), the authorization-code grant at `POST /token` (`invalid_grant`, 400) and the
  start of an impersonation (`POST /admin/impersonate/{id}`). A code issued before the suspension is refused too.
- More dependencies with security advisories are updated: `rand` 0.8.6 and 0.9.5 (GHSA-cq8v-f236-94qc, unsound with a
  custom logger) and `webauthn-rs` 0.5.5 (GHSA-22w3-693w-x895, origin validation when subdomains are allowed).
- Dependencies with security advisories are updated: `openssl` 0.10.82 (RUSTSEC-2026-0463, -0473 to -0479),
  `url` 2.5.9 (RUSTSEC-2026-0592) and `ammonia` 4.2.6 (RUSTSEC-2026-0533, a mutation XSS in sanitised HTML).
- An administrator who adds a passkey or an authenticator app in a browser session is no longer signed out of the
  console (`403 admin_mfa_sign_in_required`) on the next request. The factor was just proven (a user-verified passkey
  registration, or a verified code from the new app), so that session, and no other, records it in its `amr`
  (`passkey` + `uv`, or `totp`). The same goes for `POST /switch-org` into an organization that requires MFA. An
  organization-bound (SSO) session and an enrolment-only token are never raised.
- `lullaby_info{version}` carries the server's version instead of `1.0.0`.
- Signing in to an app that needs consent or the terms no longer sometimes ends on the identify step with "That took
  too long. Sign in again." The steps after sign-in replace the page's history entry one after another, and the router
  can render an earlier entry after the page has moved on; the hosted pages took that for Back onto a finished step.
  They now ignore an entry that history has already moved past. Seen in the browser suite on the consent, terms and
  device flows.

### Added

- The console's Branding uploads (logo, logo on dark, icon, background image, font) take a dropped file. A file carried
  over a row pulls it a few pixels toward the pointer; dropping it settles the row, and an image previews at once, its
  grains coming up in about a third of a second. A dropped file the button would not offer is refused with a message. The
  button, the size and type checks and the upload call are unchanged. Reduced motion shows only the outline.
- Docs: [Cryptography](site/content/docs/reference/cryptography.mdx), the cryptographic inventory: every key and
  secret Lullaby holds (algorithm, what it protects, where it lives, rotation and destruction), the values it keeps only
  as hashes, the algorithms it accepts from others, transport, libraries and known weak points (ASVS 11.1.2).
- `SECURITY.md`, "Vulnerable dependencies": how advisories in our dependencies are found, the 7, 30 and 90-day
  remediation clocks by severity, how a waiver is recorded and dropped, and how quickly routine updates are taken
  (ASVS 15.1.1).
- Docs: [Costly operations](site/content/docs/operations/costly-operations.mdx) lists every operation that takes time,
  memory, outbound calls or money, what bounds each one, how a response stays inside a client's timeout, what to set in
  the reverse proxy, and the open gaps (ASVS 15.1.3).
- `[server] request_timeout_secs` (default 30, 1 to 600) and `max_body_bytes` (default 65536, 1024 to 8388608), refused
  at boot when zero or out of range, and the error codes `payload_too_large` (413) and `request_timeout` (408).
- A benchmark: `scripts/bench.sh` measures requests per second and latency for discovery, the key set, userinfo,
  introspection, the token endpoint and password sign-in; the Benchmark workflow runs it on two refs in one job
  (`site/content/docs/contributing/benchmarks.mdx`).
- SMS destination policy and budgets under `[sms]`: `allowed_country_codes` and `blocked_prefixes` (a refused number is
  `400 phone_number_rejected` before any provider call or budget; both empty by default, which allows every country, so
  set the allow-list in production), `hourly_ceiling`, `country_hourly_limits` and `fail_open_when_cache_down`, each with
  an `SMS_*` environment override (`contracts/config.txt`). No country or premium-rate list ships in the code.
- Release images are signed with cosign (keyless) and carry a build provenance attestation and an SPDX SBOM; the
  Dockerfile pins its base images by digest, and CI scans the image for fixed CRITICAL and HIGH vulnerabilities
  (`site/content/docs/getting-started/upgrading.mdx`, "Verify an image").
- The licence: Lullaby is licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`). The crates and
  `@lullaby/auth-client` declare `Apache-2.0`, and the image carries `org.opencontainers.image.licenses`.
- Console kit parts `RowActions` and `StatusText` (internal, not public names; the console's screens use them from phase 5b): a row's
  actions behind their permission checks as one menu, one labelled text action or nothing, and a status as a word in a
  status colour with no dot (`docs/designs/night-design-system.md`, Phase 5a). The kit's `StatusDot` is removed now
  that every state is a `StatusText` (Phase 5d), and the design pages give the row-action, state, role and danger-zone
  rules.
- Three public design tokens: `--lx-primary`, `--lx-primary-hover` and `--lx-on-primary` (the primary button's fill,
  its pressed fill and its text); `--primary-fill`, `--primary-fill-pressed` and `--on-primary` now alias them
  (`contracts/tokens.txt`). The font tokens `--lx-font-sans` and `--lx-font-display` are written on the frame but are not
  public names. `/fonts/*` is served `immutable`.
- `check:design` rejects a raw font family, a raw radius and a radius name outside the table (existing uses are in the
  baseline), and a vitest checks the token contrast ratios the design pages quote.
- Test mode covers re-authentication codes where the code alone would sign the account in
  (`site/content/docs/operations/test-mode.mdx`): a step-up, re-auth or account-deletion SMS code to a test-mode address or number
  is the fixed code, sent nowhere, for an account with no authenticator app or passkey, no second factor owed, no
  organization requiring another sign-in and no console role; the code to a phone being attached is fixed whenever the
  number matches. An app's step-up and phone-change flows can then be tested without a phone or a mailbox. Each use is
  audited as `TestMode.CodeUsed` with its `purpose`, once the code is spent. Merge donor, recovery, password reset,
  SSO-link and setup-link codes stay real, and a fixed code stops working once test mode no longer covers its address
  or number. Production still refuses to start with test mode set.
- Two more contract lists: `contracts/config.txt` (every `config.toml` key and environment variable, with type,
  override variable and default, from one typed table, `CONFIG_KEYS`, that tests keep equal to `Config`'s fields and to
  the variables the configuration code reads) and `contracts/branding.txt` (the brand settings an operator can set and
  every text key). `Security.Alert`'s webhook `metadata` is typed and described in its schema
  (`contracts/webhooks/Security.Alert.v1.json`); the other events keep a free-form `metadata`.
- Deprecation warnings in the server (`docs/designs/flows-and-contracts.md` §4.3). When `contracts/deprecations.toml`
  names a deprecated route, `/authorize` parameter, CSS name or token, config key or environment variable, the server
  answers with `Deprecation` and `Link` headers, logs and counts the use, lists the name with the custom-CSS warnings,
  or warns at boot, and `lullaby_deprecated_use_total{surface,name,app}` counts every use. The file has no entry yet, so
  nothing changes today.
- Sign-in counters in `/metrics`: `lullaby_auth_requests_total{route,outcome,client}` and
  `lullaby_sign_ins_total{route,client}` (`site/content/docs/operations/telemetry.mdx`). Labels are the route pattern, the outcome
  or error code, and a registered client id or a bucket; never a person, an address or a URL. On by default;
  `[telemetry] sign_in_counters = false` (or `TELEMETRY_SIGN_IN_COUNTERS=false`) turns them off.
- The contract registry (`contracts/`, `docs/designs/flows-and-contracts.md` §4): committed lists of what Lullaby
  promises (error codes, authorize parameters, hook events, the custom CSS parts, states, variants and page ids,
  design tokens, metrics, hosted pages, `@lullaby/auth-client`'s exports, the `X-Lullaby-*` and webhook headers, token
  claims, discovery fields and scopes, and a JSON Schema of each webhook event's delivery body), each generated from its source and
  checked by `contracts_tests`, `npm run check:contracts` and the auth-client build. A removal needs an entry in
  `contracts/deprecations.toml`. Pull requests compare the three OpenAPI documents with their base (`oasdiff`).
  `site/content/docs/reference/errors.mdx` is generated from the error-code list, and a test fails when a hosted or account
  code has no text in a catalogue.
- The compatibility promise (`site/content/docs/reference/compatibility.mdx`): what is public, what a patch, minor or major release
  may change, the lifecycle of a deprecation (90 days and a major release from 1.0) and the behaviour-switch rule. A test
  fails when a file in `contracts/` has no section there. `site/content/docs/getting-started/upgrading.mdx` says how to read the
  changelog's Breaking, Behaviour and Deprecated sections and lists this release's upgrade notes.
- The hosted pages' flow definitions (`web/src/flows`) and a generated reference of them
  (`site/content/docs/reference/flows.mdx`); the sign-in frame carries `data-lx-page` and `data-lx-step`.
- A browser test suite (`web/e2e`, Playwright against a real server, with a stub identity provider) that runs the
  sign-in, sign-up, MFA, magic-link, SSO, invitation, recovery, consent, terms and device journeys, one test per row of
  the authorize parameters, and accessibility checks; it runs on pull requests (`browser-pr`), on every browser on main
  (`e2e-full`), and a release tag builds only when it passed. `scripts/lib/server.sh` starts the server for it and for
  `scripts/smoke.sh`.
- Settings for testing only: `[security] mfa_challenge_ttl_secs` (default 300, the lifetime of a second-factor
  challenge) and `[test_mode] allow_loopback_http_issuer` (`TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER`, default off; a stub
  identity provider on `http://127.0.0.1` is accepted for an organization's SSO; boot refuses it on a production
  deployment).
- Custom CSS can scope a part to one hosted page with `[data-lx-page="<id>"] [data-lx-part="…"]`; a page id alone,
  or an unknown one, is refused.
- `login_hint` and `screen_hint` on `/authorize` and PAR (`site/content/docs/api/oauth.mdx`). `login_hint` (up to 320
  characters) pre-fills the hosted sign-in, which removes it from its address and from every copy it parks;
  `/universal-login` and `/magic/*` send `Referrer-Policy: no-referrer`. `screen_hint=sign-up` opens the page as
  sign-up when the app allows it. PAR now also carries `prompt`, `organization` and `ui_locales`.
- Test mode for phone numbers: `[test_mode] identifiers` (`TEST_MODE_IDENTIFIERS`) also takes E.164 patterns with an
  optional trailing `*` (`+9100000000*`), matched on the number as the SMS sign-in stores it. A matching number gets
  `TEST_MODE_CODE` as its sign-in and sign-up SMS code on `/otp/send`, `/otp/verify` and the older `/phone/otp/*`; no
  SMS is sent and no provider (Message Central, the webhook) is asked to send or check it, so it works with SMS off.
  Each use is audited as `TestMode.CodeUsed` with `channel: "sms"`. Production still refuses test mode.
- Design system, phase 1 (`docs/designs/design-system.md`): the web's tokens in three layers, generated from one table
  (`web/scripts/gen-tokens.mjs`): 12-step accent, grey and status scales (`--lx-accent-1…12` …), the semantic tokens
  components read (`--lx-bg`, `--lx-fg`, `--lx-solid`, `--lx-danger-fg` …), a type scale (`text-caption` …
  `text-display`), space, radius (`rounded-1…6`, one radius factor), elevation (`shadow-raised`, `shadow-popover`,
  `shadow-dialog`) and motion tokens. `npm run check:design` (also in the image build) fails on raw sizes, radii,
  shadows, hex colours, palette classes, undefined variables and the old token names in Lullaby's own code.
  `node scripts/shots.mjs --visual --check` compares 24 screens in light and dark, at 1280 and 390 wide, with their
  baselines and runs axe on each.
- Design system, phase 2: one component per job. `ErrorMessage` (block or inline, linked to its field by
  `aria-describedby`, an alert only when it follows an action) replaces `ErrorNote`, `Feedback`, `FormError`,
  `LiveError` and bare error notices; `useConfirm` and every confirmation use `ConfirmDialog`; `Skeleton` with the
  `ListSkeleton` and `CardSkeleton` presets replaces `ListLoading` and the raw skeletons; `Button loading` replaces
  `BusyButton` and `Busy`; `Card` (raised or flush), `EmptyState`, `SegmentedControl` and the hosted `CardHeader`
  replace `SoftCard`, `SoftEmpty`, `SegmentedPill`, the one-off empty lines and the hand-copied headings. Console page
  titles use the `title` step (22px).
- Design system, phase 3: the brand contract. Each brand layer's 12-step accent and grey scales (light and dark,
  with alpha twins) are generated in OKLCH on the server when it is saved and kept with the layer (migration
  `007_brand_scales.sql`); the resolved brand carries them (`scales`), and the button colour is accent step 9 with
  the label (white or dark) that reaches 4.5:1, step 9 moved when neither does. New inputs `gray_tint`, `density`,
  `elevation` and `motion`. Saving refuses colours under the contrast gate (links 4.5:1 on the page and the card,
  focus rings 3:1) with `contrast_too_low`, the measured ratio and the nearest page colour that passes.
  `POST /admin/branding/preview` and `POST /admin/clients/:id/branding/preview` resolve a brand without saving it.
  Custom CSS is served inside `@layer lullaby-tenant` and checked against the public part names
  (`[data-lx-part]`, `[data-lx-state]`, `[data-lx-variant]`) and a deny list that keeps the security text and legal
  links visible: today's CSS is accepted with warnings (`css_warnings`, each with its replacement part) under
  contract version 1; a brand saved with CSS that passes moves to version 2, which refuses the rest.
- Design system, phase 4: emails and the server-rendered pages. Every email uses the brand's email-safe subset: its
  accent step 9 and label for buttons and step 11 for links, light and dark (a `prefers-color-scheme: dark` block),
  its font stack, and corners at radius step 3 times its radius factor, capped at 12px; one 600px layout, sentence-case
  buttons, a plain-text part for every message and a footer at 4.5:1. `#0071E3`, `#666` and `#999` are gone.
- `GET /signed-out`, the hosted "Signed out" page (on the sign-in frame, translated).
- Design system, phase 5: the system written down. `site/content/docs/design/` (principles, surfaces, colour, type, space and
  radius, elevation and motion, components, patterns, content, the branding contract with its part names, emails,
  accessibility, governance); `site/content/docs/operations/branding.mdx` is the operator's how-to. The agent skill
  `.claude/skills/auth-ui/SKILL.md` is generated from those pages (`scripts/gen-agent-skill.mjs`; `check:design`
  fails when it is stale) and the outdated `.cursor` copy is gone. The console stays in Lullaby's own colours and
  shows the operator's wordmark. A `message` part names the brand's line above the card.
- Branding per organization: an organization's logo, icon, colours, message, help link and name go over the app's and
  the deployment's on its sign-ins (`organization` on `/authorize` and the hosted pages, invitations, its SSO). Edited
  in the console (`/admin/organizations/:id/branding`, step-up) and by the organization's admins with
  `org:settings:write` (`/organizations/:id/branding`). `GET /branding` takes `organization`.

- Passwordless sign-up per client (`passwordless_sign_up`): an email code creates the account; `/email/otp/send`
  answers an unknown address as a known one, `/email/otp/verify` takes `name` and answers `is_new_user: true`,
  `/identify` answers `passwordless_sign_up: true`; the hosted page sends the code and asks for the name.
- Test mode (`[test_mode]`, non-production only): fixed email codes for matching addresses, no email, audited.
- OpenID Connect RP-Initiated Logout: `GET /oauth/end-session`, per-client `post_logout_redirect_uris`,
  `end_session_endpoint` in discovery; ID tokens carry `sid`.
- Migration `005_client_sign_up_and_logout.sql`.
- Languages: the hosted sign-in pages and the sign-in emails (code, link) in English and Hindi; `ui_locales`
  (forwarded by `/authorize`), a language picker, `Accept-Language`, then `[branding] default_locale` /
  `DEFAULT_LOCALE`. The console edits words per language; a page uses only its own language's words.
- Okta and Microsoft Entra ID setup guides for SAML and OIDC (`site/content/docs/enterprise/sso-okta-entra.mdx`). SAML reads an
  attribute's well-known names when the mapped one is absent (Entra's claim URIs, the eduPerson/X.500 OIDs, the plain
  names); an SSO identity's `raw_attributes.groups_overage` says when Entra sent a Graph link instead of the groups.

## 0.1.0 (27 November 2026)

The first version under the name Lullaby, extracted from a company's in-house identity service and made
product-neutral. Not yet published as a release (no tag, no image): this entry records what exists.

### Sign-in and accounts

- Email and password, email codes, magic links, SMS codes, phone and password, passkeys (WebAuthn), Google and Apple
  ID tokens (off unless configured), upstream OpenID Connect providers, LDAP / Active Directory.
- Authenticator apps (TOTP), passkeys and backup codes as second factors; MFA policies, adaptive MFA, step-up proofs
  for sensitive actions, account recovery with holds, trusted devices, breached-password checks.
- Account pages: profile, security, sessions, devices, connected apps, data export, account deletion with an erasure
  proof, account merge, recovery contacts.

### OAuth 2.0 and OpenID Connect

- Authorization code with PKCE, refresh-token rotation with replay detection, client credentials, device
  authorization (RFC 8628), pushed authorization requests (RFC 9126), dynamic client registration (RFC 7591),
  introspection (RFC 7662), revocation (RFC 7009), discovery and JWKS, RS256 signing-key rotation from the console.
- Per-client settings: session class, refresh rotation, session cap, token lifetimes, JWT templates (custom claims),
  branding. Clients can be declared in `config.toml` (`[[clients]]`); none is built in.
- Redirect URIs checked at registration against OAuth 2.1, RFC 8252 and RFC 7591 (https for web apps; loopback and
  reversed-domain private-use schemes for native and public apps; no fragments, wildcards or dangerous schemes), and
  matched exactly at the authorization endpoint except a native app's loopback port.

### Organizations and enterprise

- Organizations with departments and teams, invitations, a role template and custom roles, verified domains,
  per-organization SAML 2.0 and OIDC single sign-on with single logout, SCIM 2.0 directory sync, self-serve setup
  links, organization API keys and machine apps, organization webhooks.

### Operations

- Admin console with four team roles, MFA for administrators, step-up before destructive actions, a hash-chained audit
  log with export, management keys (`lsa_...`) for scripts and infrastructure as code (scoped, expiring, audited), webhooks (Standard Webhooks), an events API, log streams, an optional OpenFGA mirror, rate limits,
  captcha, credential-stuffing detection, security alerts, `lullaby grant-owner`.
- Email (SMTP, Resend, signed webhook) and SMS (Twilio, signed webhook, Message Central) providers chosen in config or
  the console and sealed at rest; branding of every hosted page and email per deployment and per app, with a live
  preview.
- Privacy: consent notices and records, data-subject rights requests, retention schedules, inactive-account erasure
  (off by default), an incident register.

### Distribution

- `GET /version` and the version in `GET /health/detailed`; OCI labels on the image; a release workflow that builds a
  multi-arch image (amd64, arm64) and pushes it to `ghcr.io/vanitascaesar1/lullaby` on a `v*` tag.

### Database

- `001_baseline.sql` (the whole schema), `002_messaging_providers.sql`, `003_branding.sql`,
  `004_management_keys.sql`.
