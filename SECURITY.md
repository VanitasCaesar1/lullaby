# Security policy

Lullaby signs people in to other people's apps, so a flaw in it is a flaw in every app that trusts it. Thank you for
reporting one privately.

## Reporting a vulnerability

Report it privately on GitHub: [open a private vulnerability report](https://github.com/VanitasCaesar1/lullaby/security/advisories/new).
Please do not open a public issue, discussion or pull request for it.

Include what you can of:

- what an attacker can do, and what they need first (an account, a client, network position);
- the version (`GET /version`) or commit, and the relevant configuration with secrets removed;
- steps or a proof of concept, against your own deployment.

You will get an answer within 5 working days. We agree a disclosure date with you, fix the problem, publish an advisory
on the repository and credit you unless you ask us not to.

## How we handle a report

- We confirm the problem and rate it with CVSS 4.0.
- We aim to release a fix within 7 days for a critical problem, 30 days for a high one and 90 days for the rest. If a
  fix takes longer, we tell you why and agree a new date.
- We publish a GitHub security advisory with the affected and fixed versions, and request a CVE through it for a
  problem rated medium or higher.
- We disclose no later than 90 days after your report, sooner once a fix is out, unless we agree otherwise with you.

## Vulnerable dependencies

The same clock applies when the problem is in a library or image we ship rather than in our own code.

- **Finding them.** Dependabot security alerts and updates cover the Rust crates, the npm packages, the GitHub Actions
  and the container images. `cargo audit` runs on every pull request and push, and a known advisory fails the build.
  Each release publishes an SPDX SBOM of its image, attested to it, so a deployment can check its own copy.
- **Fixing them.** We rate the advisory for how Lullaby uses the library, then take the fixed version within 7 days
  for a critical problem, 30 days for a high one and 90 days for the rest.
- **When there is no fix to take.** Some advisories sit in a library we reach only through another one that hasn't
  moved yet. We record each one, in `.cargo/audit.toml` for a Rust crate and in the Dependabot alert's dismissal note
  otherwise: why it doesn't reach a secret or a request in the way the advisory describes, what we did to narrow it,
  and the condition for dropping the waiver. We re-read the waivers
  before every release and drop each one as soon as its condition is met. An advisory we can't argue away that way is
  fixed by patching, replacing or removing the library.
- **Keeping up generally.** Dependabot opens update pull requests weekly. Minor and patch updates are reviewed and merged
  within 30 days; a major update within 90 days, or closed with the reason we're staying behind.

## Safe harbour

We will not take legal action against research done in good faith under this policy: tested against your own
deployment, reported privately, with no data accessed beyond what shows the problem, and no harm to anyone's service.

## Scope

In scope: the `lullaby` server and its hosted sign-in, account and console pages, the database migrations,
`@lullaby/auth-client`, the `Dockerfile` and the example stack in `deploy/`.

Examples of what we want to hear about: signing in as someone else, bypassing a second factor or step-up, token or
session forgery, redirect URI or `state` handling that leaks a code, SAML signature or replay problems, cross-tenant
access between organizations, SCIM or management API access beyond a key's scopes, secrets readable at rest, and
injection of any kind.

Out of scope: problems that need a deployment's operator to configure it against the documented checks (the server
refuses to start on a public interface with an unsafe configuration), denial of service by volume, missing security
headers with no shown impact, and reports from automated scanners without a working case.

Test only against a deployment you run. Never against someone else's.

## Supported versions

Before 1.0, only the latest release receives security fixes; until the first release is tagged, that is `main`. From 1.0, the latest minor release of the current major
version does, and the changelog's Behaviour section carries an advisory for each fix.
