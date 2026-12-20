import Image from 'next/image'
import Link from 'next/link'
import type { ReactNode } from 'react'
import brandLight from '@/assets/screens/acme-signin-light@2x.png'
import consoleList from '@/assets/screens/console-users-light@2x.png'
import signInCode from '@/assets/screens/signin-code-phone-dark@2x.png'
import { Wordmark } from '@/components/logo'
import { NightSky } from '@/components/sky/night-sky'
import { navGroups } from '@/lib/nav-groups'
import { repoFacts } from '@/lib/repo-facts'
import { source } from '@/lib/source'
import { repositoryUrl, withBase } from '@/lib/site'
import { CodeListing } from './code'
import { FooterMoon } from './footer-moon'
import { FooterWord } from './footer-word'
import { HalftoneMoon } from './halftone-moon'
import { ArrowIcon, GitHubIcon } from './icons'
import styles from './landing.module.css'
import { NavGround } from './nav-ground'
import { DocsMenu, MobileMenu, SearchButton } from './nav-menu'
import { NavMoon } from './nav-moon'

const blob = `${repositoryUrl}/blob/main`
const quickStart = '/docs/getting-started/quick-start'

export const headline = 'Put auth to bed.'
export const lede =
  'The sign-in service you host yourself. Passkeys, single sign-on, SCIM and OpenID Connect, from one Rust binary and your own Postgres.'
/** The short form, for social images. */
export const tagline = 'Self-hosted sign-in: passkeys, SSO, SCIM and OpenID Connect in one Rust binary.'

export function LandingPage() {
  return (
    <div className={`lx-night ${styles.page}`}>
      <a className={styles.skip} href="#content">
        Skip to content
      </a>
      <NavGround />
      <SiteNav />
      <main id="content">
        <Hero />
        <div className={styles.below}>
          <HowItWorks />
          <Features />
          <Screens />
          <Proof />
          <Connect />
          <Status />
        </div>
        <Closing />
      </main>
      <Footer />
    </div>
  )
}

function SiteNav() {
  const groups = navGroups(source.pageTree.children)
  return (
    <header className={styles.nav} id="site-nav">
      <div className={`${styles.col} ${styles.navInner}`}>
        <span className={styles.brandRow}>
          <Link href="/" className={styles.brand} aria-label="Lullaby home">
            <Wordmark />
          </Link>
          <NavMoon />
        </span>
        <nav aria-label="Main" className={styles.navLinks}>
          <DocsMenu groups={groups} />
          <a href={`${blob}/ROADMAP.md`} className={styles.roadmap}>
            Roadmap
          </a>
          <SearchButton />
          <a href={repositoryUrl} className={styles.navGithub} aria-label="Lullaby on GitHub">
            <GitHubIcon />
            <span className={styles.navGithubText}>GitHub</span>
          </a>
          {/* Last in the row, as the primary action. Both stay in the DOM in one grid cell: the text link over the hero, the cream pill once the nav has a ground. */}
          <span className={styles.quickSlot}>
            <Link href={quickStart} className={styles.quickText}>
              Quick start
            </Link>
            <Link href={quickStart} className={`${styles.btn} ${styles.btnCream} ${styles.navCta}`}>
              Quick start
            </Link>
          </span>
          <MobileMenu
            groups={groups}
            roadmapHref={`${blob}/ROADMAP.md`}
            repositoryHref={repositoryUrl}
            quickStartHref={quickStart}
          />
        </nav>
      </div>
    </header>
  )
}

function Hero() {
  return (
    <section className={styles.hero} aria-labelledby="hero-title">
      <NightSky variant="hero" />
      <div className={`${styles.col} ${styles.heroInner}`}>
        <div className={styles.heroCopy} data-sky-calm>
          <h1 id="hero-title" className={styles.h1}>
            Put auth <em>to bed.</em>
          </h1>
          <p className={styles.heroLede}>{lede}</p>
          <div className={styles.actions}>
            <Link className={`${styles.btn} ${styles.btnCream}`} href={quickStart}>
              Quick start
              <ArrowIcon />
            </Link>
            <a className={`${styles.btn} ${styles.btnGhost}`} href={repositoryUrl}>
              <GitHubIcon />
              Read the source
            </a>
          </div>
        </div>
      </div>
    </section>
  )
}

/** One section: a rule across the column, then whatever head pattern and content it brings. */
function Section({ id, children }: { id: string; children: ReactNode }) {
  return (
    <section className={styles.section} id={id} aria-labelledby={`${id}-title`}>
      <div className={styles.col}>
        <div className={styles.rule} aria-hidden />
        {children}
      </div>
    </section>
  )
}

/** A section's title in columns 1 to 7 and its opening line in 8 to 12, set on a shared baseline. */
function SectionHead({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <div className={styles.headRow}>
      <h2 id={`${id}-title`} className={styles.h2}>
        {title}
      </h2>
      <div className={styles.headSide}>
        <p className={styles.lede}>{children}</p>
      </div>
    </div>
  )
}

/** A section's title, opening line and links, held in the left column while its content scrolls past. */
function SectionAside({
  id,
  title,
  children,
  links,
}: {
  id: string
  title: string
  children: ReactNode
  links?: ReactNode
}) {
  return (
    <div className={styles.aside}>
      <h2 id={`${id}-title`} className={styles.h2}>
        {title}
      </h2>
      <p className={styles.lede}>{children}</p>
      {links && <ul className={styles.links}>{links}</ul>}
    </div>
  )
}

function MoreLink({ href, children }: { href: string; children: ReactNode }) {
  const inner = (
    <>
      {children}
      <ArrowIcon />
    </>
  )
  return <li>{href.startsWith('/') ? <Link href={href}>{inner}</Link> : <a href={href}>{inner}</a>}</li>
}

/**
 * An HTTP line or two, coloured as the code below is: the method or status in the moon's gold, the path in cream,
 * parameters in lavender and what comes back after a `#` comment, dimmed.
 */
function Wire({ text, label }: { text: string; label: string }) {
  let afterComment = false
  return (
    <pre className={styles.wire} role="region" aria-label={label} tabIndex={0}>
      {text.split('\n').map((line) => {
        const indent = line.match(/^\s*/)?.[0] ?? ''
        const rest = line.slice(indent.length)
        let body: ReactNode
        if (rest.startsWith('#')) {
          afterComment = true
          body = <span className={styles.wireBack}>{rest}</span>
        } else if (afterComment) body = <span className={styles.wireBack}>{rest}</span>
        else if (/^[?&]|^[a-z_]+=/.test(rest)) body = <span className={styles.wireParam}>{rest}</span>
        else {
          const [head = '', ...tail] = rest.split(' ')
          body = (
            <>
              <span className={styles.wireVerb}>{head}</span>
              {tail.length > 0 && <span className={styles.wirePath}> {tail.join(' ')}</span>}
            </>
          )
        }
        return (
          <span key={line} className={styles.wireLine}>
            {indent}
            {body}
          </span>
        )
      })}
    </pre>
  )
}

function HowItWorks() {
  const legs = [
    {
      lit: 0.22,
      title: 'Your app sends people to Lullaby',
      detail:
        'A web app with a backend, a single-page app and a native app all start the same way: an authorization request with PKCE.',
      label: 'The authorization request',
      wire: 'GET /authorize\n  ?client_id=my-web\n  &code_challenge=…',
    },
    {
      lit: 0.55,
      title: 'Lullaby signs them in',
      detail:
        "With a password, an email or SMS code, a magic link, a passkey, Google, Apple or their company's single sign-on, and a second factor when your policy asks for one.",
      label: 'The redirect back',
      wire: '302 Found\nLocation: /callback\n  ?code=…&state=…',
    },
    {
      lit: 1,
      title: 'Your app gets standard tokens',
      detail:
        'It exchanges the code for an ID token, an access token and a refresh token, and checks them with any OpenID Connect library.',
      label: 'The token exchange',
      wire: 'POST /token\n  grant_type=authorization_code\n# 200 OK\n  id_token, access_token,\n  refresh_token',
    },
  ]
  return (
    <Section id="how-it-works">
      <div className={styles.split}>
        <SectionAside
          id="how-it-works"
          title="One redirect out, standard tokens back"
          links={<MoreLink href="/docs/concepts/authentication">How sign-in works</MoreLink>}
        >
          Your apps never see a password. They speak OAuth 2.0 and OpenID Connect, so the library you already use
          works, and Lullaby keeps the accounts, credentials, sessions and audit trail.
        </SectionAside>
        <ol className={styles.trip}>
          {legs.map((leg) => (
            <li key={leg.title} className={styles.leg}>
              <span className={styles.moonMark}>
                <HalftoneMoon lit={leg.lit} />
              </span>
              <div className={styles.legText}>
                <h3 className={styles.h3}>{leg.title}</h3>
                <p>{leg.detail}</p>
              </div>
              <Wire text={leg.wire} label={leg.label} />
            </li>
          ))}
        </ol>
      </div>
    </Section>
  )
}

const features = [
  {
    title: 'Sign-in methods',
    href: '/docs/concepts/sign-in-methods',
    items: [
      'Email and password',
      'Email and SMS codes',
      'Magic links',
      'Passkeys',
      'Google and Apple',
      'LDAP and Active Directory',
      'Account recovery',
      'Trusted devices',
    ],
  },
  {
    title: 'Second factors and step-up',
    href: '/docs/concepts/2fa',
    items: [
      'Authenticator apps',
      'Passkeys as a second factor',
      'Backup codes',
      'MFA policies',
      'Adaptive MFA for a new country or device',
      'A fresh proof before sensitive actions',
    ],
  },
  {
    title: 'OAuth 2.0 and OpenID Connect',
    href: '/docs/concepts/oauth2',
    items: [
      'Authorization code with PKCE',
      'Refresh token rotation',
      'Client credentials',
      'Device flow',
      'Pushed authorization requests',
      'Dynamic client registration',
      'Introspection and revocation',
      'Discovery and JWKS',
    ],
  },
  {
    title: 'Organizations and single sign-on',
    href: '/docs/enterprise/sso',
    items: [
      'Organizations, teams and roles',
      'Verified domains',
      'SAML 2.0 per organization',
      'OIDC per organization',
      'SCIM 2.0 sync',
      "Setup links for a customer's IT team",
    ],
  },
  {
    title: 'For your services',
    href: '/docs/clients/machine-clients',
    items: [
      'Machine clients with scoped APIs',
      'API keys',
      'JWT templates',
      'Signed webhooks',
      'An events API',
      'Log streams to Datadog, Splunk or HTTPS',
      'A typed TypeScript client',
    ],
  },
  {
    title: 'Operations and privacy',
    href: '/docs/operations/admin-console',
    items: [
      'Admin console with team roles',
      'Hash-chained audit log',
      'Rate limits',
      'Captcha',
      'Breached-password checks',
      'Data export',
      'Account deletion with an erasure proof',
    ],
  },
] as const

function Features() {
  return (
    <Section id="features">
      <SectionHead id="features" title="What Lullaby includes">
        Each part is configuration, not code: you set names, sign-in methods, message providers, clients and retention
        periods in <code className={styles.inline}>config.toml</code> or the console.
      </SectionHead>
      <ul className={styles.spec}>
        {features.map((feature) => (
          <li key={feature.title}>
            <Link className={styles.specRow} href={feature.href}>
              <h3 className={styles.specName}>{feature.title}</h3>
              <ul className={styles.specItems}>
                {feature.items.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <ArrowIcon />
            </Link>
          </li>
        ))}
      </ul>
    </Section>
  )
}

function Screens() {
  return (
    <Section id="screens">
      <SectionHead id="screens" title="Your brand on every page, a console for your team">
        The sign-in, sign-up, code, consent and recovery pages and the emails carry your name, logo, colours, typeface
        and words, for the whole deployment or per app. Custom CSS targets named parts that are part of the public
        contract.
      </SectionHead>
      <div className={styles.stage}>
        <figure className={`${styles.shot} ${styles.shotConsole}`}>
          <div className={`${styles.frame} ${styles.frameLight}`}>
            <Image
              src={consoleList}
              alt="The admin console's user list in the light theme: a sidebar of sections, a search box and filters, and a table of nine users with their role, status and last sign-in"
              placeholder="blur"
              sizes="(min-width: 1100px) 900px, 100vw"
            />
          </div>
          <figcaption>
            <strong>The admin console.</strong> Users, organizations, applications, audit logs, webhooks and signing
            keys, with roles for your own team and a second factor before anything destructive.
          </figcaption>
        </figure>
        <figure className={`${styles.shot} ${styles.shotPhone}`}>
          <div className={`${styles.frame} ${styles.framePhone}`}>
            <Image
              src={signInCode}
              alt="The code step of the hosted sign-in page on a phone, in dark mode: a welcome back heading, a field for the six-digit code sent by SMS and a verify button"
              placeholder="blur"
              sizes="(min-width: 1100px) 290px, (min-width: 640px) 300px, 260px"
            />
          </div>
          <figcaption>
            <strong>The same page on a phone.</strong> Codes arrive by email or SMS, and the field takes the
            one-time-code autofill.
          </figcaption>
        </figure>
        <figure className={`${styles.shot} ${styles.shotSignIn}`}>
          <div className={`${styles.frame} ${styles.frameLight}`}>
            <Image
              src={brandLight}
              alt="A hosted sign-in page branded for Acme in the light theme: the Acme logo and tagline over a green landscape, and a sign-in card asking for a phone number or email address"
              placeholder="blur"
              sizes="(min-width: 1100px) 1000px, (min-width: 640px) 66vw, 100vw"
            />
          </div>
          <figcaption>
            <strong>A branded sign-in page.</strong> Light and dark, set from a brand colour that Lullaby checks for
            contrast.
          </figcaption>
        </figure>
      </div>
    </Section>
  )
}

const numberFormat = new Intl.NumberFormat('en')

function Proof() {
  const facts = repoFacts()
  const items = [
    {
      figure: numberFormat.format(facts.rustTests),
      title: 'Rust tests.',
      detail:
        'They run in process and against a real PostgreSQL and Redis, and a smoke test drives the built server end to end.',
    },
    {
      figure: numberFormat.format(facts.errorCodes),
      title: 'Error codes.',
      detail: (
        <>
          Each has one status and one meaning. Every public name, from claims to webhook events, is listed in{' '}
          <code className={styles.inline}>contracts/</code> and checked in CI.
        </>
      ),
    },
    {
      figure: numberFormat.format(facts.browserSuites),
      title: 'Browser suites.',
      detail:
        'A real browser signs in through every hosted flow against a real server, with an automated WCAG 2.2 AA check.',
    },
  ]
  return (
    <Section id="proof">
      <SectionHead id="proof" title="How it is tested">
        The tests, the browser suite and the list of public names are all in the repository, and CI runs them on every
        change. The server also refuses to start on a public interface with an unsafe configuration.
      </SectionHead>
      <div className={styles.proof}>
        {items.map((item) => (
          <div key={item.title} className={styles.fact}>
            <p className={styles.numeral} aria-hidden>
              {item.figure}
            </p>
            <p className={styles.factText}>
              <span className={styles.srOnly}>{item.figure} </span>
              <strong>{item.title}</strong> {item.detail}
            </p>
          </div>
        ))}
      </div>
      {facts.counted && <p className={styles.footnote}>Counted from the repository when this page was built.</p>}
    </Section>
  )
}

const runCommands = `git clone \\
https://github.com/VanitasCaesar1/lullaby
cd lullaby
cp .env.example .env
# Set POSTGRES_PASSWORD in .env.
docker compose \\
-f deploy/docker-compose.yml \\
--env-file .env up --build`

const clientConfig = `[[clients]]
id = "my-web"
name = "My web app"
type = "confidential"
secret_env = "MY_WEB_CLIENT_SECRET"
redirect_uris = ["https://app.example.com/callback"]
scopes = ["openid", "profile", "email", "offline_access"]`

const appCode = `import * as oidc from 'openid-client'

// Any OpenID Connect library works: Lullaby publishes discovery and a JWKS.
const config = await oidc.discovery(
  new URL('https://id.example.com'),
  'my-web',
  process.env.MY_WEB_CLIENT_SECRET,
)

const verifier = oidc.randomPKCECodeVerifier()
const signIn = oidc.buildAuthorizationUrl(config, {
  redirect_uri: 'https://app.example.com/callback',
  scope: 'openid profile email offline_access',
  code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
  code_challenge_method: 'S256',
})`

function Connect() {
  return (
    <Section id="connect">
      <div className={styles.split}>
        <SectionAside
          id="connect"
          title="Run it and connect an app"
          links={
            <>
              <MoreLink href={quickStart}>Quick start</MoreLink>
              <MoreLink href="/docs/guides/web-apps">Connecting a web app</MoreLink>
              <MoreLink href="/docs/guides/mobile">Mobile apps</MoreLink>
            </>
          }
        >
          Docker Compose starts Lullaby with PostgreSQL and Redis, and sign-in codes appear in the server log. Declare
          your app as a client, then point your OpenID Connect library at it.
        </SectionAside>
        <CodeListing
          label="Running Lullaby and connecting an app"
          files={[
            { name: 'Terminal', lang: 'bash', code: runCommands, shell: true },
            { name: 'config.toml', lang: 'toml', code: clientConfig },
            { name: 'app.ts', lang: 'ts', code: appCode },
          ]}
        />
      </div>
    </Section>
  )
}

function Status() {
  const done = [
    'Already signs people in to a production app.',
    'Every feature above is built and covered by tests.',
    'One error shape, a list of public names, and a written compatibility promise.',
    'A Dockerfile and an example Docker Compose stack.',
  ]
  const open = [
    'A 1.0 release and a published image. Until then, build from the repository.',
    'An outside security review.',
    'Testing against live Microsoft Entra ID and Okta tenants, and SAML single logout.',
    'Wire formats may still change before 1.0; each change is in the changelog.',
  ]
  return (
    <Section id="status">
      <SectionHead
        id="status"
        title="What is done and what is left"
      >
        Lullaby is pre-1.0. The roadmap lists everything left before 1.0.
      </SectionHead>
      <div className={styles.ledgers}>
        <div>
          <h3 className={styles.h3}>Done</h3>
          <ul className={`${styles.ledger} ${styles.ledgerDone}`} aria-label="Done">
            {done.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className={styles.h3}>Before 1.0</h3>
          <ul className={styles.ledger} aria-label="Not done yet">
            {open.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      </div>
      <ul className={`${styles.links} ${styles.linksRow}`}>
        <MoreLink href={`${blob}/ROADMAP.md`}>Roadmap</MoreLink>
        <MoreLink href={`${blob}/CHANGELOG.md`}>Changelog</MoreLink>
        <MoreLink href={`${repositoryUrl}/security`}>Report a vulnerability</MoreLink>
      </ul>
    </Section>
  )
}

function Closing() {
  return (
    <section className={styles.closing} aria-labelledby="closing-title">
      <NightSky variant="closing" />
      <div className={`${styles.col} ${styles.closingInner}`}>
        <div className={styles.closingCopy} data-sky-calm>
          <h2 id="closing-title" className={styles.closingTitle}>
            Goodnight, auth.
          </h2>
          <p>Clone it, start it with Docker Compose, connect your first app. The quick start walks through all three.</p>
          <div className={styles.actions}>
            <Link className={`${styles.btn} ${styles.btnCream}`} href={quickStart}>
              Quick start
              <ArrowIcon />
            </Link>
            <Link className={`${styles.btn} ${styles.btnGhost}`} href="/docs">
              Browse the docs
            </Link>
          </div>
        </div>
      </div>
    </section>
  )
}

function Footer() {
  const groups = [
    {
      title: 'Docs',
      links: [
        ['Quick start', quickStart],
        ['Configuration', '/docs/getting-started/configuration'],
        ['API reference', '/docs/api/openapi'],
        ['Design system', '/docs/design'],
      ],
    },
    {
      title: 'Project',
      links: [
        ['GitHub', repositoryUrl],
        ['Roadmap', `${blob}/ROADMAP.md`],
        ['Changelog', `${blob}/CHANGELOG.md`],
        ['Contributing', '/docs/contributing/development'],
      ],
    },
    {
      title: 'Trust',
      links: [
        ['Security', '/docs/reference/security'],
        ['Compatibility promise', '/docs/reference/compatibility'],
        ['Error codes', '/docs/reference/errors'],
        ['llms.txt', withBase('/llms.txt')],
      ],
    },
  ] as const
  return (
    <footer className={styles.footer}>
      <div className={styles.col}>
        <div className={styles.footGrid}>
          <div className={styles.footBrand}>
            <Wordmark className={styles.footMark} />
            <p>The sign-in service you host yourself.</p>
          </div>
          <nav aria-label="Footer" className={styles.footNav}>
            {groups.map((group) => (
              <div key={group.title}>
                <h3>{group.title}</h3>
                <ul>
                  {group.links.map(([label, href]) => (
                    <li key={label}>
                      {href.startsWith('/docs') ? (
                        <Link href={href} prefetch={false}>
                          {label}
                        </Link>
                      ) : (
                        <a href={href}>{label}</a>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>
        </div>
        <div className={styles.footBase}>
          <p>
            Open source under{' '}
            <a href={`${blob}/LICENSE`} className={styles.nowrap}>
              Apache-2.0.
            </a>
          </p>
          <FooterMoon />
        </div>
      </div>
      <FooterWord />
    </footer>
  )
}
