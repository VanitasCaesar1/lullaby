use serde::Deserialize;
use std::path::{Path, PathBuf};

use crate::conditional_access::ConditionalAccessPolicy;
use crate::email::EmailConfig;
use crate::password_policy::PasswordPolicy;
use crate::sms::SmsConfig;

// Re-export LdapConfig from lullaby-core so Config can embed it without a circular dep.
// We define a mirror here to avoid pulling lullaby-core into lullaby-common.
pub use self::ldap_config::{LdapConfig as LdapConfigEmbed, LdapPoolConfig, LdapTlsConfig};

mod ldap_config {
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;

    #[derive(Debug, Clone, Deserialize, Serialize)]
    pub struct LdapConfig {
        #[serde(default)]
        pub enabled: bool,
        #[serde(default)]
        pub url: String,
        #[serde(default)]
        pub base_dn: String,
        #[serde(default)]
        pub bind_dn: String,
        #[serde(default)]
        pub bind_password: String,
        #[serde(default)]
        pub user_search_base: String,
        #[serde(default = "default_user_filter")]
        pub user_search_filter: String,
        #[serde(default = "default_attr_email")]
        pub attr_email: String,
        #[serde(default = "default_attr_display_name")]
        pub attr_display_name: String,
        #[serde(default = "default_attr_first_name")]
        pub attr_first_name: String,
        #[serde(default = "default_attr_last_name")]
        pub attr_last_name: String,
        #[serde(default = "default_attr_employee_id")]
        pub attr_employee_id: String,
        #[serde(default)]
        pub group_search_base: String,
        #[serde(default = "default_group_filter")]
        pub group_search_filter: String,
        #[serde(default = "default_attr_group_name")]
        pub attr_group_name: String,
        #[serde(default)]
        pub role_mappings: HashMap<String, String>,
        #[serde(default)]
        pub pool: LdapPoolConfig,
        #[serde(default)]
        pub tls: LdapTlsConfig,
    }

    #[derive(Debug, Clone, Deserialize, Serialize)]
    pub struct LdapPoolConfig {
        #[serde(default = "default_min_conn")]
        pub min_connections: u32,
        #[serde(default = "default_max_conn")]
        pub max_connections: u32,
        #[serde(default = "default_conn_timeout")]
        pub connection_timeout_secs: u64,
        #[serde(default = "default_idle_timeout")]
        pub idle_timeout_secs: u64,
    }

    impl Default for LdapPoolConfig {
        fn default() -> Self {
            Self {
                min_connections: 1,
                max_connections: 10,
                connection_timeout_secs: 5,
                idle_timeout_secs: 300,
            }
        }
    }

    #[derive(Debug, Clone, Deserialize, Serialize, Default)]
    pub struct LdapTlsConfig {
        #[serde(default)]
        pub danger_accept_invalid_certs: bool,
        #[serde(default)]
        pub ca_cert_path: String,
        /// Upgrade an `ldap://` connection with STARTTLS before the bind.
        #[serde(default)]
        pub starttls: bool,
        /// Allow `ldap://` with no TLS (unsafe: passwords travel in clear text).
        #[serde(default)]
        pub allow_plaintext: bool,
    }

    fn default_user_filter() -> String {
        "(|(sAMAccountName={login})(userPrincipalName={login}))".into()
    }
    fn default_attr_email() -> String {
        "mail".into()
    }
    fn default_attr_display_name() -> String {
        "displayName".into()
    }
    fn default_attr_first_name() -> String {
        "givenName".into()
    }
    fn default_attr_last_name() -> String {
        "sn".into()
    }
    fn default_attr_employee_id() -> String {
        "employeeID".into()
    }
    fn default_group_filter() -> String {
        "(member={user_dn})".into()
    }
    fn default_attr_group_name() -> String {
        "cn".into()
    }
    fn default_min_conn() -> u32 {
        1
    }
    fn default_max_conn() -> u32 {
        10
    }
    fn default_conn_timeout() -> u64 {
        5
    }
    fn default_idle_timeout() -> u64 {
        300
    }
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub jwt: JwtConfig,
    pub storage: StorageConfig,
    pub security: SecurityConfig,
    /// The product name people see (`[branding]`).
    #[serde(default)]
    pub branding: crate::branding::BrandingConfig,
    #[serde(default)]
    pub sms: SmsConfig,
    #[serde(default)]
    pub email: EmailConfig,
    #[serde(default)]
    pub password_policy: PasswordPolicy,
    #[serde(default)]
    pub conditional_access: ConditionalAccessPolicy,
    #[serde(default)]
    pub keys: KeyConfig,
    #[serde(default)]
    pub cors: CorsConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    /// The reporting clocks of the incident register (`[incidents]`).
    #[serde(default)]
    pub incidents: IncidentsConfig,
    #[serde(default)]
    pub ldap: Option<LdapConfigEmbed>,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub webauthn: WebauthnConfig,
    #[serde(default)]
    pub social: SocialConfig,
    /// OAuth clients registered at boot (`[[clients]]`; none by default). See
    /// [`crate::bootstrap_client`].
    #[serde(default)]
    pub clients: Vec<crate::bootstrap_client::BootstrapClient>,
    /// Step-up purposes the operator's apps add (`[step_up]`). See [`crate::step_up`].
    #[serde(default)]
    pub step_up: crate::step_up::StepUpConfig,
    /// The optional OpenFGA mirror (`[openfga]`; absent by default, and then nothing is
    /// mirrored). See [`crate::openfga`].
    #[serde(default)]
    pub openfga: Option<crate::openfga::OpenFgaConfig>,
    /// Organization domain verification (`[domain_verification]`).
    #[serde(default)]
    pub domain_verification: DomainVerificationConfig,
    /// Fixed email and SMS codes for test addresses and numbers on a non-production deployment
    /// (`[test_mode]`).
    /// See [`TestModeConfig`].
    #[serde(default)]
    pub test_mode: TestModeConfig,
    /// What the server counts about sign-ins (`[telemetry]`).
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// Which deployment this process is (`DEPLOYMENT_NAME`, `PEER_CONSOLE_URL`). Environment
    /// only; `config.toml` cannot set it.
    #[serde(skip)]
    pub deployment: DeploymentConfig,
}

/// What the server counts about sign-ins (`[telemetry]`, site/content/docs/operations/telemetry.mdx).
/// Counts stay in this deployment: they are read from `/metrics` and go nowhere else.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
pub struct TelemetryConfig {
    /// Count requests on the sign-in routes and completed sign-ins by route, outcome and client
    /// (`lullaby_auth_requests_total`, `lullaby_sign_ins_total`). On by default.
    /// Env: `TELEMETRY_SIGN_IN_COUNTERS`.
    #[serde(default = "default_true")]
    pub sign_in_counters: bool,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            sign_in_counters: true,
        }
    }
}

impl TelemetryConfig {
    /// Apply `TELEMETRY_SIGN_IN_COUNTERS` (unset or not a boolean leaves the file's value).
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        if let Some(v) = env_flag(env, "TELEMETRY_SIGN_IN_COUNTERS") {
            self.sign_in_counters = v;
        }
    }
}

/// Test mode (`[test_mode]`, site/content/docs/operations/test-mode.mdx): on a deployment that is not
/// production, an email address or a phone number matching one of `identifiers` gets `code` as its
/// email or SMS code for signing in and signing up, and no email or SMS is sent (no provider is asked
/// to send or check it). A step-up, re-auth or account-deletion code gets it too when the account
/// would sign in with that code alone, and so does the code to a phone being attached; merge,
/// recovery and password reset codes never do. Each use is audited (`TestMode.CodeUsed`).
/// Boot refuses it on the production deployment.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TestModeConfig {
    /// Email globs, `*` matching any run of characters (`*+test@example.com`), case-insensitive;
    /// and phone patterns in E.164 with an optional trailing `*` (`+9100000000*`), matched against
    /// the number as the SMS sign-in stores it (`+` and digits). Env: `TEST_MODE_IDENTIFIERS`
    /// (comma-separated).
    #[serde(default)]
    pub identifiers: Vec<String>,
    /// The fixed code, six digits. Env: `TEST_MODE_CODE`.
    #[serde(default)]
    pub code: Option<String>,
    /// Let an organization's OpenID Connect provider be an `http://` issuer (a second Lullaby on
    /// loopback), for the browser suite. Off by default; refused on production. Env:
    /// `TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER`.
    #[serde(default)]
    pub allow_loopback_http_issuer: bool,
}

impl TestModeConfig {
    /// On when any identifier is set.
    pub fn is_enabled(&self) -> bool {
        !self.identifiers.is_empty()
    }

    /// `TEST_MODE_IDENTIFIERS`, `TEST_MODE_CODE` and `TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER`
    /// replace the file's values when set.
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        if let Some(v) = env("TEST_MODE_IDENTIFIERS").filter(|v| !v.trim().is_empty()) {
            self.identifiers = v
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect();
        }
        if let Some(v) = env("TEST_MODE_CODE").filter(|v| !v.trim().is_empty()) {
            self.code = Some(v.trim().to_string());
        }
        if let Some(v) = env_flag(env, "TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER") {
            self.allow_loopback_http_issuer = v;
        }
    }

    /// The fixed code for `email`, when test mode is on and the address matches an email pattern.
    pub fn code_for(&self, email: &str) -> Option<&str> {
        let code = self.code.as_deref()?;
        let email = email.trim().to_ascii_lowercase();
        self.identifiers
            .iter()
            .filter(|p| p.contains('@'))
            .any(|p| glob_match(&p.to_ascii_lowercase(), &email))
            .then_some(code)
    }

    /// The fixed code for `phone`, when test mode is on and the number matches a phone pattern.
    /// The number is normalised as the SMS sign-in stores it (`+` and digits: "+91 00000 00001"
    /// is "+910000000001"); a value that is not a number matches nothing.
    pub fn code_for_phone(&self, phone: &str) -> Option<&str> {
        let code = self.code.as_deref()?;
        let number = normalize_phone(phone)?;
        self.identifiers
            .iter()
            .filter(|p| is_phone_pattern(p))
            .any(|p| glob_match(p, &number))
            .then_some(code)
    }

    /// Why boot must refuse this setting, if it must: on production at all; elsewhere a code
    /// that is not six digits, or an identifier that is not an address pattern.
    pub fn problems(&self, production: bool) -> Vec<String> {
        let mut out = Vec::new();
        if !self.is_enabled() && self.code.is_none() && !self.allow_loopback_http_issuer {
            return out;
        }
        if production {
            out.push(
                "[test_mode] is set on the production deployment (DEPLOYMENT_NAME=production): \
                 remove it (TEST_MODE_IDENTIFIERS, TEST_MODE_CODE, \
                 TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER)"
                    .to_string(),
            );
            return out;
        }
        if !self.is_enabled() && self.code.is_none() {
            return out;
        }
        if !self.is_enabled() {
            out.push("[test_mode] has a code but no identifiers".to_string());
        }
        match self.code.as_deref() {
            Some(c) if c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => out.push("[test_mode] code must be six digits".to_string()),
        }
        for p in &self.identifiers {
            if p.starts_with('+') {
                if !is_phone_pattern(p) {
                    out.push(format!(
                        "[test_mode] identifier {p:?} must be a phone pattern such as +9100000000*: \
                         + then at least {MIN_PHONE_PATTERN_DIGITS} digits, and an optional * at the end"
                    ));
                }
                continue;
            }
            let at = p.find('@');
            let ok = p.len() <= 254
                && at.is_some_and(|i| i > 0 && i + 1 < p.len())
                && p.matches('@').count() == 1
                && !p.chars().any(|c| c.is_whitespace() || c.is_control())
                && !p.ends_with('*');
            if !ok {
                out.push(format!(
                    "[test_mode] identifier {p:?} must be an email pattern such as *+test@example.com"
                ));
            }
        }
        out
    }
}

/// A phone pattern names at least this many digits, so one pattern can't catch a whole country's
/// real numbers.
const MIN_PHONE_PATTERN_DIGITS: usize = 6;

/// `+`, at least [`MIN_PHONE_PATTERN_DIGITS`] digits (15 at most, E.164's limit), and an optional
/// trailing `*`.
fn is_phone_pattern(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('+') else {
        return false;
    };
    let digits = rest.strip_suffix('*').unwrap_or(rest);
    (MIN_PHONE_PATTERN_DIGITS..=15).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
}

/// A phone number as the SMS sign-in stores it: `+` and digits, with spaces, dashes, dots and
/// brackets dropped (the same rule as `phone_input` in the API). `None` for anything else.
pub fn normalize_phone(raw: &str) -> Option<String> {
    let rest = raw.trim().strip_prefix('+')?;
    if !rest
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '.' | '(' | ')'))
    {
        return None;
    }
    let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
    (!digits.is_empty()).then(|| format!("+{digits}"))
}

/// `*` matches any run of characters (including none); everything else matches itself.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The two deployments an operator runs (development and production). Each has its own database; nothing is shared between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentName {
    Development,
    Production,
}

impl DeploymentName {
    /// `development` or `production` (case-insensitive, surrounding space ignored).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "development" => Some(Self::Development),
            "production" => Some(Self::Production),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }

    /// The other deployment.
    pub fn peer(self) -> Self {
        match self {
            Self::Development => Self::Production,
            Self::Production => Self::Development,
        }
    }
}

/// Deployment identity: a property of the process, like `JWT_ISSUER`, so it is
/// read from the environment and never stored in the database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeploymentConfig {
    /// `DEPLOYMENT_NAME`. `None` when unset or not one of the two names (a loopback run, the
    /// tests); the public-bind check in `Config::validate_for_production` refuses that on a
    /// public bind.
    pub name: Option<DeploymentName>,
    /// `PEER_CONSOLE_URL`: the other deployment's console, an HTTPS URL (optional: an
    /// operator may run one deployment). `None` when unset or not a valid one.
    pub peer_console_url: Option<String>,
    /// `SIGNING_KEY_REVOKE_ENABLED=1` (or `true`): lets a signing-key revoke run on production.
    /// A verifier that never drops a key (one that caches the JWKS forever) would keep
    /// trusting a revoked one, so production refuses a revoke until the operator sets this. Read
    /// only by the revoke route: it changes nothing at boot, and a development process needs no
    /// flag.
    pub signing_key_revoke_enabled: bool,
}

impl DeploymentConfig {
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>) -> Self {
        Self {
            name: env("DEPLOYMENT_NAME").and_then(|v| DeploymentName::parse(&v)),
            peer_console_url: env("PEER_CONSOLE_URL")
                .map(|v| v.trim().to_string())
                .filter(|v| is_https_url(v)),
            signing_key_revoke_enabled: env("SIGNING_KEY_REVOKE_ENABLED").is_some_and(|v| {
                let v = v.trim();
                v == "1" || v.eq_ignore_ascii_case("true")
            }),
        }
    }

    /// Whether a signing-key revoke may run here: always off production, and on production only
    /// with `SIGNING_KEY_REVOKE_ENABLED` set.
    pub fn revoke_allowed(&self) -> bool {
        !self.is_production() || self.signing_key_revoke_enabled
    }

    /// The name to show: an unset name is `development` (the key marker is `dev`).
    pub fn effective_name(&self) -> DeploymentName {
        self.name.unwrap_or(DeploymentName::Development)
    }

    /// The marker API keys carry (`lsk_<marker>_...`): `live` on production, `dev` anywhere
    /// else, including an unset name.
    pub fn key_marker(&self) -> &'static str {
        match self.name {
            Some(DeploymentName::Production) => "live",
            _ => "dev",
        }
    }

    /// True on the production deployment, and only when `DEPLOYMENT_NAME=production`.
    pub fn is_production(&self) -> bool {
        self.name == Some(DeploymentName::Production)
    }
}

/// An `https://` URL with a host (letters, digits, dots, hyphens), an optional port and path, and
/// no credentials, spaces or control characters.
fn is_https_url(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    if rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    !host.is_empty()
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Google and Sign in with Apple settings: which client ids a provider's ID tokens may be
/// issued to. Client secrets and the Apple signing key are not here; they stay in the
/// environment (see `handlers/social.rs`).
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SocialConfig {
    #[serde(default)]
    pub google: SocialProviderConfig,
    #[serde(default)]
    pub apple: SocialProviderConfig,
}

/// One social provider. Off unless configured: with `enabled` unset, a provider is offered
/// exactly when it has a client id.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SocialProviderConfig {
    /// `Some(true)` offers the provider, `Some(false)` switches it off, unset (the default)
    /// offers it only when it has client ids (see [`Self::is_enabled`]). A provider switched on
    /// with no client ids is refused at startup on a public interface and answers 400
    /// `social_provider_not_configured`.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// The web client id (Google web client, Apple Services ID): the one the browser redirect
    /// flow signs in with and exchanges codes for.
    #[serde(default)]
    pub web_client_id: Option<String>,
    /// Client ids of the native apps (Google iOS and Android, Apple bundle id). A native
    /// SDK's ID token is issued to one of these.
    #[serde(default)]
    pub native_client_ids: Vec<String>,
    /// Issuer to discover instead of the provider's own. Tests only: it cannot be set from
    /// `config.toml` or the environment.
    #[serde(skip)]
    pub issuer_override: Option<String>,
}

impl SocialProviderConfig {
    /// Whether this deployment offers the provider: `enabled` when it is set, otherwise whether
    /// the provider has a client id.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or_else(|| !self.audiences().is_empty())
    }

    /// Every client id an ID token may be issued to: the web id first, then the native ids,
    /// trimmed, without blanks or repeats.
    #[must_use]
    pub fn audiences(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for id in self.web_client_id.iter().chain(&self.native_client_ids) {
            let id = id.trim();
            if !id.is_empty() && !out.iter().any(|seen| seen == id) {
                out.push(id.to_string());
            }
        }
        out
    }

    /// The web client id, when set and not blank.
    #[must_use]
    pub fn web_client(&self) -> Option<&str> {
        self.web_client_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
    }
}

impl SocialConfig {
    #[must_use]
    pub fn provider(&self, provider: crate::SocialProvider) -> &SocialProviderConfig {
        match provider {
            crate::SocialProvider::Google => &self.google,
            crate::SocialProvider::Apple => &self.apple,
        }
    }

    /// The issuer to discover for `provider`.
    #[must_use]
    pub fn issuer(&self, provider: crate::SocialProvider) -> String {
        self.provider(provider)
            .issuer_override
            .clone()
            .unwrap_or_else(|| provider.issuer().to_string())
    }

    /// Apply the environment: `GOOGLE_CLIENT_ID` (web), `GOOGLE_IOS_CLIENT_ID` and
    /// `GOOGLE_ANDROID_CLIENT_ID` (native), `APPLE_CLIENT_ID` (Services ID, web) and
    /// `APPLE_BUNDLE_ID` (native; these three each take a comma-separated list), and
    /// `SOCIAL_GOOGLE_ENABLED` / `SOCIAL_APPLE_ENABLED`
    /// (`0`, `false` or `no` switches a provider off, `1`, `true` or `yes` on). A variable that
    /// is set replaces the `config.toml` value; blank values are ignored.
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        let get = |key: &str| {
            env(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if let Some(v) = get("GOOGLE_CLIENT_ID") {
            self.google.web_client_id = Some(v);
        }
        // Each native variable may list several ids, comma separated (an app ships several
        // bundle ids: release, development, ...). Repeats count once.
        let list = |keys: &[&str]| -> Vec<String> {
            let mut out: Vec<String> = Vec::new();
            for k in keys {
                for id in get(k).unwrap_or_default().split(',') {
                    let id = id.trim();
                    if !id.is_empty() && !out.iter().any(|o| o == id) {
                        out.push(id.to_string());
                    }
                }
            }
            out
        };
        let native = list(&["GOOGLE_IOS_CLIENT_ID", "GOOGLE_ANDROID_CLIENT_ID"]);
        if !native.is_empty() {
            self.google.native_client_ids = native;
        }
        if let Some(v) = get("APPLE_CLIENT_ID") {
            self.apple.web_client_id = Some(v);
        }
        let bundles = list(&["APPLE_BUNDLE_ID"]);
        if !bundles.is_empty() {
            self.apple.native_client_ids = bundles;
        }
        for (key, provider) in [
            ("SOCIAL_GOOGLE_ENABLED", &mut self.google),
            ("SOCIAL_APPLE_ENABLED", &mut self.apple),
        ] {
            match get(key).map(|v| v.to_ascii_lowercase()).as_deref() {
                Some("0" | "false" | "no") => provider.enabled = Some(false),
                Some("1" | "true" | "yes") => provider.enabled = Some(true),
                _ => {}
            }
        }
    }
}

/// Default WebAuthn relying-party ID (local development).
pub const DEFAULT_WEBAUTHN_RP_ID: &str = "localhost";
/// Default WebAuthn origin (local development).
pub const DEFAULT_WEBAUTHN_ORIGIN: &str = "http://localhost:3005";

/// Organization domain verification (`[domain_verification]`).
///
/// The TXT record and the well-known file need no setting. The CNAME method points
/// `_lullaby-verification.{domain}` at `{token}.{cname_zone}`, a zone the operator runs; with no
/// zone set the server refuses that method.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Default, Deserialize)]
pub struct DomainVerificationConfig {
    /// Zone of the CNAME targets, e.g. `verify.example.com` (env
    /// `DOMAIN_VERIFICATION_CNAME_ZONE`). Unset: the CNAME method is unavailable.
    #[serde(default)]
    pub cname_zone: Option<String>,
}

impl DomainVerificationConfig {
    /// `DOMAIN_VERIFICATION_CNAME_ZONE` overrides the file.
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        if let Some(zone) = env("DOMAIN_VERIFICATION_CNAME_ZONE") {
            self.cname_zone = Some(zone);
        }
    }

    /// The zone, lower-cased and without surrounding dots; `None` when unset or blank.
    pub fn zone(&self) -> Option<String> {
        self.cname_zone
            .as_deref()
            .map(|z| z.trim().trim_matches('.').to_ascii_lowercase())
            .filter(|z| !z.is_empty())
    }
}

/// WebAuthn / passkey relying-party settings.
///
/// One RP ID serves web and native clients. Browsers and iOS send an
/// `https://...` origin; Android native sends
/// `android:apk-key-hash:<base64url(sha256(signing cert))>`, built by the
/// service from `android_apk_key_hashes`.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
pub struct WebauthnConfig {
    /// Relying-party ID: the registrable domain shared by every client (e.g. `example.com`).
    #[serde(default = "default_webauthn_rp_id")]
    pub rp_id: String,
    /// Relying-party display name shown by authenticators. Unset: `[branding] product_name`.
    #[serde(default)]
    pub rp_name: Option<String>,
    /// Allowed web origins. The first is the primary origin; the rest are appended.
    #[serde(default = "default_webauthn_origins")]
    pub origins: Vec<String>,
    /// Android signing-certificate SHA-256 fingerprints, colon-separated hex
    /// (`14:6D:E9:...`). Converted to `android:apk-key-hash:` origins.
    #[serde(default)]
    pub android_apk_key_hashes: Vec<String>,
    /// Accept any subdomain of an allowed origin's host (e.g. `auth.` and `devauth.` for an
    /// apex origin).
    #[serde(default = "default_true")]
    pub allow_subdomains: bool,
    /// Reject assertions that lack user verification (biometric or PIN).
    #[serde(default = "default_true")]
    pub require_user_verification: bool,
    /// Set when `rp_name` was filled from the product name (not configured): the passkey prompt
    /// then follows the brand's product name when it is changed in the console.
    #[serde(skip)]
    pub rp_name_follows_brand: bool,
}

impl Default for WebauthnConfig {
    fn default() -> Self {
        Self {
            rp_id: default_webauthn_rp_id(),
            rp_name: None,
            origins: default_webauthn_origins(),
            android_apk_key_hashes: Vec::new(),
            allow_subdomains: true,
            require_user_verification: true,
            rp_name_follows_brand: false,
        }
    }
}

fn default_webauthn_rp_id() -> String {
    DEFAULT_WEBAUTHN_RP_ID.to_string()
}

fn default_webauthn_origins() -> Vec<String> {
    vec![DEFAULT_WEBAUTHN_ORIGIN.to_string()]
}

fn split_csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

impl WebauthnConfig {
    /// Apply `WEBAUTHN_*` overrides. `WEBAUTHN_RP_ORIGIN` and `BASE_URL` (legacy names) are
    /// resolved by the caller, which knows the server port.
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        if let Some(v) = env("WEBAUTHN_RP_ID").filter(|v| !v.trim().is_empty()) {
            self.rp_id = v.trim().to_string();
        }
        if let Some(v) = env("WEBAUTHN_RP_NAME").filter(|v| !v.trim().is_empty()) {
            self.rp_name = Some(v.trim().to_string());
        }
        if let Some(v) = env("WEBAUTHN_RP_ORIGINS") {
            let list = split_csv(&v);
            if !list.is_empty() {
                self.origins = list;
            }
        }
        if let Some(v) = env("WEBAUTHN_ANDROID_APK_KEY_HASHES") {
            self.android_apk_key_hashes = split_csv(&v);
        }
        if let Some(v) = env("WEBAUTHN_ALLOW_SUBDOMAINS") {
            match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => self.allow_subdomains = true,
                "0" | "false" | "no" => self.allow_subdomains = false,
                _ => {}
            }
        }
    }
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// Seconds a request may take, from its arrival until the response head is ready (the body
    /// upload and the handler are inside it; a streamed response body is not). 1 to 600.
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// The largest request body, in bytes, of an ordinary route. 1024 to 8388608. Routes that
    /// legitimately take more (brand uploads, the SAML response, SCIM, directory bulk calls) keep
    /// their own, larger ceilings, which come from the limits of their own payloads.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
}

/// Default of `server.request_timeout_secs`.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
/// Default of `server.max_body_bytes`: 64 KiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;
/// Bounds of `server.request_timeout_secs`.
pub const REQUEST_TIMEOUT_SECS_RANGE: std::ops::RangeInclusive<u64> = 1..=600;
/// Bounds of `server.max_body_bytes`.
pub const MAX_BODY_BYTES_RANGE: std::ops::RangeInclusive<usize> = 1024..=8 * 1024 * 1024;

fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}

impl ServerConfig {
    /// Problems with the request limits, for the boot check: zero and absurd values are refused.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !REQUEST_TIMEOUT_SECS_RANGE.contains(&self.request_timeout_secs) {
            out.push("server.request_timeout_secs must be between 1 and 600".to_string());
        }
        if !MAX_BODY_BYTES_RANGE.contains(&self.max_body_bytes) {
            out.push("server.max_body_bytes must be between 1024 and 8388608".to_string());
        }
        out
    }
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Deserialize)]
pub struct JwtConfig {
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub issuer: String,
    /// Refresh token TTL for native mobile clients (no rotation, extend on use)
    #[serde(default = "default_mobile_refresh_ttl")]
    pub mobile_refresh_token_ttl_secs: u64,
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Deserialize)]
pub struct StorageConfig {
    /// PostgreSQL connection URL (e.g. postgres://user:pass@host/db)
    #[serde(default)]
    pub database_url: String,
    /// Legacy RocksDB path — ignored, kept for config compat
    #[serde(default)]
    pub path: String,
}

#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Deserialize)]
pub struct SecurityConfig {
    pub password_min_length: usize,
    pub max_login_attempts: u32,
    pub lockout_duration_secs: u64,
    #[serde(default = "default_otp_ttl")]
    pub otp_ttl_secs: u64,
    /// How long an MFA challenge (and its attempt counter and notes) lives after the first
    /// factor. The browser suite sets it short.
    #[serde(default = "default_mfa_challenge_ttl")]
    pub mfa_challenge_ttl_secs: u64,
    /// When true, protected endpoints reject users who haven't verified their email
    #[serde(default)]
    pub require_email_verification: bool,
    /// When true, sessions are bound to device fingerprint and requests with mismatched fingerprints are rejected
    #[serde(default)]
    pub enforce_session_binding: bool,
    /// Enable progressive lockout delays (1min → 5min → 15min → 1hr)
    #[serde(default = "default_true")]
    pub progressive_lockout: bool,
    /// Enable refresh token rotation (old token invalidated on use)
    #[serde(default = "default_true")]
    pub refresh_token_rotation: bool,
    /// Detect logins from new/unknown IP addresses
    #[serde(default)]
    pub detect_suspicious_logins: bool,
    /// Require email re-verification for logins from new IPs
    #[serde(default)]
    pub require_reverify_new_ip: bool,
    /// Enable admin impersonation feature
    #[serde(default = "default_true")]
    pub allow_admin_impersonation: bool,
    /// Impersonation token TTL in seconds (default 15 minutes)
    #[serde(default = "default_impersonation_ttl")]
    pub impersonation_ttl_secs: u64,
    /// Admin routes refuse an administrator who has no second factor (a TOTP app or a
    /// passkey): `403 {"error":"admin_mfa_required"}`. The account and enrolment routes stay
    /// open, so such an administrator enrols a factor and the console works at once. Env
    /// `ADMIN_MFA_REQUIRED=false` is the emergency switch (see site/content/docs/operations/admin-console.mdx).
    #[serde(default = "default_true")]
    pub admin_mfa_required: bool,
    /// `POST /register` creates test accounts (email + password, no code, `.invalid` addresses
    /// only). Off by default; env `AUTH_ENABLE_UNVERIFIED_REGISTER=1` turns it on, on the DEV
    /// sign-in service only, for the e2e scripts (security audit 30 Oct 2026).
    #[serde(default)]
    pub test_account_register: bool,
    /// Destructive console actions (delete a user or client, suspend, rotate a secret, end an
    /// impersonation) need a step-up proof in `X-Lullaby-Step-Up`. Env
    /// `CONSOLE_STEP_UP_REQUIRED=false` turns it off.
    #[serde(default = "default_true")]
    pub console_step_up_required: bool,
    /// The launch gate of enterprise SSO (design §A): organization SSO signs people in only
    /// when this is true. Off, `/sso/:slug/login`, `POST /sso/:slug/start`, the SAML ACS and the
    /// OIDC callback answer `sso_unavailable`. Env `ENTERPRISE_SSO_ENABLED`; the default is
    /// **false**, so development sets it to `true`. Turn it on in production once the apps that
    /// trust Lullaby's tokens authorize organization actions from the token's tenants, refuse a
    /// token whose `lullaby.sso_org` names another org, and refuse an org-scoped step-up proof
    /// whose `sso_org_id` is another org.
    #[serde(default)]
    pub enterprise_sso_enabled: bool,
    /// The launch gate of SCIM directory sync (QE1). Off, every `/scim/v2/*` path
    /// answers a SCIM-shaped `404` and the directory management routes answer `409
    /// scim_unavailable`: nothing SCIM is reachable. Env `SCIM_ENABLED`; the default is
    /// **false**, and it stays unset in production until one live Entra or Okta pass has been
    /// done (a launch condition, not a customer switch). DEV sets it only to exercise the
    /// protocol.
    #[serde(default)]
    pub scim_enabled: bool,
    /// Where the platform team's own notices go (today: an organization's SSO start cap was
    /// reached, design §A.16). Env `PLATFORM_ALERT_EMAIL`; empty means no e-mail, and the
    /// notice is logged and counted only.
    #[serde(default)]
    pub platform_alert_email: String,
}

/// Key persistence configuration — fixes the ephemeral key problem.
/// When paths are set, keys are loaded from disk (or generated and saved on first run).
/// When paths are empty, keys are generated in-memory (legacy behavior).
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct KeyConfig {
    /// Path to the HS256 secret file for access tokens (e.g., "keys/hs256.key")
    #[serde(default)]
    pub hs256_secret_path: String,
    /// Path to the RSA private key PEM for OIDC ID tokens (e.g., "keys/rsa_private.pem")
    #[serde(default)]
    pub rsa_private_key_path: String,
    /// Path to the RSA public key PEM (e.g., "keys/rsa_public.pem")
    #[serde(default)]
    pub rsa_public_key_path: String,
}

fn default_otp_ttl() -> u64 {
    300 // 5 minutes
}

fn default_mfa_challenge_ttl() -> u64 {
    300 // 5 minutes
}

fn default_mobile_refresh_ttl() -> u64 {
    7776000 // 90 days
}

fn default_true() -> bool {
    true
}

fn default_impersonation_ttl() -> u64 {
    900
} // 15 minutes

/// A boolean env flag: `true`/`1`/`on` and `false`/`0`/`off` (any case). Anything else, and an
/// unset variable, is `None`, so a typo never flips a security setting.
fn env_flag(env: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<bool> {
    match env(name)?.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "on" => Some(true),
        "false" | "0" | "off" => Some(false),
        _ => None,
    }
}

/// Env var holding the Cloudflare Turnstile secret key.
pub const TURNSTILE_SECRET_ENV: &str = "TURNSTILE_SECRET";

/// The Turnstile secret from `TURNSTILE_SECRET`, or `None` when unset or blank.
///
/// Read from the environment only: it is not a `Config` field (so it cannot appear in
/// `config.toml`, a `Debug` print of the config, or the sign-in-experience row) and the public
/// sign-in-experience read never carries it.
pub fn turnstile_secret_from_env() -> Option<String> {
    turnstile_secret(&|k| std::env::var(k).ok())
}

fn turnstile_secret(env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    env(TURNSTILE_SECRET_ENV)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Env var holding the key that keys the protection counters (HMAC-SHA-256 of an address, a
/// device or an identifier; `site/content/docs/operations/protection.mdx`).
pub const PROTECTION_KEY_ENV: &str = "PROTECTION_KEY";

/// The shortest `PROTECTION_KEY` accepted, in bytes. `openssl rand -hex 32` gives 64.
pub const PROTECTION_KEY_MIN_BYTES: usize = 32;

/// The protection key from `PROTECTION_KEY` (its bytes, surrounding whitespace removed), `None`
/// when unset or blank, an error when shorter than [`PROTECTION_KEY_MIN_BYTES`].
///
/// Environment only, like the Turnstile secret: it is not a `Config` field, so it cannot appear in
/// `config.toml` or a `Debug` print. The error never carries the value.
pub fn protection_key_from_env() -> Result<Option<Vec<u8>>, String> {
    protection_key(&|k| std::env::var(k).ok())
}

fn protection_key(env: &dyn Fn(&str) -> Option<String>) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = env(PROTECTION_KEY_ENV)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    else {
        return Ok(None);
    };
    if raw.len() < PROTECTION_KEY_MIN_BYTES {
        return Err(format!(
            "{PROTECTION_KEY_ENV} is too short: it needs at least {PROTECTION_KEY_MIN_BYTES} bytes"
        ));
    }
    Ok(Some(raw.into_bytes()))
}

/// The environment variables that name the configuration file, in the order they are read.
pub const CONFIG_PATH_VARS: [&str; 2] = ["LULLABY_CONFIG", "CONFIG_PATH"];

/// The configuration file's name when no variable names one.
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Which `config.toml` the server and every subcommand read: the file `LULLABY_CONFIG` (or
/// `CONFIG_PATH`) names, which must exist; else `config.toml` next to the executable, when there
/// is one; else `config.toml` in the working directory. So `/app/lullaby grant-owner ...` works
/// from any directory. The error names every path tried.
pub fn resolve_config_path(
    env: &dyn Fn(&str) -> Option<String>,
    exe_dir: Option<&Path>,
    cwd: &Path,
) -> std::result::Result<PathBuf, String> {
    let exists = |p: &Path| p.is_file();
    for var in CONFIG_PATH_VARS {
        if let Some(raw) = env(var)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            let path = PathBuf::from(&raw);
            let path = if path.is_absolute() {
                path
            } else {
                cwd.join(path)
            };
            return if exists(&path) {
                Ok(path)
            } else {
                Err(format!(
                    "{var} names {}, which is not a readable file",
                    path.display()
                ))
            };
        }
    }
    let mut tried = Vec::new();
    if let Some(dir) = exe_dir {
        let beside = dir.join(CONFIG_FILE_NAME);
        if exists(&beside) {
            return Ok(beside);
        }
        tried.push(format!("{} (next to the executable)", beside.display()));
    }
    let here = cwd.join(CONFIG_FILE_NAME);
    if exists(&here) {
        return Ok(here);
    }
    tried.push(format!("{} (the working directory)", here.display()));
    Err(format!(
        "no configuration file found: tried {}. Set LULLABY_CONFIG to its path",
        tried.join(" and ")
    ))
}

/// [`resolve_config_path`] for this process: its environment, its executable's directory and its
/// working directory.
pub fn config_path_from_env() -> std::result::Result<PathBuf, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.canonicalize().ok())
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot read the working directory: {e}"))?;
    resolve_config_path(&|k| std::env::var(k).ok(), exe_dir.as_deref(), &cwd)
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> crate::Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path)
            .map_err(|e| crate::Error::Config(format!("cannot read {}: {e}", path.display())))?;
        let mut config: Config = toml::from_str(&content)?;

        // Environment variable overrides (secrets should NEVER be in config.toml)
        if let Ok(url) = std::env::var("DATABASE_URL") {
            config.storage.database_url = url;
        }
        if let Ok(host) = std::env::var("HOST") {
            config.server.host = host;
        }
        if let Ok(port) = std::env::var("PORT") {
            if let Ok(p) = port.parse() {
                config.server.port = p;
            }
        }
        if let Ok(issuer) = std::env::var("JWT_ISSUER") {
            config.jwt.issuer = issuer;
        }
        if let Ok(origins) = std::env::var("CORS_ALLOWED_ORIGINS") {
            config.cors.allowed_origins =
                origins.split(',').map(|s| s.trim().to_string()).collect();
        }
        // `PASSWORD_BREACH_CHECK_MODE=enforce|warn|off`. An unknown value is ignored.
        if let Some(mode) = std::env::var("PASSWORD_BREACH_CHECK_MODE")
            .ok()
            .and_then(|v| crate::password_policy::BreachCheckMode::parse(&v))
        {
            config.password_policy.breach_check_mode = mode;
        }
        if let Some(v) = env_flag(&|k| std::env::var(k).ok(), "ADMIN_MFA_REQUIRED") {
            config.security.admin_mfa_required = v;
        }
        if let Some(v) = env_flag(
            &|k| std::env::var(k).ok(),
            "AUTH_ENABLE_UNVERIFIED_REGISTER",
        ) {
            config.security.test_account_register = v;
        }
        if let Some(v) = env_flag(&|k| std::env::var(k).ok(), "CONSOLE_STEP_UP_REQUIRED") {
            config.security.console_step_up_required = v;
        }
        if let Some(v) = env_flag(&|k| std::env::var(k).ok(), "ENTERPRISE_SSO_ENABLED") {
            config.security.enterprise_sso_enabled = v;
        }
        if let Some(v) = env_flag(&|k| std::env::var(k).ok(), "SCIM_ENABLED") {
            config.security.scim_enabled = v;
        }
        config.deployment = DeploymentConfig::from_env(&|k| std::env::var(k).ok());
        config.database.apply_env(&|k| std::env::var(k).ok())?;
        config.webauthn.apply_env(&|k| std::env::var(k).ok());
        config.social.apply_env(&|k| std::env::var(k).ok());
        config
            .domain_verification
            .apply_env(&|k| std::env::var(k).ok());
        // LDAP bind password from env
        if let Ok(pw) = std::env::var("LDAP_BIND_PASSWORD") {
            if let Some(ref mut ldap) = config.ldap {
                ldap.bind_password = pw;
            }
        }

        if let Ok(v) = std::env::var("PLATFORM_ALERT_EMAIL") {
            config.security.platform_alert_email = v.trim().to_string();
        }

        // Messaging and branding: providers, their secrets (environment only) and the product
        // name people see.
        config.branding.apply_env(&|k| std::env::var(k).ok());
        config.sms.apply_env(&|k| std::env::var(k).ok());
        config.email.apply_env(&|k| std::env::var(k).ok());
        config.test_mode.apply_env(&|k| std::env::var(k).ok());
        config.telemetry.apply_env(&|k| std::env::var(k).ok());
        config.apply_branding_defaults();

        Ok(config)
    }

    /// Fill the settings that default to the product name (the passkey relying-party name).
    pub fn apply_branding_defaults(&mut self) {
        if self
            .webauthn
            .rp_name
            .as_deref()
            .is_none_or(|n| n.trim().is_empty())
        {
            self.webauthn.rp_name = Some(self.branding.product_name.clone());
            self.webauthn.rp_name_follows_brand = true;
        }
    }

    /// Branding, SMS, email and step-up settings that refuse boot on any deployment: an enabled
    /// provider without its credentials, an unknown provider, a product name an authenticator
    /// cannot show, the development `log` providers on the production deployment, and a malformed
    /// `[step_up] app_purposes`, `[incidents]` clocks out of range, and `[test_mode]` on
    /// production or malformed.
    pub fn messaging_problems(&self) -> Vec<String> {
        let production = self.deployment.is_production();
        let mut problems = Vec::new();
        if let Err(e) = self.branding.validate() {
            problems.push(e);
        }
        problems.extend(self.sms.problems(production));
        problems.extend(self.email.problems(production));
        problems.extend(self.step_up.problems());
        problems.extend(self.incidents.problems());
        problems.extend(self.server.problems());
        problems.extend(self.test_mode.problems(production));
        problems
    }

    /// Whether an organization's OIDC issuer may be `http://` (`[test_mode]
    /// allow_loopback_http_issuer`). Never on the production deployment, whatever the setting.
    pub fn loopback_http_issuer_allowed(&self) -> bool {
        self.test_mode.allow_loopback_http_issuer && !self.deployment.is_production()
    }

    /// True when `LULLABY_ALLOW_INSECURE` is set to `1` or `true`. Local Docker runs
    /// use it to downgrade production-readiness errors to warnings.
    pub fn allow_insecure_from_env() -> bool {
        allow_insecure(&|k| std::env::var(k).ok())
    }

    /// Fail-closed checks for a service bound to a public interface.
    ///
    /// Returns `Err` with one line per problem when `host` is `0.0.0.0` and the
    /// CORS list is empty or contains `*`, the cache is enabled without a URL
    /// (config or `DRAGONFLY_URL`/`REDIS_URL`), or the JWT issuer is still
    /// `http://localhost...`. `LULLABY_ALLOW_INSECURE=1` downgrades the error to
    /// `Ok`; callers should log [`Config::production_problems`] as warnings then.
    pub fn validate_for_production(&self, host: &str) -> Result<(), String> {
        self.validate_with_env(host, &|k| std::env::var(k).ok())
    }

    /// The problems `validate_for_production` would report, reading the process env.
    pub fn production_problems(&self, host: &str) -> Vec<String> {
        self.problems_with_env(host, &|k| std::env::var(k).ok())
    }

    fn validate_with_env(
        &self,
        host: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(), String> {
        let problems = self.problems_with_env(host, env);
        if problems.is_empty() || allow_insecure(env) {
            return Ok(());
        }
        Err(format!(
            "refusing to start on {host} with an insecure configuration: {}. \
             Fix the settings, or set LULLABY_ALLOW_INSECURE=1 for a local run only.",
            problems.join("; ")
        ))
    }

    fn problems_with_env(&self, host: &str, env: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
        let mut problems = Vec::new();
        if !matches!(host.trim(), "0.0.0.0" | "::" | "[::]") {
            return problems;
        }
        if self.cors.is_insecure() {
            problems.push(
                "CORS allowed_origins is empty or contains \"*\" (set CORS_ALLOWED_ORIGINS)"
                    .to_string(),
            );
        }
        if self.cache.enabled {
            let has_url = !self.cache.url.is_empty()
                || ["DRAGONFLY_URL", "REDIS_URL"]
                    .iter()
                    .any(|k| env(k).is_some_and(|v| !v.is_empty()));
            if !has_url {
                problems.push(
                    "cache is enabled but no DRAGONFLY_URL, REDIS_URL or cache.url is set"
                        .to_string(),
                );
            }
        }
        if self.jwt.issuer.starts_with("http://localhost") {
            problems.push("JWT issuer still points at http://localhost (set JWT_ISSUER)".into());
        }
        for (provider, name) in [
            (
                crate::SocialProvider::Google,
                "GOOGLE_CLIENT_ID, GOOGLE_IOS_CLIENT_ID or GOOGLE_ANDROID_CLIENT_ID",
            ),
            (
                crate::SocialProvider::Apple,
                "APPLE_CLIENT_ID or APPLE_BUNDLE_ID",
            ),
        ] {
            let social = self.social.provider(provider);
            if social.is_enabled() && social.audiences().is_empty() {
                problems.push(format!(
                    "social provider {provider} is enabled but has no client ids (set {name}, or \
                     SOCIAL_{}_ENABLED=false to switch it off)",
                    provider.as_str().to_ascii_uppercase()
                ));
            }
        }
        match env(crate::crypto::ENV_VAR).filter(|v| !v.trim().is_empty()) {
            None => problems.push(
                "SECRETS_MASTER_KEYS is not set (TOTP, backup-code, webhook and SSO secrets \
                 would be stored as plaintext)"
                    .to_string(),
            ),
            Some(spec) => {
                if let Err(e) = crate::crypto::SecretBox::parse(&spec) {
                    problems.push(format!("SECRETS_MASTER_KEYS is invalid: {e}"));
                }
            }
        }
        // Deployment identity (V1). Every production-only rule keys on
        // `DEPLOYMENT_NAME == production`, so a public bind must say which deployment it is, and
        // the console links to the other one.
        if env("DEPLOYMENT_NAME")
            .and_then(|v| DeploymentName::parse(&v))
            .is_none()
        {
            problems.push(
                "DEPLOYMENT_NAME is not set to `development` or `production` (set it in the \
                 server's environment)"
                    .to_string(),
            );
        }
        // The peer is optional (an operator may run one deployment); when set it must be https.
        if env("PEER_CONSOLE_URL")
            .filter(|v| !v.trim().is_empty())
            .is_some_and(|v| !is_https_url(v.trim()))
        {
            problems.push(
                "PEER_CONSOLE_URL is set but is not an https URL (the other deployment's console, \
                 e.g. https://auth-dev.example.com on production; leave it unset if you run one)"
                    .to_string(),
            );
        }
        if self.sms.is_log_provider() {
            problems.push(
                "sms.provider is \"log\": codes go to the server log, not to phones (pick a real \
                 provider)"
                    .to_string(),
            );
        }
        if self.email.is_log_provider() {
            problems.push(
                "email.provider is \"log\": mail goes to the server log, not to inboxes (pick a \
                 real provider)"
                    .to_string(),
            );
        }
        match protection_key(env) {
            Ok(Some(_)) => {}
            Ok(None) => problems.push(
                "PROTECTION_KEY is not set (the stuffing and device-rate counters need a server \
                 key; set 32 or more random bytes, e.g. `openssl rand -hex 32`)"
                    .to_string(),
            ),
            Err(e) => problems.push(e),
        }
        problems
    }
}

fn allow_insecure(env: &dyn Fn(&str) -> Option<String>) -> bool {
    env("LULLABY_ALLOW_INSECURE").is_some_and(|v| matches!(v.trim(), "1" | "true"))
}

/// PostgreSQL pool settings. Each field can be overridden by `DATABASE_<FIELD>`
/// in upper case, e.g. `DATABASE_MAX_CONNECTIONS`.
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DatabaseConfig {
    /// Upper bound on open connections.
    #[serde(default = "default_db_max_connections")]
    pub max_connections: u32,
    /// Connections kept open while idle.
    #[serde(default = "default_db_min_connections")]
    pub min_connections: u32,
    /// How long a query waits for a free connection before failing.
    #[serde(default = "default_db_acquire_timeout_secs")]
    pub acquire_timeout_secs: u64,
    /// Close connections idle longer than this (0 = never).
    #[serde(default = "default_db_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Recycle connections older than this (0 = never).
    #[serde(default = "default_db_max_lifetime_secs")]
    pub max_lifetime_secs: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            max_connections: default_db_max_connections(),
            min_connections: default_db_min_connections(),
            acquire_timeout_secs: default_db_acquire_timeout_secs(),
            idle_timeout_secs: default_db_idle_timeout_secs(),
            max_lifetime_secs: default_db_max_lifetime_secs(),
        }
    }
}

fn default_db_max_connections() -> u32 {
    20
}
fn default_db_min_connections() -> u32 {
    1
}
fn default_db_acquire_timeout_secs() -> u64 {
    5
}
fn default_db_idle_timeout_secs() -> u64 {
    600
}
fn default_db_max_lifetime_secs() -> u64 {
    1800
}

impl DatabaseConfig {
    /// Apply `DATABASE_*` overrides. A set but unparsable value is an error, not
    /// silently ignored, so a typo cannot leave the pool on a different size.
    fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) -> crate::Result<()> {
        fn read<T: std::str::FromStr>(
            env: &dyn Fn(&str) -> Option<String>,
            key: &str,
            slot: &mut T,
        ) -> crate::Result<()> {
            if let Some(raw) = env(key) {
                *slot = raw.trim().parse().map_err(|_| {
                    crate::Error::Config(format!("{key} must be a non-negative integer"))
                })?;
            }
            Ok(())
        }
        read(env, "DATABASE_MAX_CONNECTIONS", &mut self.max_connections)?;
        read(env, "DATABASE_MIN_CONNECTIONS", &mut self.min_connections)?;
        read(
            env,
            "DATABASE_ACQUIRE_TIMEOUT_SECS",
            &mut self.acquire_timeout_secs,
        )?;
        read(
            env,
            "DATABASE_IDLE_TIMEOUT_SECS",
            &mut self.idle_timeout_secs,
        )?;
        read(
            env,
            "DATABASE_MAX_LIFETIME_SECS",
            &mut self.max_lifetime_secs,
        )?;
        self.validate()
    }

    /// Reject pool sizes and timeouts that would deadlock or fail every query.
    pub fn validate(&self) -> crate::Result<()> {
        if self.max_connections == 0 {
            return Err(crate::Error::Config(
                "database.max_connections must be at least 1".into(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(crate::Error::Config(
                "database.min_connections must not exceed max_connections".into(),
            ));
        }
        if self.acquire_timeout_secs == 0 {
            return Err(crate::Error::Config(
                "database.acquire_timeout_secs must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// CORS configuration — controls which origins can call Lullaby APIs
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
pub struct CorsConfig {
    /// Allowed origins. Empty = allow all. Use ["*"] for wildcard.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Max age for preflight cache (seconds)
    #[serde(default = "default_cors_max_age")]
    pub max_age_secs: u64,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(), // Empty = allow all (dev-friendly default)
            max_age_secs: 3600,
        }
    }
}

impl CorsConfig {
    /// L5: Check if CORS is configured with insecure defaults
    pub fn is_insecure(&self) -> bool {
        self.allowed_origins.is_empty() || self.allowed_origins.iter().any(|o| o == "*")
    }
}

fn default_cors_max_age() -> u64 {
    3600
}

/// `[incidents]`: the two reporting clocks the incident register shows for every incident,
/// counted from `detected_at`. Set them to the deadlines that apply to you; the defaults follow
/// common rules (24 hours: an early warning to the national security authority, as under NIS2;
/// 72 hours: a personal-data breach to the data-protection regulator, as under the GDPR).
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
pub struct IncidentsConfig {
    /// Hours from detection to the report to the security authority (1 to 720).
    #[serde(default = "default_authority_report_hours")]
    pub authority_report_hours: u32,
    /// Hours from detection to the report to the data-protection regulator (1 to 720).
    #[serde(default = "default_regulator_report_hours")]
    pub regulator_report_hours: u32,
}

fn default_authority_report_hours() -> u32 {
    24
}

fn default_regulator_report_hours() -> u32 {
    72
}

impl Default for IncidentsConfig {
    fn default() -> Self {
        Self {
            authority_report_hours: default_authority_report_hours(),
            regulator_report_hours: default_regulator_report_hours(),
        }
    }
}

impl IncidentsConfig {
    /// Problems with the values, for the boot check.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, hours) in [
            (
                "incidents.authority_report_hours",
                self.authority_report_hours,
            ),
            (
                "incidents.regulator_report_hours",
                self.regulator_report_hours,
            ),
        ] {
            if !(1..=720).contains(&hours) {
                out.push(format!("{name} must be between 1 and 720"));
            }
        }
        out
    }
}

/// Data retention configuration — how long to keep various data types
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
pub struct RetentionConfig {
    /// Days to keep login history entries (0 = forever)
    #[serde(default = "default_login_history_days")]
    pub login_history_days: u32,
    /// Days to keep audit log entries (0 = forever)
    #[serde(default = "default_audit_log_days")]
    pub audit_log_days: u32,
    /// Days to keep expired sessions after expiry (0 = forever)
    #[serde(default = "default_expired_session_days")]
    pub expired_session_days: u32,
    /// Days to keep expired temp data (0 = forever)
    #[serde(default = "default_temp_data_days")]
    pub temp_data_days: u32,
    /// How often to run cleanup (hours)
    #[serde(default = "default_cleanup_interval_hours")]
    pub cleanup_interval_hours: u32,
    /// Days to keep webhook deliveries, delivered or failed (0 = forever)
    #[serde(default = "default_webhook_delivery_days")]
    pub webhook_delivery_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            login_history_days: 90,
            audit_log_days: 365,
            expired_session_days: 30,
            temp_data_days: 1,
            cleanup_interval_hours: 24,
            webhook_delivery_days: 30,
        }
    }
}

fn default_login_history_days() -> u32 {
    90
}
fn default_audit_log_days() -> u32 {
    365
}
fn default_expired_session_days() -> u32 {
    30
}
fn default_temp_data_days() -> u32 {
    1
}
fn default_cleanup_interval_hours() -> u32 {
    24
}
fn default_webhook_delivery_days() -> u32 {
    30
}

/// Cache configuration (Dragonfly/Redis)
#[cfg_attr(test, derive(serde::Serialize))]
#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    /// Enable Dragonfly/Redis cache layer
    #[serde(default)]
    pub enabled: bool,
    /// Redis/Dragonfly URL (overridden by DRAGONFLY_URL or REDIS_URL env var)
    #[serde(default)]
    pub url: String,
    /// Default TTL for cached entries (seconds)
    #[serde(default = "default_cache_ttl")]
    pub default_ttl_secs: u64,
    /// Connection pool size
    #[serde(default = "default_cache_pool_size")]
    pub pool_size: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            default_ttl_secs: 300,
            pool_size: 10,
        }
    }
}

fn default_cache_ttl() -> u64 {
    300
}
fn default_cache_pool_size() -> u32 {
    10
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turnstile_secret_comes_from_env_only_and_blank_is_unset() {
        let env =
            |v: &'static str| move |k: &str| (k == TURNSTILE_SECRET_ENV).then(|| v.to_string());
        assert_eq!(
            turnstile_secret(&env("  0xSECRET ")).as_deref(),
            Some("0xSECRET")
        );
        assert_eq!(turnstile_secret(&env("   ")), None);
        assert_eq!(turnstile_secret(&|_| None), None);
    }

    #[test]
    fn console_guards_default_on_and_a_typo_never_turns_them_off() {
        let flag = |v: Option<&'static str>| env_flag(&move |_| v.map(str::to_string), "X");
        assert_eq!(flag(Some("false")), Some(false));
        assert_eq!(flag(Some(" OFF ")), Some(false));
        assert_eq!(flag(Some("0")), Some(false));
        assert_eq!(flag(Some("true")), Some(true));
        assert_eq!(flag(Some("fasle")), None);
        assert_eq!(flag(Some("")), None);
        assert_eq!(flag(None), None);
        let config: Config = toml::from_str(&format!("{BASE}\n")).unwrap();
        assert!(config.security.admin_mfa_required);
        assert!(config.security.console_step_up_required);
    }

    #[test]
    fn enterprise_sso_is_off_unless_switched_on() {
        // The launch gate fails closed: a config with no setting (production) is off.
        let config: Config = toml::from_str(&format!("{BASE}\n")).unwrap();
        assert!(!config.security.enterprise_sso_enabled);
        let on: Config =
            toml::from_str(&format!("{BASE}\nenterprise_sso_enabled = true\n")).unwrap();
        assert!(on.security.enterprise_sso_enabled);
    }

    #[test]
    fn scim_is_off_unless_the_config_says_so() {
        // Fails closed: a config with no setting (production) has no SCIM.
        let config: Config = toml::from_str(&format!("{BASE}\n")).unwrap();
        assert!(!config.security.scim_enabled);
        let on: Config = toml::from_str(&format!("{BASE}\nscim_enabled = true\n")).unwrap();
        assert!(on.security.scim_enabled);
    }

    const BASE: &str = r#"
[server]
host = "0.0.0.0"
port = 3005
[jwt]
access_token_ttl_secs = 900
refresh_token_ttl_secs = 604800
issuer = "https://auth.example.com"
[storage]
[security]
password_min_length = 8
max_login_attempts = 5
lockout_duration_secs = 900
"#;

    /// `[[clients]]` entries load with the rest of the file; none is the default.
    #[test]
    fn configured_clients_parse_and_default_to_none() {
        let none: Config = toml::from_str(BASE).expect("base config parses");
        assert!(none.clients.is_empty());
        let with = format!(
            "{BASE}\n[[clients]]\nid = \"my-app\"\nname = \"My app\"\ntype = \"public\"\n\
             redirect_uris = [\"com.example.app://cb\"]\n"
        );
        let c: Config = toml::from_str(&with).expect("config with a client parses");
        assert_eq!(c.clients.len(), 1);
        assert_eq!(c.clients[0].id, "my-app");
        assert!(c.clients[0].require_pkce);
    }

    /// The shipped `config.toml` parses and declares no client.
    #[test]
    fn the_shipped_config_declares_no_client() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config.toml");
        let text = std::fs::read_to_string(path).expect("config.toml");
        let c: Config = toml::from_str(&text).expect("config.toml parses");
        assert!(c.clients.is_empty());
        // The example offers no provider it has no credentials for, and its clocks are valid.
        assert!(!c.social.google.is_enabled() && !c.social.apple.is_enabled());
        assert!(c.ldap.is_none());
        assert!(c.incidents.problems().is_empty());
        assert!(c.server.problems().is_empty());
    }

    #[test]
    fn request_limits_default_and_refuse_zero_and_absurd_values() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert_eq!(c.server.request_timeout_secs, 30);
        assert_eq!(c.server.max_body_bytes, 64 * 1024);
        assert!(c.server.problems().is_empty());
        let set = |timeout: u64, body: usize| {
            toml::from_str::<Config>(&BASE.replace(
                "port = 3005",
                &format!("port = 3005\nrequest_timeout_secs = {timeout}\nmax_body_bytes = {body}"),
            ))
            .expect("parses")
        };
        assert!(set(1, 1024).server.problems().is_empty());
        assert!(set(600, 8 * 1024 * 1024).server.problems().is_empty());
        for (timeout, body) in [
            (0, 65_536),
            (601, 65_536),
            (30, 0),
            (30, 1023),
            (30, 8_388_609),
        ] {
            let bad = set(timeout, body);
            assert_eq!(bad.server.problems().len(), 1, "{timeout} / {body}");
            assert_eq!(
                bad.messaging_problems().len(),
                1,
                "boot refuses {timeout} / {body}"
            );
        }
        assert_eq!(set(0, 0).server.problems().len(), 2);
    }

    #[test]
    fn incident_clocks_default_and_refuse_out_of_range_values() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert_eq!(c.incidents.authority_report_hours, 24);
        assert_eq!(c.incidents.regulator_report_hours, 72);
        let bad: Config = toml::from_str(&format!(
            "{BASE}\n[incidents]\nauthority_report_hours = 0\nregulator_report_hours = 721\n"
        ))
        .expect("parses");
        assert_eq!(bad.incidents.problems().len(), 2);
        assert_eq!(bad.messaging_problems().len(), 2);
    }

    fn prod_config() -> Config {
        let mut c: Config = toml::from_str(BASE).expect("base config parses");
        c.cors.allowed_origins = vec!["https://app.example.com".into()];
        c.cache.enabled = true;
        c.cache.url = "redis://cache:6379".into();
        c.social.google.web_client_id = Some("google-web.example".into());
        c.social.apple.native_client_ids = vec!["app.example.ios".into()];
        c
    }

    /// A valid key list (test-only bytes), so the secrets check is quiet unless a test says
    /// otherwise.
    const TEST_KEYS: &str = "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// The environment of a correctly configured production process.
    fn no_env(k: &str) -> Option<String> {
        match k {
            "SECRETS_MASTER_KEYS" => Some(TEST_KEYS.to_string()),
            "PROTECTION_KEY" => Some(TEST_PROTECTION_KEY.to_string()),
            "DEPLOYMENT_NAME" => Some("development".to_string()),
            "PEER_CONSOLE_URL" => Some("https://auth.example.com".to_string()),
            _ => None,
        }
    }

    /// 32 bytes, the shortest `PROTECTION_KEY` accepted (test-only).
    const TEST_PROTECTION_KEY: &str = "0123456789abcdef0123456789abcdef";

    /// `no_env` plus the given variables (which win).
    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| {
            owned
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .or_else(|| no_env(k))
        }
    }

    #[test]
    fn production_config_passes() {
        assert_eq!(prod_config().validate_with_env("0.0.0.0", &no_env), Ok(()));
    }

    #[test]
    fn an_enabled_social_provider_without_client_ids_fails() {
        for provider in ["google", "apple"] {
            let mut c = prod_config();
            let social = match provider {
                "google" => &mut c.social.google,
                _ => &mut c.social.apple,
            };
            social.enabled = Some(true);
            social.web_client_id = None;
            social.native_client_ids.clear();
            let err = c.validate_with_env("0.0.0.0", &no_env).unwrap_err();
            assert!(
                err.contains(&format!("social provider {provider} is enabled")),
                "{err}"
            );
            // Blank ids are no ids.
            let social = match provider {
                "google" => &mut c.social.google,
                _ => &mut c.social.apple,
            };
            social.web_client_id = Some("  ".into());
            assert!(c.validate_with_env("0.0.0.0", &no_env).is_err());
            // Switched off, the provider needs none; so does a loopback host.
            let social = match provider {
                "google" => &mut c.social.google,
                _ => &mut c.social.apple,
            };
            social.enabled = Some(false);
            assert_eq!(c.validate_with_env("0.0.0.0", &no_env), Ok(()));
            // Left unset, a provider with no client ids is simply off.
            let social = match provider {
                "google" => &mut c.social.google,
                _ => &mut c.social.apple,
            };
            social.enabled = None;
            assert_eq!(c.validate_with_env("0.0.0.0", &no_env), Ok(()));
        }
        let mut c = prod_config();
        c.social.google.enabled = Some(true);
        c.social.google.web_client_id = None;
        assert_eq!(c.validate_with_env("127.0.0.1", &no_env), Ok(()));
        // The insecure override downgrades it like the other checks.
        let allow = env_of(&[("LULLABY_ALLOW_INSECURE", "1")]);
        assert_eq!(c.validate_with_env("0.0.0.0", &allow), Ok(()));
        assert!(c
            .problems_with_env("0.0.0.0", &no_env)
            .iter()
            .any(|p| p.contains("social provider google")));
    }

    #[test]
    fn a_social_provider_is_off_unless_configured() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert!(!c.social.google.is_enabled() && !c.social.apple.is_enabled());

        // A client id alone turns a provider on; `enabled = false` keeps it off anyway.
        let with_ids = format!(
            "{BASE}\n[social.google]\nweb_client_id = \"google-web\"\n\
             [social.apple]\nenabled = false\nnative_client_ids = [\"app.example\"]\n"
        );
        let c: Config = toml::from_str(&with_ids).expect("config parses");
        assert!(c.social.google.is_enabled());
        assert!(!c.social.apple.is_enabled());

        // The environment's client id does the same.
        let mut c: Config = toml::from_str(BASE).expect("base config parses");
        c.social
            .apply_env(&env_of(&[("APPLE_BUNDLE_ID", "app.example")]));
        assert!(c.social.apple.is_enabled() && !c.social.google.is_enabled());
    }

    #[test]
    fn sign_in_counters_are_on_by_default_and_the_file_and_env_turn_them_off() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert!(c.telemetry.sign_in_counters, "on by default");

        let off: Config =
            toml::from_str(&format!("{BASE}\n[telemetry]\nsign_in_counters = false\n"))
                .expect("parses");
        assert!(!off.telemetry.sign_in_counters, "the file turns them off");
        let empty: Config = toml::from_str(&format!("{BASE}\n[telemetry]\n")).expect("parses");
        assert!(
            empty.telemetry.sign_in_counters,
            "an empty table keeps the default"
        );

        // The environment wins over the file, in both directions; a typo changes nothing.
        let mut t = off.telemetry.clone();
        t.apply_env(&env_of(&[("TELEMETRY_SIGN_IN_COUNTERS", "on")]));
        assert!(t.sign_in_counters);
        let mut t = c.telemetry.clone();
        t.apply_env(&env_of(&[("TELEMETRY_SIGN_IN_COUNTERS", "off")]));
        assert!(!t.sign_in_counters);
        let mut t = c.telemetry.clone();
        t.apply_env(&env_of(&[("TELEMETRY_SIGN_IN_COUNTERS", "maybe")]));
        assert!(
            t.sign_in_counters,
            "a value that is not a boolean is ignored"
        );
    }

    #[test]
    fn test_mode_phone_patterns_match_the_normalised_number() {
        let mut t = TestModeConfig::default();
        t.apply_env(&env_of(&[
            (
                "TEST_MODE_IDENTIFIERS",
                "+9100000000*, *+test@acme.com, +14155550100",
            ),
            ("TEST_MODE_CODE", "424242"),
        ]));
        assert!(t.problems(false).is_empty(), "{:?}", t.problems(false));
        // The same number however it is typed.
        for typed in [
            "+910000000001",
            "+91 00000 00001",
            " +91-00000-00001 ",
            "+91 (00000) 00001",
            "+9100000000",
        ] {
            assert_eq!(t.code_for_phone(typed), Some("424242"), "{typed}");
        }
        assert_eq!(t.code_for_phone("+14155550100"), Some("424242"));
        for other in [
            "+910000100001",
            "+14155550101",
            "910000000001",
            "+91000000000a",
            "",
            "+",
        ] {
            assert_eq!(t.code_for_phone(other), None, "{other}");
        }
        // Phone and email patterns never cross.
        assert_eq!(t.code_for("+9100000000@acme.com"), None);
        assert_eq!(t.code_for_phone("ana+test@acme.com"), None);
        assert_eq!(
            normalize_phone("+91 98765-43210").as_deref(),
            Some("+919876543210")
        );
        assert_eq!(normalize_phone("919876543210"), None);

        // Production refuses it whatever the pattern.
        let phones_only = TestModeConfig {
            identifiers: vec!["+9100000000*".into()],
            code: Some("424242".into()),
            ..Default::default()
        };
        assert!(phones_only.problems(false).is_empty());
        assert_eq!(phones_only.problems(true).len(), 1);
        assert!(phones_only.problems(true)[0].contains("production"));

        // A phone pattern is + and 6 to 15 digits with an optional trailing *; nothing else.
        for bad in [
            "+*",
            "+91*",
            "+9100*0000",
            "+91 0000 0000*",
            "+91-00000000*",
            "+abc123456*",
            "+1234567890123456",
            "++91000000*",
            "+91000000**",
        ] {
            let t = TestModeConfig {
                identifiers: vec![bad.into()],
                code: Some("424242".into()),
                ..Default::default()
            };
            assert!(!t.problems(false).is_empty(), "{bad} must be refused");
        }
        for good in [
            "+910000",
            "+9100000000*",
            "+123456789012345",
            "+12345678901234*",
        ] {
            let t = TestModeConfig {
                identifiers: vec![good.into()],
                code: Some("424242".into()),
                ..Default::default()
            };
            assert!(
                t.problems(false).is_empty(),
                "{good}: {:?}",
                t.problems(false)
            );
        }
    }

    #[test]
    fn test_mode_matches_globs_and_is_refused_on_production() {
        let mut t = TestModeConfig::default();
        assert!(t.problems(true).is_empty(), "off is fine anywhere");
        assert_eq!(t.code_for("a+test@acme.com"), None);
        t.apply_env(&env_of(&[
            ("TEST_MODE_IDENTIFIERS", "*+test@acme.com, qa@example.com"),
            ("TEST_MODE_CODE", "424242"),
        ]));
        assert!(t.is_enabled());
        assert!(t.problems(false).is_empty(), "{:?}", t.problems(false));
        assert_eq!(t.code_for("Ana+Test@Acme.com"), Some("424242"));
        assert_eq!(t.code_for("+test@acme.com"), Some("424242"));
        assert_eq!(t.code_for("qa@example.com"), Some("424242"));
        for other in [
            "ana@acme.com",
            "ana+test@acme.com.evil.example",
            "ana+test@acme.co",
            "xqa@example.com",
        ] {
            assert_eq!(t.code_for(other), None, "{other}");
        }
        assert_eq!(t.problems(true).len(), 1);
        assert!(t.problems(true)[0].contains("production"));

        for (code, ids) in [
            ("12345", vec!["*@x.example"]),
            ("abcdef", vec!["*@x.example"]),
            ("123456", vec!["*"]),
            ("123456", vec!["a@b@c"]),
            ("123456", vec!["*@*"]),
        ] {
            let bad = TestModeConfig {
                identifiers: ids.iter().map(|s| s.to_string()).collect(),
                code: Some(code.into()),
                ..Default::default()
            };
            assert!(!bad.problems(false).is_empty(), "{code} {ids:?}");
        }
        let parsed: Config = toml::from_str(&format!(
            "{BASE}\n[test_mode]\nidentifiers = [\"*+test@example.com\"]\ncode = \"000000\"\n"
        ))
        .expect("config parses");
        assert_eq!(
            parsed.test_mode.code_for("a+test@example.com"),
            Some("000000")
        );
    }

    #[test]
    fn loopback_http_issuer_is_off_by_default_and_refused_on_production() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert!(!c.test_mode.allow_loopback_http_issuer);
        assert!(!c.loopback_http_issuer_allowed());
        assert!(c.messaging_problems().is_empty());

        let mut t = TestModeConfig::default();
        t.apply_env(&env_of(&[(
            "TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER",
            "maybe",
        )]));
        assert!(!t.allow_loopback_http_issuer, "a typo flips nothing");
        t.apply_env(&env_of(&[("TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER", "true")]));
        assert!(t.allow_loopback_http_issuer);
        assert!(t.problems(false).is_empty(), "{:?}", t.problems(false));
        let on_production = t.problems(true);
        assert_eq!(on_production.len(), 1, "{on_production:?}");
        assert!(on_production[0].contains("production"));

        let mut c: Config = toml::from_str(&format!(
            "{BASE}\n[test_mode]\nallow_loopback_http_issuer = true\n"
        ))
        .expect("config parses");
        assert!(c.loopback_http_issuer_allowed());
        assert!(c.messaging_problems().is_empty());
        c.deployment.name = Some(DeploymentName::Production);
        assert!(!c.loopback_http_issuer_allowed(), "never on production");
        assert!(!c.messaging_problems().is_empty(), "boot refuses it");
    }

    #[test]
    fn mfa_challenge_ttl_defaults_to_five_minutes_and_can_be_set() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert_eq!(c.security.mfa_challenge_ttl_secs, 300);
        let c: Config =
            toml::from_str(&BASE.replace("[security]", "[security]\nmfa_challenge_ttl_secs = 7"))
                .expect("config parses");
        assert_eq!(c.security.mfa_challenge_ttl_secs, 7);
    }

    #[test]
    fn native_client_ids_take_comma_separated_lists() {
        let mut c: Config = toml::from_str(BASE).expect("base config parses");
        c.social.apply_env(&env_of(&[
            (
                "APPLE_BUNDLE_ID",
                " com.example.app, com.example.app.dev ,,com.example.app",
            ),
            (
                "GOOGLE_IOS_CLIENT_ID",
                "ios-1.apps.example,ios-2.apps.example",
            ),
            ("GOOGLE_ANDROID_CLIENT_ID", "android-1.apps.example"),
        ]));
        assert_eq!(
            c.social.apple.native_client_ids,
            ["com.example.app", "com.example.app.dev"]
        );
        assert_eq!(
            c.social.google.native_client_ids,
            [
                "ios-1.apps.example",
                "ios-2.apps.example",
                "android-1.apps.example"
            ]
        );
        assert!(c.social.apple.is_enabled() && c.social.google.is_enabled());
    }

    #[test]
    fn social_settings_come_from_toml_and_the_environment() {
        let toml_text = format!(
            "{BASE}\n[social.apple]\nenabled = false\nnative_client_ids = [\"toml.bundle\"]\n"
        );
        let mut c: Config = toml::from_str(&toml_text).expect("config parses");
        // Off unless configured: no `enabled` and no client id is off.
        assert!(!c.social.google.is_enabled() && c.social.google.audiences().is_empty());
        assert!(!c.social.apple.is_enabled());
        assert_eq!(c.social.apple.audiences(), ["toml.bundle"]);
        // The issuer override is not a setting.
        let with_issuer =
            format!("{BASE}\n[social.google]\nissuer_override = \"https://evil.example\"\n");
        let parsed: Config = toml::from_str(&with_issuer).expect("config parses");
        assert_eq!(
            parsed.social.issuer(crate::SocialProvider::Google),
            "https://accounts.google.com"
        );

        let env = env_of(&[
            ("GOOGLE_CLIENT_ID", " web-id "),
            ("GOOGLE_IOS_CLIENT_ID", "ios-id"),
            ("GOOGLE_ANDROID_CLIENT_ID", "web-id"),
            ("APPLE_CLIENT_ID", "services.id"),
            ("APPLE_BUNDLE_ID", "  "),
            ("SOCIAL_APPLE_ENABLED", "true"),
            ("SOCIAL_GOOGLE_ENABLED", "No"),
        ]);
        c.social.apply_env(&env);
        // Web id first, then the native ones, no repeats, trimmed.
        assert_eq!(c.social.google.audiences(), ["web-id", "ios-id"]);
        assert_eq!(c.social.google.web_client(), Some("web-id"));
        assert!(!c.social.google.is_enabled());
        // A blank variable changes nothing; the web id is added to the toml's native list.
        assert_eq!(c.social.apple.audiences(), ["services.id", "toml.bundle"]);
        assert!(c.social.apple.is_enabled());
        assert_eq!(
            c.social.issuer(crate::SocialProvider::Apple),
            "https://appleid.apple.com"
        );
    }

    #[test]
    fn loopback_host_is_not_checked() {
        let mut c = prod_config();
        c.cors.allowed_origins.clear();
        c.jwt.issuer = "http://localhost:3005".into();
        assert_eq!(c.validate_with_env("127.0.0.1", &no_env), Ok(()));
    }

    #[test]
    fn empty_cors_fails() {
        let mut c = prod_config();
        c.cors.allowed_origins.clear();
        let err = c.validate_with_env("0.0.0.0", &no_env).unwrap_err();
        assert!(err.contains("CORS"), "{err}");
    }

    #[test]
    fn wildcard_cors_fails() {
        let mut c = prod_config();
        c.cors.allowed_origins = vec!["https://app.example.com".into(), "*".into()];
        let err = c.validate_with_env("0.0.0.0", &no_env).unwrap_err();
        assert!(err.contains("CORS"), "{err}");
    }

    #[test]
    fn cache_enabled_without_url_fails() {
        let mut c = prod_config();
        c.cache.url.clear();
        let err = c.validate_with_env("0.0.0.0", &no_env).unwrap_err();
        assert!(err.contains("cache"), "{err}");
    }

    #[test]
    fn cache_url_from_env_satisfies_check() {
        let mut c = prod_config();
        c.cache.url.clear();
        for key in ["DRAGONFLY_URL", "REDIS_URL"] {
            let env = env_of(&[(key, "redis://cache:6379")]);
            assert_eq!(c.validate_with_env("0.0.0.0", &env), Ok(()), "{key}");
        }
        let empty = env_of(&[("DRAGONFLY_URL", "")]);
        assert!(c.validate_with_env("0.0.0.0", &empty).is_err());
    }

    #[test]
    fn cache_disabled_needs_no_url() {
        let mut c = prod_config();
        c.cache.enabled = false;
        c.cache.url.clear();
        assert_eq!(c.validate_with_env("0.0.0.0", &no_env), Ok(()));
    }

    #[test]
    fn localhost_issuer_fails() {
        let mut c = prod_config();
        c.jwt.issuer = "http://localhost:3005".into();
        let err = c.validate_with_env("0.0.0.0", &no_env).unwrap_err();
        assert!(err.contains("issuer"), "{err}");
    }

    #[test]
    fn all_problems_are_reported_together() {
        let mut c = prod_config();
        c.cors.allowed_origins.clear();
        c.cache.url.clear();
        c.jwt.issuer = "http://localhost:3005".into();
        assert_eq!(c.problems_with_env("0.0.0.0", &no_env).len(), 3);
    }

    #[test]
    fn missing_master_keys_fail_closed() {
        let c = prod_config();
        let none = |_: &str| None;
        let err = c.validate_with_env("0.0.0.0", &none).unwrap_err();
        assert!(err.contains("SECRETS_MASTER_KEYS is not set"), "{err}");
        let blank = env_of(&[("SECRETS_MASTER_KEYS", "  ")]);
        assert!(c.validate_with_env("0.0.0.0", &blank).is_err());
        // A loopback run is not checked, and LULLABY_ALLOW_INSECURE downgrades it.
        assert_eq!(c.validate_with_env("127.0.0.1", &none), Ok(()));
        let allowed = |k: &str| (k == "LULLABY_ALLOW_INSECURE").then(|| "1".to_string());
        assert_eq!(c.validate_with_env("0.0.0.0", &allowed), Ok(()));
        // Three are missing in `allowed`: SECRETS_MASTER_KEYS, PROTECTION_KEY and DEPLOYMENT_NAME
        // (PEER_CONSOLE_URL is optional).
        assert_eq!(c.problems_with_env("0.0.0.0", &allowed).len(), 3);
    }

    #[test]
    fn production_boot_without_the_protection_key_fails() {
        let c = prod_config();
        // Everything else is right; only PROTECTION_KEY is missing, blank or short.
        let only_master = |k: &str| (k == "SECRETS_MASTER_KEYS").then(|| TEST_KEYS.to_string());
        let err = c.validate_with_env("0.0.0.0", &only_master).unwrap_err();
        assert!(err.contains("PROTECTION_KEY is not set"), "{err}");
        let blank = env_of(&[("PROTECTION_KEY", "   ")]);
        assert!(c.validate_with_env("0.0.0.0", &blank).is_err());
        let short = env_of(&[("PROTECTION_KEY", "SHORTSECRETVALUE")]);
        let err = c.validate_with_env("0.0.0.0", &short).unwrap_err();
        assert!(err.contains("PROTECTION_KEY is too short"), "{err}");
        assert!(!err.contains("SHORTSECRETVALUE"), "{err}");
        // A correct key passes; a loopback run (dev, tests) is not checked.
        assert_eq!(c.validate_with_env("0.0.0.0", &no_env), Ok(()));
        let none = |_: &str| None;
        assert_eq!(c.validate_with_env("127.0.0.1", &none), Ok(()));
    }

    #[test]
    fn protection_key_reads_the_env_without_printing_it() {
        let none = |_: &str| None;
        assert_eq!(protection_key(&none), Ok(None));
        let blank = |_: &str| Some("  ".to_string());
        assert_eq!(protection_key(&blank), Ok(None));
        let padded = |_: &str| Some(format!("  {TEST_PROTECTION_KEY}\n"));
        assert_eq!(
            protection_key(&padded),
            Ok(Some(TEST_PROTECTION_KEY.as_bytes().to_vec()))
        );
        let short = |_: &str| Some("SHORTSECRETVALUE".to_string());
        let err = protection_key(&short).unwrap_err();
        assert!(!err.contains("SHORTSECRETVALUE"), "{err}");
    }

    #[test]
    fn malformed_master_keys_are_reported_without_the_value() {
        let c = prod_config();
        let env = env_of(&[("SECRETS_MASTER_KEYS", "k1:not-a-key-SUPERSECRETVALUE")]);
        let err = c.validate_with_env("0.0.0.0", &env).unwrap_err();
        assert!(err.contains("SECRETS_MASTER_KEYS is invalid"), "{err}");
        assert!(!err.contains("SUPERSECRETVALUE"), "{err}");
    }

    /// `no_env` with the two deployment variables replaced by the given ones (or absent).
    fn env_with_deployment(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| {
            if matches!(k, "DEPLOYMENT_NAME" | "PEER_CONSOLE_URL") {
                return owned.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            }
            no_env(k)
        }
    }

    #[test]
    fn public_bind_needs_deployment_name_and_an_https_peer_when_one_is_set() {
        let c = prod_config();
        // Neither set: the name is reported, with the fix named, and the boot is refused. The peer
        // is optional (one deployment is enough).
        let neither = env_with_deployment(&[]);
        let problems = c.problems_with_env("0.0.0.0", &neither);
        assert!(
            problems.iter().any(|p| p.contains("DEPLOYMENT_NAME")),
            "{problems:?}"
        );
        assert!(
            !problems.iter().any(|p| p.contains("PEER_CONSOLE_URL")),
            "{problems:?}"
        );
        for name in ["development", "production"] {
            let alone = env_with_deployment(&[("DEPLOYMENT_NAME", name)]);
            assert_eq!(c.validate_with_env("0.0.0.0", &alone), Ok(()), "{name}");
        }
        let err = c.validate_with_env("0.0.0.0", &neither).unwrap_err();
        assert!(err.contains("DEPLOYMENT_NAME"), "{err}");
        // A name that is neither `development` nor `production` is refused; blank is unset.
        for bad in ["staging", "prod", "", "  "] {
            let env = env_with_deployment(&[
                ("DEPLOYMENT_NAME", bad),
                ("PEER_CONSOLE_URL", "https://devauth.example.com"),
            ]);
            let problems = c.problems_with_env("0.0.0.0", &env);
            assert!(
                problems.iter().any(|p| p.contains("DEPLOYMENT_NAME")),
                "{bad:?}: {problems:?}"
            );
            assert!(
                !problems.iter().any(|p| p.contains("PEER_CONSOLE_URL")),
                "{problems:?}"
            );
        }
        // A peer that is set must be an https URL with a host and no credentials.
        for bad in [
            "http://devauth.example.com",
            "devauth.example.com",
            "https://",
            "https://user:pw@devauth.example.com",
            "https://dev auth.example.com",
            "ftp://devauth.example.com",
        ] {
            let env = env_with_deployment(&[
                ("DEPLOYMENT_NAME", "production"),
                ("PEER_CONSOLE_URL", bad),
            ]);
            let problems = c.problems_with_env("0.0.0.0", &env);
            assert!(
                problems.iter().any(|p| p.contains("PEER_CONSOLE_URL")),
                "{bad:?}: {problems:?}"
            );
            assert!(
                !problems.iter().any(|p| p.contains("DEPLOYMENT_NAME")),
                "{problems:?}"
            );
        }
        // Both right: quiet, for either name.
        for name in ["development", "production"] {
            let env = env_with_deployment(&[
                ("DEPLOYMENT_NAME", name),
                ("PEER_CONSOLE_URL", "https://devauth.example.com/"),
            ]);
            assert_eq!(c.validate_with_env("0.0.0.0", &env), Ok(()), "{name}");
        }
        // A loopback run is not checked, and LULLABY_ALLOW_INSECURE downgrades the refusal.
        assert_eq!(c.validate_with_env("127.0.0.1", &neither), Ok(()));
        let allow = |k: &str| {
            (k == "LULLABY_ALLOW_INSECURE")
                .then(|| "1".to_string())
                .or_else(|| neither(k))
        };
        assert_eq!(c.validate_with_env("0.0.0.0", &allow), Ok(()));
    }

    #[test]
    fn unset_deployment_name_is_dev_marker() {
        let none = |_: &str| None;
        let unset = DeploymentConfig::from_env(&none);
        assert_eq!(unset.name, None);
        assert_eq!(unset.effective_name(), DeploymentName::Development);
        assert_eq!(unset.key_marker(), "dev");
        assert_eq!(unset.peer_console_url, None);
        let dev = DeploymentConfig::from_env(&env_of(&[("DEPLOYMENT_NAME", " Development ")]));
        assert_eq!(dev.name, Some(DeploymentName::Development));
        assert_eq!(dev.key_marker(), "dev");
        let prod = DeploymentConfig::from_env(&env_of(&[
            ("DEPLOYMENT_NAME", "production"),
            ("PEER_CONSOLE_URL", " https://devauth.example.com "),
        ]));
        assert_eq!(prod.name, Some(DeploymentName::Production));
        assert_eq!(prod.key_marker(), "live");
        assert_eq!(
            prod.peer_console_url.as_deref(),
            Some("https://devauth.example.com")
        );
        // A name nobody defined is not production: it reads as unset (the public-bind check
        // refuses it; a loopback run keeps the dev marker).
        let odd = DeploymentConfig::from_env(&env_of(&[("DEPLOYMENT_NAME", "prod")]));
        assert_eq!(odd.name, None);
        assert_eq!(odd.key_marker(), "dev");
        // The two names point at each other.
        assert_eq!(
            DeploymentName::Development.peer(),
            DeploymentName::Production
        );
        assert_eq!(
            DeploymentName::Production.peer(),
            DeploymentName::Development
        );
    }

    #[test]
    fn revoke_flag_gates_production_only_and_never_boot() {
        let none = |_: &str| None;
        let unset = DeploymentConfig::from_env(&none);
        assert!(!unset.signing_key_revoke_enabled);
        assert!(unset.revoke_allowed(), "an unset name is not production");
        let prod = |flag: Option<&str>| {
            let mut pairs = vec![("DEPLOYMENT_NAME", "production")];
            if let Some(f) = flag {
                pairs.push(("SIGNING_KEY_REVOKE_ENABLED", f));
            }
            DeploymentConfig::from_env(&env_of(&pairs))
        };
        assert!(!prod(None).revoke_allowed());
        for off in ["0", "", "no", "false-ish", "2"] {
            assert!(!prod(Some(off)).revoke_allowed(), "{off:?}");
        }
        for on in ["1", " 1 ", "true", "TRUE"] {
            assert!(prod(Some(on)).revoke_allowed(), "{on:?}");
        }
        let dev = DeploymentConfig::from_env(&env_of(&[("DEPLOYMENT_NAME", "development")]));
        assert!(dev.revoke_allowed());

        // The flag is not a boot setting: the public-bind validation answers the same with it
        // set, unset or malformed.
        let answer = |flag: Option<&'static str>| {
            let c = prod_config();
            let env = move |k: &str| match (k, flag) {
                ("SIGNING_KEY_REVOKE_ENABLED", Some(v)) => Some(v.to_string()),
                _ => env_with_deployment(&[
                    ("DEPLOYMENT_NAME", "production"),
                    ("PEER_CONSOLE_URL", "https://devauth.example.com"),
                ])(k),
            };
            c.validate_with_env("0.0.0.0", &env)
        };
        assert_eq!(answer(None), answer(Some("1")));
        assert_eq!(answer(None), answer(Some("garbage")));
    }

    #[test]
    fn allow_insecure_downgrades_error() {
        let mut c = prod_config();
        c.cors.allowed_origins.clear();
        let env = env_of(&[("LULLABY_ALLOW_INSECURE", "1")]);
        assert_eq!(c.validate_with_env("0.0.0.0", &env), Ok(()));
        assert_eq!(c.problems_with_env("0.0.0.0", &env).len(), 1);
        assert!(allow_insecure(&env));
    }

    #[test]
    fn allow_insecure_requires_explicit_truthy_value() {
        let mut c = prod_config();
        c.cors.allowed_origins.clear();
        for v in ["0", "", "yes", "false"] {
            let env = env_of(&[("LULLABY_ALLOW_INSECURE", v)]);
            assert!(c.validate_with_env("0.0.0.0", &env).is_err(), "{v:?}");
        }
    }

    #[test]
    fn database_section_defaults() {
        let c: Config = toml::from_str(BASE).expect("parses");
        assert_eq!(
            c.database,
            DatabaseConfig {
                max_connections: 20,
                min_connections: 1,
                acquire_timeout_secs: 5,
                idle_timeout_secs: 600,
                max_lifetime_secs: 1800,
            }
        );
    }

    #[test]
    fn database_section_partial_toml() {
        let src = format!("{BASE}\n[database]\nmax_connections = 50\nidle_timeout_secs = 60\n");
        let c: Config = toml::from_str(&src).expect("parses");
        assert_eq!(c.database.max_connections, 50);
        assert_eq!(c.database.idle_timeout_secs, 60);
        assert_eq!(c.database.min_connections, 1);
        assert_eq!(c.database.max_lifetime_secs, 1800);
    }

    #[test]
    fn database_env_overrides_toml() {
        let mut db = DatabaseConfig::default();
        let env = env_of(&[
            ("DATABASE_MAX_CONNECTIONS", "40"),
            ("DATABASE_MIN_CONNECTIONS", "2"),
            ("DATABASE_ACQUIRE_TIMEOUT_SECS", "3"),
            ("DATABASE_IDLE_TIMEOUT_SECS", "120"),
            ("DATABASE_MAX_LIFETIME_SECS", "900"),
        ]);
        db.apply_env(&env).expect("valid overrides");
        assert_eq!(
            db,
            DatabaseConfig {
                max_connections: 40,
                min_connections: 2,
                acquire_timeout_secs: 3,
                idle_timeout_secs: 120,
                max_lifetime_secs: 900,
            }
        );
    }

    #[test]
    fn database_env_rejects_bad_values() {
        for pairs in [
            [("DATABASE_MAX_CONNECTIONS", "lots")],
            [("DATABASE_MAX_CONNECTIONS", "0")],
            [("DATABASE_MIN_CONNECTIONS", "99")],
            [("DATABASE_ACQUIRE_TIMEOUT_SECS", "0")],
        ] {
            let mut db = DatabaseConfig::default();
            assert!(db.apply_env(&env_of(&pairs)).is_err(), "{pairs:?}");
        }
    }

    #[test]
    fn webauthn_defaults_when_section_absent() {
        let c: Config = toml::from_str(BASE).expect("base config parses");
        assert_eq!(c.webauthn.rp_id, "localhost");
        assert_eq!(c.webauthn.rp_name, None);
        assert_eq!(
            c.webauthn.origins,
            vec!["http://localhost:3005".to_string()]
        );
        assert!(c.webauthn.android_apk_key_hashes.is_empty());
        assert!(c.webauthn.allow_subdomains);
        assert!(c.webauthn.require_user_verification);
    }

    #[test]
    fn webauthn_section_parses() {
        let toml_src = format!(
            "{BASE}\n[webauthn]\nrp_id = \"lullaby.test\"\norigins = [\"https://lullaby.test\"]\n\
             android_apk_key_hashes = [\"AA:BB\"]\nallow_subdomains = false\n"
        );
        let c: Config = toml::from_str(&toml_src).expect("config parses");
        assert_eq!(c.webauthn.rp_id, "lullaby.test");
        assert_eq!(c.webauthn.origins, vec!["https://lullaby.test".to_string()]);
        assert_eq!(c.webauthn.android_apk_key_hashes, vec!["AA:BB".to_string()]);
        assert!(!c.webauthn.allow_subdomains);
        assert!(c.webauthn.require_user_verification);
    }

    #[test]
    fn webauthn_env_overrides() {
        let mut w = WebauthnConfig::default();
        w.apply_env(&env_of(&[
            ("WEBAUTHN_RP_ID", "lullaby.test"),
            ("WEBAUTHN_RP_NAME", "Lullaby"),
            (
                "WEBAUTHN_RP_ORIGINS",
                "https://lullaby.test, https://auth.lullaby.test,",
            ),
            ("WEBAUTHN_ANDROID_APK_KEY_HASHES", "AA:BB,CC:DD"),
            ("WEBAUTHN_ALLOW_SUBDOMAINS", "false"),
        ]));
        assert_eq!(w.rp_id, "lullaby.test");
        assert_eq!(w.rp_name.as_deref(), Some("Lullaby"));
        assert_eq!(
            w.origins,
            vec![
                "https://lullaby.test".to_string(),
                "https://auth.lullaby.test".to_string()
            ]
        );
        assert_eq!(w.android_apk_key_hashes.len(), 2);
        assert!(!w.allow_subdomains);
    }

    #[test]
    fn webauthn_env_unset_keeps_config() {
        let mut w = WebauthnConfig::default();
        w.apply_env(&no_env);
        assert_eq!(w.rp_id, "localhost");
        assert_eq!(w.origins, default_webauthn_origins());
    }

    /// No product name is built in: the passkey prompt, like the mails and the authenticator
    /// app, shows `[branding] product_name` (default `Lullaby`) unless `rp_name` says otherwise.
    #[test]
    fn the_passkey_name_follows_the_product_name() {
        let mut c: Config = toml::from_str(BASE).expect("base config parses");
        assert_eq!(c.branding.product_name, "Lullaby");
        c.apply_branding_defaults();
        assert_eq!(c.webauthn.rp_name.as_deref(), Some("Lullaby"));

        let mut c: Config =
            toml::from_str(&format!("{BASE}\n[branding]\nproduct_name = \"Acme ID\"\n")).unwrap();
        c.apply_branding_defaults();
        assert_eq!(c.webauthn.rp_name.as_deref(), Some("Acme ID"));

        let mut c: Config = toml::from_str(&format!(
            "{BASE}\n[branding]\nproduct_name = \"Acme ID\"\n[webauthn]\nrp_name = \"Acme\"\n"
        ))
        .unwrap();
        c.apply_branding_defaults();
        assert_eq!(c.webauthn.rp_name.as_deref(), Some("Acme"));
    }

    /// The development `log` providers are refused outright on the production deployment and
    /// reported as an insecure setting on any public bind.
    #[test]
    fn log_providers_are_refused_in_production() {
        let mut c = prod_config();
        c.sms.enabled = true;
        c.sms.provider = Some(crate::sms::SmsProviderKind::Log);
        c.email.provider = Some(crate::email::EmailProviderKind::Log);
        c.email.from_email = "no-reply@example.com".into();
        assert!(
            c.messaging_problems().is_empty(),
            "{:?}",
            c.messaging_problems()
        );

        let problems = c.problems_with_env("0.0.0.0", &no_env).join("; ");
        assert!(problems.contains("sms.provider is \"log\""), "{problems}");
        assert!(problems.contains("email.provider is \"log\""), "{problems}");
        assert!(c.problems_with_env("127.0.0.1", &no_env).is_empty());

        c.deployment.name = Some(DeploymentName::Production);
        let problems = c.messaging_problems().join("; ");
        assert!(problems.contains("sms.provider = \"log\""), "{problems}");
        assert!(problems.contains("email.provider = \"log\""), "{problems}");
    }

    /// An enabled provider without what it needs refuses boot; email that is off checks nothing.
    #[test]
    fn a_provider_without_its_settings_refuses_boot() {
        let mut c = prod_config();
        assert!(c.messaging_problems().is_empty());
        c.email.provider = Some(crate::email::EmailProviderKind::Smtp);
        let problems = c.messaging_problems().join("; ");
        assert!(problems.contains("SMTP_HOST"), "{problems}");
        assert!(problems.contains("EMAIL_FROM"), "{problems}");
        c.email.smtp.host = "smtp.example.com".into();
        c.email.from_email = "no-reply@example.com".into();
        assert!(c.messaging_problems().is_empty());
        c.email.smtp.security = crate::email::SmtpSecurity::None;
        assert!(c.messaging_problems()[0].contains("loopback"));
        c.email.smtp.host = "127.0.0.1".into();
        assert!(c.messaging_problems().is_empty());

        c.branding.product_name = "Acme: ID".into();
        assert!(c.messaging_problems()[0].contains("colon"));
    }

    /// A Resend key alone still selects Resend; `EMAIL_PROVIDER` picks another, and an unknown
    /// name is refused rather than ignored.
    #[test]
    fn email_provider_selection() {
        let mut e = crate::email::EmailConfig::default();
        assert_eq!(e.effective_provider(), None);
        e.apply_env(&env_of(&[("RESEND_API_KEY", "re_test")]));
        assert_eq!(
            e.effective_provider(),
            Some(crate::email::EmailProviderKind::Resend)
        );
        e.apply_env(&env_of(&[
            ("EMAIL_PROVIDER", "smtp"),
            ("SMTP_HOST", "mail.example.com"),
            ("SMTP_PORT", "2525"),
            ("SMTP_SECURITY", "tls"),
            ("SMTP_USERNAME", "u"),
            ("SMTP_PASSWORD", "p"),
            ("EMAIL_FROM", "id@example.com"),
            ("EMAIL_FROM_NAME", "Acme"),
        ]));
        assert_eq!(
            e.effective_provider(),
            Some(crate::email::EmailProviderKind::Smtp)
        );
        assert_eq!(e.smtp.effective_port(), 2525);
        assert_eq!(e.smtp.password, "p");
        assert!(e.problems(true).is_empty(), "{:?}", e.problems(true));
        let written = toml::to_string(&e).unwrap();
        assert!(
            !written.contains("re_test") && !written.contains("password"),
            "{written}"
        );

        e.apply_env(&env_of(&[("EMAIL_PROVIDER", "pigeon")]));
        assert!(e.problems(false)[0].contains("pigeon"));
    }

    #[test]
    fn the_config_file_is_found_by_variable_then_beside_the_binary_then_here() {
        let root = std::env::temp_dir().join(format!("lullaby-config-{}", uuid::Uuid::new_v4()));
        let (app, cwd, other) = (root.join("app"), root.join("cwd"), root.join("etc"));
        for d in [&app, &cwd, &other] {
            std::fs::create_dir_all(d).unwrap();
        }
        let none = |_: &str| None;

        // Nothing anywhere: the error names both places tried.
        let err = resolve_config_path(&none, Some(&app), &cwd).unwrap_err();
        assert!(
            err.contains(&app.join("config.toml").display().to_string()),
            "{err}"
        );
        assert!(
            err.contains(&cwd.join("config.toml").display().to_string()),
            "{err}"
        );
        assert!(err.contains("LULLABY_CONFIG"), "{err}");

        // The working directory's.
        std::fs::write(cwd.join("config.toml"), "").unwrap();
        assert_eq!(
            resolve_config_path(&none, Some(&app), &cwd).unwrap(),
            cwd.join("config.toml")
        );
        // Next to the executable wins over the working directory (`/app/lullaby` run from `/`).
        std::fs::write(app.join("config.toml"), "").unwrap();
        assert_eq!(
            resolve_config_path(&none, Some(&app), &cwd).unwrap(),
            app.join("config.toml")
        );

        // A variable wins over both, relative paths from the working directory; one that names a
        // missing file is an error that names it, never a silent fallback.
        std::fs::write(other.join("lullaby.toml"), "").unwrap();
        let named = other.join("lullaby.toml").display().to_string();
        let env = |k: &str| (k == "LULLABY_CONFIG").then(|| named.clone());
        assert_eq!(
            resolve_config_path(&env, Some(&app), &cwd).unwrap(),
            other.join("lullaby.toml")
        );
        let env = |k: &str| (k == "CONFIG_PATH").then(|| "../etc/lullaby.toml".to_string());
        assert_eq!(
            resolve_config_path(&env, Some(&app), &cwd).unwrap(),
            cwd.join("../etc/lullaby.toml")
        );
        let env = |k: &str| (k == "LULLABY_CONFIG").then(|| "/nowhere/config.toml".to_string());
        let err = resolve_config_path(&env, Some(&app), &cwd).unwrap_err();
        assert!(
            err.contains("LULLABY_CONFIG names /nowhere/config.toml"),
            "{err}"
        );

        // A file that cannot be read says which.
        let err = Config::load(root.join("missing.toml"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing.toml"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
