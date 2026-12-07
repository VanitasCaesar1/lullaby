#[cfg(feature = "openfga")]
mod authz_sync;
mod brand_assets;
mod brand_page;
#[cfg(test)]
mod branding_routes_tests;
mod branding_runtime;
mod client_bootstrap;
mod client_ip;
#[cfg(test)]
mod contracts_tests;
mod cookies;
mod deprecation;
#[cfg(test)]
mod developer_tests;
#[cfg(test)]
mod docs_tests;
mod error;
mod error_code;
mod handlers;
#[cfg(test)]
mod jwt_template_routes_tests;
#[cfg(test)]
mod key_lifecycle_tests;
#[cfg(test)]
mod key_ring_tests;
mod log_stream_worker;
#[cfg(test)]
mod log_stream_worker_tests;
#[cfg(test)]
mod log_streams_routes_tests;
mod management_keys;
#[cfg(test)]
mod management_keys_tests;
#[cfg(test)]
mod messaging_routes_tests;
mod messaging_settings;
mod middleware;
mod openapi;
#[cfg(all(test, feature = "openfga"))]
mod openfga_test_server;
#[cfg(test)]
mod own_token_tests;
mod owner_grant;
mod protection;
mod ratelimit;
mod request_limits;
#[cfg(test)]
mod request_limits_tests;
mod route_policy;
mod routes;
#[cfg(test)]
mod routes_tests;
#[cfg(test)]
mod saml_keys_tests;
mod sanitize;
mod scim;
mod scim_worker;
#[cfg(test)]
mod security_flow_tests;
mod security_headers;
mod sign_in_counters;
#[cfg(test)]
mod signing_keys_routes_tests;
#[cfg(test)]
mod signing_keys_tests;
mod sso_binding;
#[cfg(test)]
mod static_routes_tests;
#[cfg(test)]
mod test_http;
#[cfg(test)]
mod test_support;
mod web_session;
#[cfg(test)]
mod web_session_tests;

use lullaby_common::config::{WebauthnConfig, DEFAULT_WEBAUTHN_ORIGIN, DEFAULT_WEBAUTHN_RP_ID};
use lullaby_common::{ConditionalAccessPolicy, Config, PasswordPolicy};
use lullaby_core::{
    EmailOtpService, EmailService, JwtService, SmsService, WebAuthnService, WebhookService,
};
use lullaby_storage::{CacheStore, GeoIpResolver, Storage};
use std::sync::Arc;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub storage: Arc<Storage>,
    pub cache: Arc<CacheStore>,
    pub geoip: Arc<GeoIpResolver>,
    pub jwt_service: Arc<JwtService>,
    /// The signing keys: the active key signs ID tokens and access tokens, every published key
    /// verifies, and the JWKS served at `/.well-known/jwks.json` comes from it. Swapped as a whole
    /// when the `signing_keys` table changes (`lullaby_core::key_ring`).
    pub key_ring: Arc<lullaby_core::KeyRing>,
    /// Every organization's SAML service-provider key: opened keys cached per
    /// organization, emptied by a notification when `saml_sp_keys` changes.
    pub saml_keys: Arc<lullaby_core::SamlKeys>,
    pub webauthn: Arc<WebAuthnService>,
    pub email_service: Arc<EmailService>,
    pub webhook_service: Arc<WebhookService>,
    pub sms_service: Arc<SmsService>,
    pub email_otp_service: Arc<EmailOtpService>,
    pub password_policy: Arc<PasswordPolicy>,
    pub breach_checker: Arc<lullaby_core::BreachChecker>,
    /// Turnstile verifier; `None` when `TURNSTILE_SECRET` is unset (captcha then fails closed).
    pub captcha_verifier: Option<Arc<lullaby_core::TurnstileVerifier>>,
    pub conditional_access: Arc<ConditionalAccessPolicy>,
    pub admin_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `POST /internal/api-keys/verify`: 600 a minute per address, counted apart from the strict
    /// 30 a minute the step-up and erasure routes share (`apikeys:<address>`).
    pub api_key_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `GET /internal/events`: 120 a minute per address (`events:<address>`),
    /// counted apart from the strict 30 a minute the step-up and erasure routes share.
    pub events_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// Items of the bulk directory routes: 5,000 a minute per machine client
    /// (`directory_items`, keyed by client id), on top of the one request each call costs in
    /// `admin_rate_limiter`'s `directory:<address>` bucket.
    pub directory_items_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `/developer/v1/*`, before authentication: 600 a minute per address (`developer:<address>`,
    /// `developer_middleware`).
    pub developer_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `/developer/v1/*`, after authentication: 120 a minute per credential
    /// (`developer_cred:<kind>:<id>`).
    pub developer_credential_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    pub public_rate_limiter: Arc<ratelimit::PublicRateLimiter>,
    /// Signed-in account routes (`protected_routes`), after authentication: 600 a minute per
    /// account (`account`, keyed by user id).
    pub account_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// Sends batches of audit events to a log stream's receiver: the log-stream worker and the
    /// console's `test` route share it (a stub in tests).
    pub log_stream_sink: Arc<dyn lullaby_core::log_stream::Sink>,
    /// The optional OpenFGA mirror's settings (`[openfga]`); `None` when it is not configured,
    /// and then nothing is mirrored and the console's permissions sync page is hidden.
    pub openfga: Option<Arc<lullaby_common::openfga::OpenFgaSettings>>,
    /// DNS and HTTP lookups for organization domain verification (a fake in tests).
    pub domain_probe: Arc<dyn lullaby_core::DomainProbe>,
    /// Keys the HMAC of every address, device and identifier the protection counters hold
    /// (`PROTECTION_KEY`; random per process on a run without it).
    pub protection_key: Arc<protection::ProtectionKey>,
    /// Which email and SMS provider each channel runs on, and where it comes from
    /// (`messaging_settings`).
    pub messaging: Arc<messaging_settings::Runtime>,
    /// The deployment's branding as the console saved it (`branding_runtime`).
    pub brand: Arc<branding_runtime::BrandRuntime>,
}

impl AppState {
    /// Verify a bearer access token on the request path: its signature and claims
    /// ([`verify_bearer_signature`](Self::verify_bearer_signature)), then that the token was not
    /// revoked by itself. Revoking an access token (`POST /token/revoke`, `/oauth/revoke`, an app's
    /// access withdrawn, an account's tokens revoked) marks its `tokens` record, and this refuses
    /// it on every route at once, while its session may live on. The record is the source of truth
    /// and the bearer routes already read the account and the session from PostgreSQL on every
    /// request, so this is one more primary-key read, not a cache that could lose a revocation.
    ///
    /// - `Err(InvalidToken)`: the token's record is revoked.
    /// - `Err(Storage)`: the record could not be read; callers refuse the request (fail closed).
    /// - any other `Err`: as [`verify_bearer_signature`](Self::verify_bearer_signature).
    pub async fn verify_bearer(&self, token: &str) -> lullaby_common::Result<lullaby_core::Claims> {
        let claims = self.verify_bearer_signature(token).await?;
        let token_hash = JwtService::hash_refresh_token(token);
        if self.storage.tokens().is_revoked(&token_hash).await? {
            return Err(lullaby_common::Error::InvalidToken);
        }
        Ok(claims)
    }

    /// [`verify_bearer`](Self::verify_bearer) for a route that is Lullaby's own: the account
    /// routes, `POST /authorize` with a bearer, consent, device approval and the web-session
    /// exchange. It also refuses an *app token*, so only an own token passes.
    ///
    /// An own token is addressed to the issuer, or to a client that is first-party now (the client
    /// is read at verification, so un-flagging a client turns its tokens into app tokens at once).
    /// Every other token was minted for an app through the OAuth endpoints and opens `/userinfo`,
    /// introspection, revocation and token exchange only.
    ///
    /// - `Err(InvalidToken)`: an app token, or as [`verify_bearer`](Self::verify_bearer).
    /// - `Err(Storage)`: the client or the record could not be read; callers refuse the request.
    pub async fn verify_own_bearer(
        &self,
        token: &str,
    ) -> lullaby_common::Result<lullaby_core::Claims> {
        let claims = self.verify_bearer(token).await?;
        match claims.aud.as_deref() {
            Some([one]) if *one == self.config.jwt.issuer => Ok(claims),
            Some([one]) => match self.storage.clients().get(one).await? {
                Some(client) if client.first_party => Ok(claims),
                _ => Err(lullaby_common::Error::InvalidToken),
            },
            _ => Err(lullaby_common::Error::InvalidToken),
        }
    }

    /// The audience of an access token that a direct sign-in or account endpoint mints for
    /// `client_id`: the client's id when it exists and is first-party, otherwise `None` (the
    /// issuer). A token for a third-party client's sign-in is therefore an own token, which the
    /// hosted pages use on Lullaby's own routes; only the OAuth endpoints mint an app token.
    /// A storage error reads as "not first-party" and gives the issuer: the person has just
    /// signed in, and the token never names an app that was not looked up.
    pub(crate) async fn sign_in_audience(&self, client_id: Option<&str>) -> Option<String> {
        let id = client_id?;
        match self.storage.clients().get(id).await {
            Ok(Some(client)) if client.first_party => Some(id.to_string()),
            _ => None,
        }
    }

    /// Verify a bearer access token's signature and claims only, with no revocation check. Only
    /// for a caller that reads the token's `tokens` record itself and refuses a revoked one (token
    /// introspection, `/userinfo`, the machine-client routes, token exchange); everything else uses
    /// [`verify_bearer`](Self::verify_bearer).
    ///
    /// A token naming a `kid` the key ring does not hold may have been signed by a key another
    /// instance added a moment ago: the ring reloads (at most one reload every 5 seconds per
    /// instance, however many such tokens arrive) and the check is retried once.
    /// `verify_access_token` stays the synchronous check over the current snapshot.
    pub async fn verify_bearer_signature(
        &self,
        token: &str,
    ) -> lullaby_common::Result<lullaby_core::Claims> {
        match self.jwt_service.verify_access_token(token) {
            Err(lullaby_common::Error::UnknownKid(_)) => {
                self.key_ring.reload_rate_limited().await;
                self.jwt_service.verify_access_token(token)
            }
            other => other,
        }
    }

    /// [`verify_bearer_signature`](Self::verify_bearer_signature) for an organization M2M token
    /// (`JwtService::verify_org_m2m_token`): the same one rate-limited ring reload and retry on an
    /// unknown `kid`.
    pub async fn verify_org_m2m_bearer(
        &self,
        token: &str,
    ) -> lullaby_common::Result<lullaby_core::OrgM2mClaims> {
        match self.jwt_service.verify_org_m2m_token(token) {
            Err(lullaby_common::Error::UnknownKid(_)) => {
                self.key_ring.reload_rate_limited().await;
                self.jwt_service.verify_org_m2m_token(token)
            }
            other => other,
        }
    }
}

// Backwards compatibility alias
impl AppState {
    /// What `messaging_settings::apply` works on.
    pub fn messaging_targets(&self) -> messaging_settings::Targets<'_> {
        messaging_settings::Targets {
            config: &self.config,
            storage: &self.storage,
            email: &self.email_service,
            sms: &self.sms_service,
            runtime: &self.messaging,
        }
    }

    pub fn jwt(&self) -> &JwtService {
        &self.jwt_service
    }

    /// A user's global roles for the token's `global_roles` claim, from `user_global_roles`.
    /// An unreadable list is empty (logged by the store).
    ///
    /// NOTE: this is a claim for client UIs, not an authorization gate. Do not use it for
    /// security decisions (see `impersonate.rs`, which reads the authoritative user record).
    pub async fn resolve_global_roles(&self, user_id: uuid::Uuid) -> Vec<String> {
        self.storage
            .rbac()
            .get_global_roles(user_id)
            .await
            .unwrap_or_default()
    }
}

/// `lullaby --healthcheck`: GET /health on loopback and exit 0 on 200, 1
/// otherwise. Used by the Docker HEALTHCHECK so the image needs no curl.
async fn healthcheck() -> i32 {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(3005);
    let url = format!("http://127.0.0.1:{port}/health");
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("healthcheck: cannot build http client: {e}");
            return 1;
        }
    };
    match client.get(&url).send().await {
        Ok(res) if res.status() == reqwest::StatusCode::OK => 0,
        Ok(res) => {
            eprintln!("healthcheck: {url} returned {}", res.status());
            1
        }
        Err(e) => {
            eprintln!("healthcheck: {url} unreachable: {e}");
            1
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        std::process::exit(healthcheck().await);
    }

    // Uptime counts from here.
    let _ = handlers::admin_stats::started_at();

    // Load .env file (silently ignore if missing)
    let _ = dotenvy::dotenv();

    // Initialize logging: JSON when LOG_FORMAT=json (default in containers, i.e.
    // when PORT is set), pretty otherwise. RUST_LOG filters either way.
    let json_logs = match std::env::var("LOG_FORMAT") {
        Ok(f) => f.eq_ignore_ascii_case("json"),
        Err(_) => std::env::var_os("PORT").is_some(),
    };
    let env_filter = tracing_subscriber::EnvFilter::new(
        std::env::var("RUST_LOG").unwrap_or_else(|_| "info,lullaby=debug".into()),
    );
    if json_logs {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(true)
                    .with_span_list(false),
            )
            .init();
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
    }

    // Load config: the file LULLABY_CONFIG (or CONFIG_PATH) names, else config.toml next to the
    // executable, else in the working directory. The server and every subcommand read the same one.
    let config_path =
        lullaby_common::config::config_path_from_env().map_err(|e| anyhow::anyhow!(e))?;
    let mut config = Config::load(&config_path)?;
    tracing::info!(path = %config_path.display(), "Loaded configuration");
    // A deprecated key or variable is named once, at boot (docs/designs/flows-and-contracts.md §4.3).
    deprecation::warn_at_boot(
        lullaby_common::deprecation::Registry::embedded(),
        &std::fs::read_to_string(&config_path).unwrap_or_default(),
        &|k| std::env::var(k).ok(),
    );
    // The web app is served from `static/` beside the configuration file (the repository root, or
    // /app in the image), so the working directory does not matter.
    let static_dir = static_dir_for(&config_path);

    // Override key paths from env (persistent volume: /lullaby/auth-data/keys/)
    if let Ok(keys_dir) = std::env::var("KEYS_PATH") {
        tracing::info!(path = %keys_dir, "Overriding key paths from KEYS_PATH env");
        config.keys.hs256_secret_path = format!("{}/hs256.key", keys_dir);
        config.keys.rsa_private_key_path = format!("{}/rsa_private.pem", keys_dir);
        config.keys.rsa_public_key_path = format!("{}/rsa_public.pem", keys_dir);
    }

    // Bind host: env vars override config (Railway sets PORT). Default to 0.0.0.0
    // in containers (Railway, Docker) so the proxy can reach us.
    let host = std::env::var("HOST").unwrap_or_else(|_| {
        if std::env::var("PORT").is_ok() {
            "0.0.0.0".to_string()
        } else {
            config.server.host.clone()
        }
    });

    // Fail closed: a service on a public interface must not boot with open CORS,
    // a missing cache or a localhost issuer. LULLABY_ALLOW_INSECURE=1 downgrades
    // the error to warnings for local Docker runs.
    if Config::allow_insecure_from_env() {
        tracing::error!(
            "LULLABY_ALLOW_INSECURE is set: production safety checks are downgraded to warnings. \
             Never set this in production."
        );
        for problem in config.production_problems(&host) {
            tracing::warn!(%problem, "insecure configuration allowed by LULLABY_ALLOW_INSECURE");
        }
    }
    if let Some(ldap) = config.ldap.as_ref().filter(|l| l.enabled) {
        if ldap.tls.allow_plaintext && !ldap.tls.starttls && ldap.url.starts_with("ldap://") {
            tracing::warn!(
                "ldap.tls.allow_plaintext is true: the LDAP service account password and every \
                 user's password cross the network in clear text"
            );
        }
    }
    if let Err(msg) = config.validate_for_production(&host) {
        tracing::error!("{msg}");
        anyhow::bail!(msg);
    }
    // Branding and the SMS and email providers refuse boot on any bind when they cannot work
    // (a provider without its credentials, an unknown name, a `log` provider on production).
    let messaging = config.messaging_problems();
    if !messaging.is_empty() {
        let msg = format!(
            "refusing to start with this messaging configuration: {}",
            messaging.join("; ")
        );
        tracing::error!("{msg}");
        anyhow::bail!(msg);
    }
    tracing::info!(
        deployment = config.deployment.effective_name().as_str(),
        named = config.deployment.name.is_some(),
        "Deployment identity"
    );

    // Initialize PostgreSQL storage
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| config.storage.database_url.clone());
    // The one place the master keys are read: SECRETS_MASTER_KEYS (first entry active). Unset
    // means values are stored as they are (production validation above already refused that
    // unless LULLABY_ALLOW_INSECURE=1); a malformed list is always fatal, never a silent downgrade.
    let secret_box = lullaby_common::SecretBox::from_env()
        .map_err(|e| anyhow::anyhow!("SECRETS_MASTER_KEYS is invalid: {e}"))?;
    if secret_box.is_enabled() {
        tracing::info!(
            active_kid = secret_box.active_kid().unwrap_or_default(),
            kids = secret_box.kids().len(),
            "Secrets at rest: encryption enabled"
        );
    } else {
        tracing::warn!("SECRETS_MASTER_KEYS is not set: TOTP, backup-code, webhook and SSO secrets are stored as plaintext");
    }
    // PROTECTION_KEY keys the protection counters. Production validation above refused a missing
    // or short one on a public bind; a short key is fatal anywhere, as a malformed master key is.
    let protection_key =
        match lullaby_common::config::protection_key_from_env().map_err(|e| anyhow::anyhow!(e))? {
            Some(bytes) => {
                protection::ProtectionKey::from_bytes(bytes).map_err(|e| anyhow::anyhow!(e))?
            }
            None => {
                tracing::warn!(
                    "PROTECTION_KEY is not set: using a random key for this process, so the \
                 stuffing counters reset on every restart"
                );
                protection::ProtectionKey::random()
            }
        };
    let storage = Storage::connect(&database_url, &config.database)
        .await?
        .with_secret_box(Arc::new(secret_box));
    tracing::info!("Connected to PostgreSQL");

    // `lullaby grant-owner <email>`: promote an account to console Owner and exit (the first
    // Owner of a new deployment). See `owner_grant`.
    if std::env::args().nth(1).as_deref() == Some("grant-owner") {
        let Some(email) = std::env::args().nth(2) else {
            anyhow::bail!("usage: lullaby grant-owner <email>");
        };
        let (ok, line) = owner_grant::grant_owner(&storage, &email).await?.report();
        println!("{line}");
        std::process::exit(if ok { 0 } else { 1 });
    }

    // Initialize JWT service
    // Priority: JWT_SECRET env var (base64) > file path > in-memory (ephemeral)
    let mut jwt_service = if let Ok(secret_b64) = std::env::var("JWT_SECRET") {
        // Decode base64 secret from env var — survives container restarts
        use base64::Engine;
        let secret = base64::engine::general_purpose::STANDARD
            .decode(secret_b64.trim())
            .map_err(|e| anyhow::anyhow!("JWT_SECRET is not valid base64: {}", e))?;
        if secret.len() < 32 {
            anyhow::bail!("JWT_SECRET must decode to at least 32 bytes");
        }
        tracing::info!("Loaded HS256 secret from JWT_SECRET env var");
        JwtService::with_secret(
            secret,
            config.jwt.issuer.clone(),
            config.jwt.access_token_ttl_secs,
            config.jwt.refresh_token_ttl_secs,
            config.jwt.mobile_refresh_token_ttl_secs,
        )
    } else if !config.keys.hs256_secret_path.is_empty() {
        let secret = JwtService::load_or_generate_secret(&config.keys.hs256_secret_path)?;
        JwtService::with_secret(
            secret,
            config.jwt.issuer.clone(),
            config.jwt.access_token_ttl_secs,
            config.jwt.refresh_token_ttl_secs,
            config.jwt.mobile_refresh_token_ttl_secs,
        )
    } else {
        tracing::warn!("No HS256 secret configured — tokens will not survive restarts");
        JwtService::new(
            config.jwt.issuer.clone(),
            config.jwt.access_token_ttl_secs,
            config.jwt.refresh_token_ttl_secs,
            config.jwt.mobile_refresh_token_ttl_secs,
        )
    };

    // Initialize the signing key. With SECRETS_MASTER_KEYS the signing_keys table is
    // the source of truth: an empty one imports today's key (RSA_PRIVATE_KEY, else the key file)
    // under its existing kid, and once it has rows an old env key is ignored. Without master keys
    // the process keeps the single key and stores nothing. See `lullaby_core::keys`.
    let public_bind = matches!(host.trim(), "0.0.0.0" | "::" | "[::]");
    let boot_keys = lullaby_core::keys::boot_signing_keys(
        &storage,
        &lullaby_core::keys::BootParams {
            seed_env: std::env::var("RSA_PRIVATE_KEY").ok(),
            key_path: config.keys.rsa_private_key_path.clone(),
            public_key_path: config.keys.rsa_public_key_path.clone(),
            public_bind,
            production: config.deployment.is_production(),
        },
    )
    .await?;
    tracing::info!(
        kid = %boot_keys.signer.kid,
        source = ?boot_keys.source,
        published = boot_keys.jwks.keys.len(),
        "RSA key pair ready for OIDC"
    );
    // Table mode reloads from `signing_keys` (the refresh tasks are started below); single-key
    // mode (no master keys) holds one static key.
    let ring_storage = if boot_keys.source == lullaby_core::keys::BootSource::SingleKey {
        None
    } else {
        Some(Arc::new(storage.clone()))
    };
    let key_ring = lullaby_core::KeyRing::from_boot(ring_storage, &boot_keys);

    // Compute port early — needed for WebAuthn base_url and server bind
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(config.server.port);

    // Initialize WebAuthn service
    // RP ID must be the root domain (example.com) so passkeys work across
    // all subdomains (auth.example.com, api.example.com), the web apps and the
    // native apps. Settings come from [webauthn] and WEBAUTHN_* env vars; the legacy
    // WEBAUTHN_RP_ORIGIN and BASE_URL names still work as fallbacks.
    let webauthn_config =
        resolve_webauthn_config(&config.webauthn, port, &|k| std::env::var(k).ok());
    let webauthn = WebAuthnService::from_config(&webauthn_config)?;
    tracing::info!(
        rp_id = %webauthn.rp_id(),
        origins = webauthn.origin_count(),
        android_origins = webauthn.android_origin_count(),
        "Initialized WebAuthn service"
    );

    // Initialize Email service (the configured provider)
    // Every delivery's outcome goes to the console's status line.
    let delivery_observer: Arc<dyn lullaby_core::DeliveryObserver> =
        Arc::new(messaging_settings::DbObserver::new(storage.messaging()));
    let email_service = Arc::new(
        EmailService::new(config.email.clone(), &config.branding.product_name)
            .with_observer(Arc::clone(&delivery_observer)),
    );
    if let Some(reason) = email_service.setup_error() {
        anyhow::bail!("email provider cannot be set up: {reason}");
    }
    match email_service.provider_name() {
        Some(provider) => tracing::info!(provider, "Initialized email service"),
        None => tracing::info!("Email service disabled (no [email] provider configured)"),
    }

    // Initialize Webhook service — load persistent configs from DB
    let webhook_configs = storage
        .webhooks()
        .list()
        .await
        .map(|list| list.into_iter().map(|(_, c)| c).collect::<Vec<_>>())
        .unwrap_or_default();
    // A client that cannot be built (no readable DNS configuration) is a boot failure: the
    // address filter must never be silently dropped.
    let webhook_service = WebhookService::for_deployment(webhook_configs, &config.deployment)?;
    tracing::info!(
        "Initialized webhook service ({} configs loaded from DB)",
        storage
            .webhooks()
            .list()
            .await
            .map(|l| l.len())
            .unwrap_or(0)
    );

    // Initialize cache (Dragonfly/Redis) — needed by OTP services and rate limiter
    let cache = CacheStore::connect(&config.cache).await;
    let cache_arc = Arc::new(cache);
    tracing::info!(
        "Cache layer initialized (available: {})",
        cache_arc.is_available().await
    );

    // Initialize SMS service (the configured provider) — OTP state stored in Redis
    let sms_service = SmsService::new(config.sms.clone(), &config.branding.product_name)
        .with_cache(Arc::clone(&cache_arc))
        .with_test_mode(config.test_mode.clone())
        .with_observer(delivery_observer);
    if sms_service.is_enabled() {
        sms_service.warmup().await;
        tracing::info!(
            provider = sms_service.provider_name().unwrap_or("none"),
            "Initialized SMS service (phone auth enabled, Redis-backed OTP)"
        );
    } else {
        tracing::info!("SMS service disabled ([sms] is off or has no provider)");
    }

    // Initialize Rate limiter

    // Initialize Email OTP service (the email provider for sending, Redis for pending OTPs)
    let email_otp_service = EmailOtpService::new(
        Arc::clone(&email_service),
        config.sms.otp_expiry_secs, // reuse same TTL as phone OTP (default 300s)
    )
    .with_cache(Arc::clone(&cache_arc))
    .with_test_mode(config.test_mode.clone());
    if config.test_mode.is_enabled() {
        tracing::warn!(
            patterns = config.test_mode.identifiers.len(),
            "Test mode is on: matching addresses get the fixed email code and no email"
        );
    }
    if email_otp_service.is_enabled() {
        tracing::info!("Initialized email OTP service (Redis-backed OTP)");
    } else {
        tracing::info!("Email OTP service disabled (no email provider)");
    }

    // OAuth clients declared in configuration (`[[clients]]`; none by default): every entry is
    // validated first, then each is created or brought back to its declaration. An invalid entry
    // refuses boot.
    let configured = client_bootstrap::bootstrap_clients(
        &storage,
        &config.clients,
        &|k| std::env::var(k).ok(),
        !config.deployment.is_production(),
    )
    .await?;
    tracing::info!(
        count = configured.len(),
        "Configured OAuth clients registered"
    );

    // The optional OpenFGA mirror (`[openfga]`): checked here, its token read from `token_env`.
    // A build without the `openfga` feature refuses the section rather than mirror nothing.
    let openfga = match &config.openfga {
        None => None,
        Some(section) => {
            let settings = section.resolve()?;
            if !cfg!(feature = "openfga") {
                anyhow::bail!(
                    "[openfga] is configured, but this build has no OpenFGA support: build with \
                     `--features openfga` or remove the section"
                );
            }
            Some(Arc::new(settings))
        }
    };

    // JWT audience allow-list: the baseline audiences and every stored client id. Tokens whose
    // `aud` is not in this set fail verification; a client created later is added by its route.
    let audiences = client_bootstrap::load_audiences(&storage, &jwt_service).await?;
    tracing::info!(count = audiences, "Registered JWT audiences");

    // Initialize GeoIP resolver
    let geoip = GeoIpResolver::new("data/GeoLite2-City.mmdb");

    // Extract policy configs before moving config into Arc
    let password_policy = config.password_policy.clone();
    let conditional_access = config.conditional_access.clone();

    // Wire the key ring to JwtService for RS256 access token signing and kid-based verification.
    jwt_service.set_key_ring(Arc::clone(&key_ring));
    tracing::info!("JwtService configured for RS256 access token signing");

    // The web app's cookie session and its same-origin check depend on the issuer being the
    // origin the app is served from. Refuse to start on one that is not an origin, rather than
    // refuse every sign-in later.
    let cookie_origin =
        web_session::issuer_origin(&config.jwt.issuer).map_err(|e| anyhow::anyhow!(e))?;
    tracing::info!(origin = %cookie_origin, "Browser sessions accept requests from this origin only");

    // L5: Warn about insecure defaults in production
    if config.cors.is_insecure() {
        tracing::warn!(
            "CORS is configured to allow ALL origins. \
             Set cors.allowed_origins in config.toml for production."
        );
    }
    if config.security.password_min_length < 8 {
        tracing::warn!(
            "Password minimum length is {} (recommended: 8+). \
             Set security.password_min_length in config.toml.",
            config.security.password_min_length
        );
    }

    // The log-stream sink. A client that cannot be built (no readable DNS
    // configuration) is a boot failure: the address filter must never be silently dropped.
    let log_stream_sink = lullaby_core::log_stream::HttpSink::production(
        config.deployment.effective_name().as_str(),
    )?;
    let storage = Arc::new(storage);
    let saml_keys = lullaby_core::SamlKeys::new(Arc::clone(&storage));
    let messaging = Arc::new(messaging_settings::Runtime::from_config(&config));
    let state = AppState {
        config: Arc::new(config),
        storage,
        cache: cache_arc,
        geoip: Arc::new(geoip),
        jwt_service: Arc::new(jwt_service),
        key_ring,
        saml_keys,
        webauthn: Arc::new(webauthn),
        email_service,
        webhook_service: Arc::new(webhook_service),
        sms_service: Arc::new(sms_service),
        email_otp_service: Arc::new(email_otp_service),
        password_policy: Arc::new(password_policy),
        breach_checker: Arc::new(lullaby_core::BreachChecker::from_env()),
        captcha_verifier: lullaby_common::config::turnstile_secret_from_env()
            .map(|secret| Arc::new(lullaby_core::TurnstileVerifier::new(secret))),
        conditional_access: Arc::new(conditional_access),
        admin_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::new(30, 60)),
        api_key_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("apikeys", 600, 60)),
        events_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("events", 120, 60)),
        directory_items_limiter: Arc::new(ratelimit::AdminRateLimiter::named(
            "directory_items",
            ratelimit::DIRECTORY_ITEMS_PER_MINUTE,
            60,
        )),
        developer_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("developer", 600, 60)),
        account_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named(
            "account",
            ratelimit::ACCOUNT_REQUESTS_PER_MINUTE,
            60,
        )),
        developer_credential_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named(
            "developer_cred",
            120,
            60,
        )),
        public_rate_limiter: Arc::new(ratelimit::PublicRateLimiter::new()),
        log_stream_sink: Arc::new(log_stream_sink),
        openfga: openfga.clone(),
        domain_probe: Arc::new(lullaby_core::HickoryProbe::from_system()),
        protection_key: Arc::new(protection_key),
        messaging,
        brand: Arc::new(branding_runtime::BrandRuntime::new()),
    };
    // Branding: the deployment's row exists (empty: `[branding]` fills what it leaves unset), and
    // its product name and look reach the emails, SMS and the passkey prompt before anything is
    // sent.
    state.storage.branding().ensure_deployment_row().await?;
    branding_runtime::apply(&state).await?;
    tracing::info!(product_name = %branding_runtime::product_name(&state), "Branding");
    // Email and SMS providers saved in the console win over the environment's (each channel
    // falls back to the environment while none is saved, or when the saved one cannot be used).
    messaging_settings::apply(&state.messaging_targets()).await?;
    for channel in [
        lullaby_common::messaging::Channel::Email,
        lullaby_common::messaging::Channel::Sms,
    ] {
        let now = state.messaging.channel(channel);
        tracing::info!(
            channel = channel.as_str(),
            provider = now.provider.unwrap_or("none"),
            source = ?now.source,
            "Messaging provider"
        );
    }
    ratelimit::spawn_fallback_cleanup(
        Arc::clone(&state.public_rate_limiter),
        Arc::clone(&state.admin_rate_limiter),
        Arc::clone(&state.api_key_rate_limiter),
        Arc::clone(&state.events_rate_limiter),
        Arc::clone(&state.developer_rate_limiter),
        Arc::clone(&state.developer_credential_rate_limiter),
        Arc::clone(&state.account_rate_limiter),
    );
    // The OpenFGA mirror (`[openfga]`, cargo feature `openfga`): the boot sets the queue's switch
    // from the configuration every time, so with no `[openfga]` (or `write = false`) the
    // triggers queue nothing and the queue is emptied; switching it on queues every key.
    let mirror_on = openfga.as_ref().is_some_and(|o| o.write);
    let switch = state.storage.authz_outbox().set_mirror(mirror_on).await?;
    if switch.changed {
        tracing::info!(
            mirror_on,
            queued = switch.queued,
            removed = switch.removed,
            "OpenFGA mirror switched"
        );
    }
    #[cfg(feature = "openfga")]
    if let Some(settings) = openfga.as_ref().filter(|o| o.write) {
        tracing::info!(
            reconcile_apply = settings.reconcile_apply,
            "OpenFGA mirror on: organizations, memberships and global roles go to the store; the \
             reconcile {}",
            if settings.reconcile_apply {
                "queues and applies the drift it finds"
            } else {
                "only reports drift (reconcile_apply is off)"
            }
        );
        authz_sync::spawn_worker(
            Arc::clone(&state.storage),
            authz_sync::FgaWriter::new(settings),
        );
    }

    // The directory recompute worker runs whether or not the OpenFGA mirror is on. It
    // does nothing while `SCIM_ENABLED` is off.
    scim_worker::spawn_worker(state.clone());

    // Recovery holds: removes the second factors of an account recovered with a
    // phone and an email code once the 72-hour wait is over, unless it was cancelled.
    handlers::recovery_hold::spawn_worker(state.clone());

    // Every route behind `auth_middleware` must have a bound-session policy: a
    // route added without one stops the server from starting.
    routes::verify_protected_routes(&state).map_err(|e| anyhow::anyhow!(e))?;

    // Build router — API routes take priority, static files are the fallback
    let app = routes::build_app(state.clone(), &static_dir).await;

    // Start server on the host resolved (and validated) at boot
    // Spawn data retention worker. The schedule (days per data class) is read from the
    // `retention_policies` table on every run, with the `[retention]` config as the fallback;
    // the run also gives inactive accounts their 48-hour erasure notice and executes due
    // erasures (see handlers::retention_admin::run_retention_cycle).
    {
        let retention = state.config.retention.clone();
        let base_url = state.config.email.base_url.clone();
        let storage = Arc::clone(&state.storage);
        let email_service = Arc::clone(&state.email_service);
        tokio::spawn(async move {
            // One-off, behind a `maintenance_runs` marker: later boots return at once.
            match storage.audit().redact_legacy_audit_details().await {
                Ok(r) if r.already_done => {}
                Ok(r) => tracing::info!(
                    scanned = r.scanned,
                    redacted = r.redacted,
                    chained_skipped = r.chained_skipped,
                    "Retention: redacted legacy audit details"
                ),
                Err(e) => tracing::error!(error = %e, "Retention: legacy audit redaction failed"),
            }
            let interval_hours = retention.cleanup_interval_hours.max(1) as u64;
            let mut interval =
                tokio::time::interval(std::time::Duration::from_secs(interval_hours * 3600));
            // Skip the first immediate tick — let the server start first
            interval.tick().await;
            loop {
                interval.tick().await;
                tracing::info!("Running data retention cleanup");
                handlers::retention_admin::run_retention_cycle(
                    &storage,
                    &email_service,
                    &retention,
                    &base_url,
                )
                .await;
                handlers::retention_admin::run_contact_data_retention(&storage, &retention).await;
            }
        });
    }

    // Mail owners when their IdP's signing certificate is about to run out (enterprise SSO
    // design B8). Five minutes after boot, then once a day: a deploy more often than daily must
    // not starve it, and the claim rows keep a rerun from mailing twice.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let day = std::time::Duration::from_secs(24 * 3600);
            let first = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
            let mut interval = tokio::time::interval_at(first, day);
            loop {
                interval.tick().await;
                // Retired SP keys past their week: its own step, so a failure of the
                // notices never keeps a key alive and the reverse.
                match handlers::sso_cert_notice::wipe_sp_keys(&state, chrono::Utc::now()).await {
                    Ok(wiped) => tracing::info!(wiped, "Retired SP keys wiped"),
                    Err(e) => {
                        tracing::error!(error = %e.message(), "Wiping retired SP keys failed")
                    }
                }
                match handlers::sso_cert_notice::run_once(&state, chrono::Utc::now()).await {
                    Ok(sent) => tracing::info!(sent, "Certificate expiry notices"),
                    Err(e) => {
                        tracing::error!(error = %e.message(), "Certificate expiry notices failed")
                    }
                }
            }
        });
    }

    // Revoke setup links that ran out: once a day, so the
    // one-active-link rule frees the organization and the portal sessions end. Every request
    // already reads `expires_at`, so the task is housekeeping and the audit story, not the gate.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let day = std::time::Duration::from_secs(24 * 3600);
            let first = tokio::time::Instant::now() + std::time::Duration::from_secs(420);
            let mut interval = tokio::time::interval_at(first, day);
            loop {
                interval.tick().await;
                match handlers::setup_link::expire_due(&state).await {
                    Ok(expired) => tracing::info!(expired, "Setup links expired"),
                    Err(e) => tracing::error!(error = %e.message(), "Expiring setup links failed"),
                }
            }
        });
    }

    // Note: Email OTP and SMS OTP cleanup workers are no longer needed —
    // Redis TTL handles expiry automatically.

    // Webhook delivery worker (hooks v2): sends the deliveries the audit store queued, retries
    // with backoff, and stops when the shutdown signal below is sent.
    let (webhook_shutdown_tx, webhook_shutdown_rx) = tokio::sync::watch::channel(false);
    // An organization's webhook suspended for repeated failures: its owners are told.
    {
        let alert_state = state.clone();
        state.webhook_service.set_suspended_handler(Arc::new(
            move |organization_id, webhook_id| {
                let state = alert_state.clone();
                Box::pin(async move {
                    handlers::security_alert::raise_webhook_suspended(
                        &state,
                        organization_id,
                        webhook_id,
                    )
                    .await;
                })
            },
        ));
    }
    let webhook_worker = Arc::clone(&state.webhook_service)
        .spawn_worker(Arc::clone(&state.storage), webhook_shutdown_rx.clone());

    // Key ring refresh: a LISTEN task and a 10-second epoch poll reload the signing
    // keys when `signing_keys` changes. Nothing starts in single-key mode. Stops with the webhook
    // worker's shutdown signal.
    let key_ring_tasks = state.key_ring.spawn_refresh(
        database_url.clone(),
        lullaby_core::key_ring::RefreshConfig::default(),
        webhook_shutdown_rx.clone(),
    );
    // SAML SP keys: the same pair of tasks empties the opened-key cache when
    // `saml_sp_keys` changes, so a revoke takes effect on every instance within a notification.
    let saml_key_tasks = state.saml_keys.spawn_refresh(
        database_url.clone(),
        lullaby_core::key_ring::RefreshConfig::default(),
        webhook_shutdown_rx.clone(),
    );
    // Messaging providers: every 10 seconds, reload when one was saved or removed on any
    // instance.
    let messaging_refresh =
        messaging_settings::spawn_refresh(state.clone(), webhook_shutdown_rx.clone());
    // Branding: every 10 seconds, reload when the console saved it on any instance.
    let branding_refresh = branding_runtime::spawn_refresh(state.clone(), webhook_shutdown_rx);

    // Signing-key promotion: every minute, activate a rotation whose 30-minute wait
    // is over, retire the old signer for the longest token life plus 15 minutes, and expire what
    // has run out. Nothing to do in single-key mode, where the table is not used.
    let key_promotion = if state.storage.secret_box().is_enabled() {
        Some(lullaby_core::key_lifecycle::spawn(
            Arc::clone(&state.storage),
            Arc::clone(&state.key_ring),
            lullaby_core::key_lifecycle::retire_window(
                state.config.jwt.access_token_ttl_secs,
                state.config.security.impersonation_ttl_secs,
            ),
            webhook_shutdown_tx.subscribe(),
        ))
    } else {
        None
    };

    // Log streams: every two seconds, send what is waiting to each due
    // stream. No stream exists until an owner creates one.
    let log_streams = log_stream_worker::spawn(
        Arc::clone(&state.storage),
        state.config.retention.clone(),
        Arc::clone(&state.log_stream_sink),
        webhook_shutdown_tx.subscribe(),
    );

    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Lullaby server listening on {}", addr);

    // L6: Graceful shutdown — listen for SIGTERM/SIGINT and drain in-flight requests
    // The peer address feeds client_ip::client_ip_middleware.
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    // Let the webhook worker finish the pass in progress (at most one attempt timeout).
    let _ = webhook_shutdown_tx.send(true);
    if tokio::time::timeout(std::time::Duration::from_secs(15), webhook_worker)
        .await
        .is_err()
    {
        tracing::warn!("Webhook worker did not stop within 15s");
    }
    for task in key_ring_tasks
        .into_iter()
        .chain(saml_key_tasks)
        .chain(key_promotion)
        .chain(Some(log_streams))
        .chain(Some(messaging_refresh))
        .chain(Some(branding_refresh))
    {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
    }
    served?;

    tracing::info!("Server shut down gracefully");
    Ok(())
}

/// `static/` beside the configuration file when there is one, else `static/` in the working
/// directory (as before).
fn static_dir_for(config_path: &std::path::Path) -> std::path::PathBuf {
    config_path
        .parent()
        .map(|dir| dir.join("static"))
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(|| std::path::PathBuf::from("static"))
}

/// Graceful shutdown signal handler.
///
/// Waits for SIGINT (Ctrl+C) or SIGTERM (container orchestrator) and returns,
/// which triggers axum's graceful shutdown — in-flight requests are drained
/// before the server exits.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("Received SIGINT (Ctrl+C), starting graceful shutdown...");
        }
        _ = terminate => {
            tracing::info!("Received SIGTERM, starting graceful shutdown...");
        }
    }
}

/// Apply the legacy `WEBAUTHN_RP_ORIGIN` / `BASE_URL` env names on top of `[webauthn]`.
///
/// - `rp_id`: if `WEBAUTHN_RP_ID` is unset and the config still has the default, derive it from
///   the host of `BASE_URL` (the pre-config behaviour).
/// - `origins`: if `WEBAUTHN_RP_ORIGINS` is unset, `WEBAUTHN_RP_ORIGIN` or `BASE_URL` becomes the
///   first origin, followed by any configured origins other than the built-in localhost default.
///   With neither set and the default localhost RP, `http://localhost:{port}` is added so a
///   non-default local `PORT` keeps working.
fn resolve_webauthn_config(
    base: &WebauthnConfig,
    port: u16,
    env: &dyn Fn(&str) -> Option<String>,
) -> WebauthnConfig {
    let get = |k: &str| {
        env(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let mut cfg = base.clone();
    let base_url = get("BASE_URL").map(|v| v.trim_end_matches('/').to_string());

    if get("WEBAUTHN_RP_ID").is_none() && cfg.rp_id == DEFAULT_WEBAUTHN_RP_ID {
        if let Some(host) = base_url.as_deref().and_then(url_host) {
            cfg.rp_id = host;
        }
    }

    if get("WEBAUTHN_RP_ORIGINS").is_none() {
        let legacy = get("WEBAUTHN_RP_ORIGIN").or(base_url);
        match legacy {
            Some(first) => {
                let mut origins = vec![first];
                for o in &base.origins {
                    if o != DEFAULT_WEBAUTHN_ORIGIN && !origins.contains(o) {
                        origins.push(o.clone());
                    }
                }
                cfg.origins = origins;
            }
            None if cfg.rp_id == DEFAULT_WEBAUTHN_RP_ID => {
                let local = format!("http://localhost:{port}");
                if !cfg.origins.contains(&local) {
                    cfg.origins.push(local);
                }
            }
            None => {}
        }
    }
    cfg
}

/// Host part of an `http(s)://host[:port][/path]` URL (no port, no userinfo).
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn webauthn_legacy_base_url_is_first_origin_and_rp_id_source() {
        let base = WebauthnConfig::default();
        let env = env_of(&[("BASE_URL", "https://auth.lullaby.test/")]);
        let cfg = resolve_webauthn_config(&base, 3005, &env);
        assert_eq!(cfg.rp_id, "auth.lullaby.test");
        assert_eq!(cfg.origins, vec!["https://auth.lullaby.test".to_string()]);
    }

    #[test]
    fn webauthn_explicit_rp_id_and_origins_win_over_legacy() {
        let base = WebauthnConfig {
            rp_id: "lullaby.test".into(),
            origins: vec![
                "https://lullaby.test".into(),
                "https://auth.lullaby.test".into(),
            ],
            ..Default::default()
        };
        // WEBAUTHN_RP_ORIGINS is applied to `base` by Config::load, so its presence here
        // only has to stop the legacy fallback.
        let env = env_of(&[
            ("BASE_URL", "https://other.example"),
            ("WEBAUTHN_RP_ORIGINS", "x"),
            ("WEBAUTHN_RP_ID", "lullaby.test"),
        ]);
        let cfg = resolve_webauthn_config(&base, 3005, &env);
        assert_eq!(cfg.rp_id, "lullaby.test");
        assert_eq!(cfg.origins, base.origins);
    }

    #[test]
    fn webauthn_legacy_origin_keeps_configured_extras() {
        let base = WebauthnConfig {
            rp_id: "lullaby.test".into(),
            origins: vec!["https://lullaby.test".into()],
            ..Default::default()
        };
        let env = env_of(&[("BASE_URL", "https://auth.lullaby.test")]);
        let cfg = resolve_webauthn_config(&base, 3005, &env);
        assert_eq!(cfg.rp_id, "lullaby.test");
        assert_eq!(
            cfg.origins,
            vec![
                "https://auth.lullaby.test".to_string(),
                "https://lullaby.test".to_string()
            ]
        );
    }

    #[test]
    fn webauthn_local_default_follows_port() {
        let cfg = resolve_webauthn_config(&WebauthnConfig::default(), 8080, &|_| None);
        assert_eq!(cfg.rp_id, "localhost");
        assert!(cfg.origins.contains(&"http://localhost:8080".to_string()));
    }

    #[test]
    fn url_host_strips_scheme_port_path() {
        assert_eq!(
            url_host("https://a.b.com:8443/x").as_deref(),
            Some("a.b.com")
        );
        assert_eq!(
            url_host("http://localhost:3005").as_deref(),
            Some("localhost")
        );
        assert_eq!(url_host(""), None);
    }

    use super::{resolve_webauthn_config, url_host};
    use lullaby_common::config::WebauthnConfig;
}
