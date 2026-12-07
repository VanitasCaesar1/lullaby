//! Shared in-process test harness for the api crate.
//!
//! The api crate is a binary, so handler tests live in `#[cfg(test)]` modules
//! and drive the real router through `tower::ServiceExt::oneshot`.
//!
//! * `test_state()` / `test_state_with(..)` build a complete `AppState` with no
//!   network access. Without `LULLABY_TEST_DATABASE_URL` the database pool is
//!   lazy and points at a closed port, so any query fails fast.
//! * `LULLABY_TEST_DATABASE_URL` must name a database starting with
//!   `lullaby_test_`; anything else panics (tests once wiped real dev data).
//! * Storage methods are async; tests that touch storage await them directly and
//!   clean up with an explicit `async fn cleanup` at the end of the test.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use lullaby_common::{CacheConfig, ConditionalAccessPolicy, Config, PasswordPolicy};
use lullaby_core::{
    DomainProbe, EmailOtpService, EmailService, JwtService, KeyRing, ProbeError, RsaKeyPair,
    SmsService, WebAuthnService, WebhookService,
};
use lullaby_storage::{CacheStore, GeoIpResolver, Storage};
use tower::ServiceExt;

use crate::{ratelimit, AppState};

pub(crate) const TEST_JWT_SECRET: &[u8] = b"lullaby-test-only-hs256-secret-0123456789abcdef";
const LAZY_DATABASE_URL: &str = "postgres://lullaby:lullaby@127.0.0.1:1/lullaby_test_none";
const DB_ENV: &str = "LULLABY_TEST_DATABASE_URL";
/// Fixed, public, test-only master key list (`SECRETS_MASTER_KEYS` format) installed in every
/// test `Storage`, so the stores encrypt secrets at rest exactly as in production. The storage
/// crate's `secrets_at_rest` test uses the same key.
pub const TEST_SECRET_KEYS: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

/// Database URL for DB-gated tests, or `None` when `LULLABY_TEST_DATABASE_URL` is unset (the
/// test is skipped). Panics, failing the test, when `LULLABY_REQUIRE_DB=1` and no database is set,
/// or when the database name does not start with `lullaby_test_`
/// (`lullaby_storage::test_db::db_gate`).
pub fn test_database_url() -> Option<String> {
    use lullaby_storage::test_db::{db_gate, Gate, REQUIRE_DB_ENV};
    let url = std::env::var(DB_ENV).ok();
    let require = std::env::var(REQUIRE_DB_ENV).ok();
    match db_gate(url.as_deref(), require.as_deref()) {
        Gate::Run(url) => Some(url),
        Gate::Skip => None,
        Gate::Fail(reason) => panic!("{reason}"),
    }
}

/// Default test `Config`: no external services. The issuer is `http://localhost:3005`, so the
/// browser-session origin is that.
pub fn test_config() -> Config {
    use lullaby_common::config::{
        CorsConfig, JwtConfig, SecurityConfig, ServerConfig, StorageConfig,
    };
    Config {
        server: ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 3005,
            request_timeout_secs: lullaby_common::config::DEFAULT_REQUEST_TIMEOUT_SECS,
            max_body_bytes: lullaby_common::config::DEFAULT_MAX_BODY_BYTES,
        },
        jwt: JwtConfig {
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 604_800,
            issuer: "http://localhost:3005".to_string(),
            mobile_refresh_token_ttl_secs: 7_776_000,
        },
        storage: StorageConfig {
            database_url: String::new(),
            path: String::new(),
        },
        security: SecurityConfig {
            password_min_length: 8,
            max_login_attempts: 5,
            lockout_duration_secs: 900,
            otp_ttl_secs: 300,
            mfa_challenge_ttl_secs: 300,
            require_email_verification: false,
            enforce_session_binding: false,
            progressive_lockout: true,
            refresh_token_rotation: true,
            detect_suspicious_logins: false,
            require_reverify_new_ip: false,
            allow_admin_impersonation: true,
            impersonation_ttl_secs: 900,
            // Off by default: most tests act as an administrator with no factor and no proof.
            // The tests of these two guards switch them on through `test_state_with`.
            admin_mfa_required: false,
            test_account_register: false,
            console_step_up_required: false,
            // On, as on DEV: the tests of the gate itself turn it off through `test_state_with`.
            enterprise_sso_enabled: true,
            // Off, as everywhere but a DEV pass: the SCIM tests switch it on through `test_state_with`.
            scim_enabled: false,
            platform_alert_email: String::new(),
        },
        branding: Default::default(),
        sms: Default::default(),
        email: Default::default(),
        password_policy: PasswordPolicy::default(),
        conditional_access: ConditionalAccessPolicy::default(),
        keys: Default::default(),
        cors: CorsConfig::default(),
        retention: Default::default(),
        ldap: None,
        cache: CacheConfig::default(),
        database: test_database_config(),
        webauthn: Default::default(),
        social: Default::default(),
        clients: Vec::new(),
        step_up: Default::default(),
        openfga: None,
        domain_verification: Default::default(),
        incidents: Default::default(),
        deployment: Default::default(),
        test_mode: Default::default(),
        telemetry: Default::default(),
    }
}

/// How long a test waits for the shared test database before it gives up: a query for a
/// connection, or an audit write for the chain head. The database is a server ~30 ms away that
/// every parallel test (and other agents' runs) shares, so a connection can take seconds to
/// open and every audit write of every test queues on the one chain-head row. The production
/// limits (5 s each) turned that queueing into a 500 or a "pool timed out" in whichever test
/// was unlucky (6 Nov 2026: `org_credentials_tests`, `log_streams_routes_tests`,
/// `scim::worker_tests`); a test that wants a database that does not answer builds its own
/// config (`scim::middleware_tests::without_database`, the lazy state below).
pub const TEST_DB_WAIT_SECS: u64 = 30;

/// The pool of every test state: a patient wait ([`TEST_DB_WAIT_SECS`]) and a size that leaves
/// the server's 100 connections to the runs that share it (the default is 20 per test).
fn test_database_config() -> lullaby_common::config::DatabaseConfig {
    lullaby_common::config::DatabaseConfig {
        max_connections: 8,
        acquire_timeout_secs: TEST_DB_WAIT_SECS,
        ..Default::default()
    }
}

fn shared_rsa_key() -> Result<Arc<RsaKeyPair>, String> {
    static KEY: OnceLock<Result<Arc<RsaKeyPair>, String>> = OnceLock::new();
    KEY.get_or_init(|| {
        RsaKeyPair::generate()
            .map(Arc::new)
            .map_err(|e| e.to_string())
    })
    .clone()
}

/// The stand-in identity provider's key: a second key, not the service's. The tests that run a
/// stub IdP (`spawn_stub`) sign its tokens with this, so a token the "IdP" signs is never one
/// the service's own ring would accept.
pub fn stub_idp_key() -> Arc<RsaKeyPair> {
    static KEY: OnceLock<Result<Arc<RsaKeyPair>, String>> = OnceLock::new();
    KEY.get_or_init(|| {
        RsaKeyPair::generate()
            .map(Arc::new)
            .map_err(|e| e.to_string())
    })
    .clone()
    .expect("generate the stub IdP key")
}

/// Complete `AppState` with default test config and a disabled cache.
pub async fn test_state() -> AppState {
    test_state_with(|_| {}).await
}

/// Like `test_state`, letting the caller tweak the `Config` first, e.g.
/// `test_state_with(|c| c.security.admin_mfa_required = true).await`.
pub async fn test_state_with(tweak: impl FnOnce(&mut Config)) -> AppState {
    let cache = CacheStore::connect(&CacheConfig {
        enabled: false,
        ..CacheConfig::default()
    })
    .await;
    test_state_with_cache(cache, tweak).await
}

/// Like `test_state_with`, with a caller-provided `CacheStore` (shared by the
/// SMS and email-OTP services, as in `main`).
pub async fn test_state_with_cache(cache: CacheStore, tweak: impl FnOnce(&mut Config)) -> AppState {
    build_test_state(cache, tweak, test_database_url()).await
}

/// Template roles of the tests' own (`roles.org_type = 'organization'`), never seeded by a
/// migration. Lullaby ships only the management scopes, so tests that need application scopes
/// beside them (a custom role that is not administrative, two roles with different scopes) use
/// these. [`ensure_test_vocabulary`] creates them; the rows stay for later runs.
///
/// - `test_staff`: `test:records:read`, `test:reports:read`, `test:reports:write`
/// - `test_reader`: `test:records:read`, `test:reports:read`
/// - `test_writer`: `test:orders:write`, `test:records:write`
/// - `test_billing`: `org:billing:write`
pub const TEST_STAFF_ROLE: &str = "test_staff";
/// A global role of the tests' own (`roles.org_type IS NULL`): a token claim, no admin class.
pub const TEST_GLOBAL_ROLE: &str = "test_global";
pub const TEST_READER_ROLE: &str = "test_reader";
pub const TEST_WRITER_ROLE: &str = "test_writer";
/// Holds `org:billing:write`: a test gives it beside `admin` to stand for an admin who also
/// manages billing.
pub const TEST_BILLING_ROLE: &str = "test_billing";

/// Create the test vocabulary of [`TEST_STAFF_ROLE`], [`TEST_READER_ROLE`] and
/// [`TEST_WRITER_ROLE`], and the global [`TEST_GLOBAL_ROLE`], on the test database (idempotent,
/// safe to race). No-op without one.
pub async fn ensure_test_vocabulary() {
    let Some(url) = test_database_url() else {
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect to the test database");
    let grants: [(&str, &[&str]); 4] = [
        (TEST_BILLING_ROLE, &["org:billing:write"]),
        (
            TEST_STAFF_ROLE,
            &[
                "test:records:read",
                "test:reports:read",
                "test:reports:write",
            ],
        ),
        (
            TEST_READER_ROLE,
            &["test:records:read", "test:reports:read"],
        ),
        (
            TEST_WRITER_ROLE,
            &["test:orders:write", "test:records:write"],
        ),
    ];
    // `(name, NULL)` is never a conflict, so the global role is made under a lock.
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT pg_advisory_xact_lock(118118)")
        .execute(&mut *tx)
        .await
        .expect("lock");
    sqlx::query(
        "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
         SELECT $1, $1, 'Test global role', NULL, FALSE, FALSE \
         WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = $1 AND org_type IS NULL)",
    )
    .bind(TEST_GLOBAL_ROLE)
    .execute(&mut *tx)
    .await
    .expect("test global role");
    tx.commit().await.expect("commit");
    for (role, scopes) in grants {
        sqlx::query(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $1, 'Test template role', 'organization', FALSE, FALSE) \
             ON CONFLICT (name, org_type) DO NOTHING",
        )
        .bind(role)
        .execute(&pool)
        .await
        .expect("test template role");
        for scope in scopes {
            sqlx::query(
                "INSERT INTO organization_scopes (name, description) VALUES ($1, 'Test scope') \
                 ON CONFLICT (name) DO NOTHING",
            )
            .bind(scope)
            .execute(&pool)
            .await
            .expect("test scope");
            sqlx::query(
                "INSERT INTO organization_role_scopes (org_role_id, scope_id) \
                 SELECT r.id, s.id FROM roles r, organization_scopes s \
                 WHERE r.name = $1 AND r.org_type = 'organization' AND s.name = $2 \
                 ON CONFLICT DO NOTHING",
            )
            .bind(role)
            .bind(scope)
            .execute(&pool)
            .await
            .expect("test role scope");
        }
    }
    pool.close().await;
}

/// One test at a time that counts every Owner (the last-owner rule): they share the schema of
/// [`test_state_in_schema`] named `console_owners_test`, and hold this for their whole run.
pub static OWNER_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The schema the last-owner tests run in: tables of their own on the test database, so the
/// Owners other tests create cannot change a count.
pub const OWNER_SCHEMA: &str = "console_owners_test";

/// The URL of `schema` on the test database (created if absent); `None` when there is no test
/// database (the test returns, skipped).
pub async fn schema_url(schema: &str) -> Option<String> {
    let base = test_database_url()?;
    lullaby_storage::test_db::ensure_schema(&base, schema)
        .await
        .expect("create the test schema");
    Some(lullaby_storage::test_db::url_in_schema(&base, schema))
}

/// Like [`test_state_with_cache`], with every table in `schema` (see [`schema_url`]): the
/// migrations run there on first connect. `None` when there is no test database.
pub async fn test_state_in_schema(
    schema: &str,
    cache: CacheStore,
    tweak: impl FnOnce(&mut Config),
) -> Option<AppState> {
    let url = schema_url(schema).await?;
    Some(build_test_state(cache, tweak, Some(url)).await)
}

async fn build_test_state(
    cache: CacheStore,
    tweak: impl FnOnce(&mut Config),
    database_url: Option<String>,
) -> AppState {
    let mut config = test_config();
    tweak(&mut config);

    let storage = match database_url {
        Some(url) => Storage::connect(&url, &config.database)
            .await
            .expect("connect test database"),
        None => {
            // No database: queries must fail fast instead of waiting on the pool.
            let lazy = lullaby_common::config::DatabaseConfig {
                max_connections: 5,
                acquire_timeout_secs: 2,
                ..Default::default()
            };
            Storage::connect_lazy(LAZY_DATABASE_URL, &lazy).expect("lazy test storage")
        }
    };

    let storage = storage
        .with_audit_chain_lock_timeout_secs(TEST_DB_WAIT_SECS)
        .with_secret_box(Arc::new(
            lullaby_common::SecretBox::parse(TEST_SECRET_KEYS).expect("test master keys parse"),
        ));

    let mut jwt_service = JwtService::with_secret(
        TEST_JWT_SECRET.to_vec(),
        config.jwt.issuer.clone(),
        config.jwt.access_token_ttl_secs,
        config.jwt.refresh_token_ttl_secs,
        config.jwt.mobile_refresh_token_ttl_secs,
    );
    // One test key in a one-key ring, as the service has with no master keys: tokens are RS256,
    // verified by `kid`, like production.
    let key_ring = KeyRing::new_static(shared_rsa_key().expect("generate RSA key"));
    jwt_service.set_key_ring(Arc::clone(&key_ring));
    let webauthn = WebAuthnService::new("localhost", "http://localhost:3005", "Lullaby")
        .expect("webauthn service");

    let cache = Arc::new(cache);
    let email_service = Arc::new(EmailService::new(
        config.email.clone(),
        &config.branding.product_name,
    ));
    let sms_service = SmsService::new(config.sms.clone(), &config.branding.product_name)
        .with_cache(Arc::clone(&cache))
        .with_test_mode(config.test_mode.clone());
    let email_otp_service =
        EmailOtpService::new(Arc::clone(&email_service), config.sms.otp_expiry_secs)
            .with_cache(Arc::clone(&cache))
            .with_test_mode(config.test_mode.clone());
    let webhook_service = WebhookService::new(Vec::new());

    let password_policy = config.password_policy.clone();
    let conditional_access = config.conditional_access.clone();

    let storage = Arc::new(storage);
    let saml_keys = lullaby_core::SamlKeys::new(Arc::clone(&storage));
    // The environment's providers only: a test that wants the saved ones calls
    // `messaging_settings::apply` itself (the table is shared by every test).
    let messaging = Arc::new(crate::messaging_settings::Runtime::from_config(&config));
    AppState {
        config: Arc::new(config),
        storage,
        cache,
        geoip: Arc::new(GeoIpResolver::new("data/does-not-exist.mmdb")),
        jwt_service: Arc::new(jwt_service),
        key_ring,
        saml_keys,
        webauthn: Arc::new(webauthn),
        email_service,
        webhook_service: Arc::new(webhook_service),
        sms_service: Arc::new(sms_service),
        email_otp_service: Arc::new(email_otp_service),
        password_policy: Arc::new(password_policy),
        // Never reach the network from tests; breach tests swap in a stub-backed checker.
        breach_checker: Arc::new(lullaby_core::BreachChecker::off()),
        // Never reach the network from tests; captcha tests swap in a stub-backed verifier.
        captcha_verifier: None,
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
        // Never reach the network from tests; log-stream tests swap in a recording sink.
        log_stream_sink: Arc::new(NoNetworkSink),
        openfga: None,
        // Never reach DNS or the network from tests; domain tests program this fake.
        domain_probe: Arc::new(FakeProbe::default()),
        // A fixed test key, so a test can compute the key a handler used.
        protection_key: Arc::new(
            crate::protection::ProtectionKey::from_bytes(TEST_PROTECTION_KEY.to_vec())
                .expect("the test protection key is long enough"),
        ),
        messaging,
        // `[branding]` only: a test that wants the saved branding calls `branding_runtime::apply`
        // itself (the row is shared by every test).
        brand: Arc::new(crate::branding_runtime::BrandRuntime::new()),
    }
}

/// The log-stream sink of `test_state`: every send fails, so no test reaches the network by
/// accident.
pub struct NoNetworkSink;

#[async_trait::async_trait]
impl lullaby_core::log_stream::Sink for NoNetworkSink {
    async fn send(
        &self,
        _: &lullaby_core::log_stream::SinkTarget,
        _: &[lullaby_common::audit::StoredAuditEvent],
    ) -> Result<(), lullaby_core::log_stream::SinkError> {
        Err(lullaby_core::log_stream::SinkError(
            "no network in tests".to_string(),
        ))
    }
}

/// Fixed, public, test-only protection key (32 bytes).
pub const TEST_PROTECTION_KEY: &[u8; 32] = b"lullaby-test-only-protection-key";

type Answer<T> = Result<T, ProbeError>;

/// A `DomainProbe` with programmable answers, keyed by the name asked. Unprogrammed names
/// answer "does not exist" (TXT, CNAME) or "no file" (HTTP). Counts the lookups it served.
#[derive(Default)]
pub struct FakeProbe {
    txt: Mutex<HashMap<String, Answer<Vec<String>>>>,
    cname: Mutex<HashMap<String, Answer<Option<String>>>>,
    http: Mutex<HashMap<String, Answer<Option<String>>>>,
    lookups: AtomicUsize,
}

impl FakeProbe {
    /// TXT answer for `name` (`_lullaby-verification.example.com`).
    pub fn set_txt(&self, name: &str, answer: Answer<Vec<String>>) {
        lock(&self.txt).insert(name.to_string(), answer);
    }

    pub fn set_cname(&self, name: &str, answer: Answer<Option<String>>) {
        lock(&self.cname).insert(name.to_string(), answer);
    }

    /// File answer for `domain`.
    pub fn set_http(&self, domain: &str, answer: Answer<Option<String>>) {
        lock(&self.http).insert(domain.to_string(), answer);
    }

    /// How many lookups have been served.
    pub fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[async_trait::async_trait]
impl DomainProbe for FakeProbe {
    async fn txt(&self, name: &str) -> Answer<Vec<String>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        lock(&self.txt)
            .get(name)
            .cloned()
            .unwrap_or(Err(ProbeError::NxDomain))
    }

    async fn cname(&self, name: &str) -> Answer<Option<String>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        lock(&self.cname)
            .get(name)
            .cloned()
            .unwrap_or(Err(ProbeError::NxDomain))
    }

    async fn http_file(&self, domain: &str) -> Answer<Option<String>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        lock(&self.http).get(domain).cloned().unwrap_or(Ok(None))
    }
}

/// A real Redis for tests that need `SET NX` (the SAML replay guard). `CacheStore` has no
/// in-memory mode, so the cache is a `redis-server` on a free loopback port, started for the test
/// and killed when this value drops, or the Redis named by `LULLABY_TEST_REDIS_URL` (CI).
pub struct TestRedis {
    child: Option<std::process::Child>,
    pub cache: CacheStore,
}

impl Drop for TestRedis {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Environment variable that turns a missing test Redis into a failure (`1` or `true`), as
/// `LULLABY_REQUIRE_DB` does for the database.
pub const REQUIRE_REDIS_ENV: &str = "LULLABY_REQUIRE_REDIS";

/// Whether `LULLABY_REQUIRE_REDIS` asks for a failure instead of a skip.
fn redis_required(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some(v) if v == "1" || v.eq_ignore_ascii_case("true"))
}

/// A test Redis that cannot be had: skipped (`None`), or a failure under `LULLABY_REQUIRE_REDIS=1`.
fn redis_unavailable(why: &str) -> Option<TestRedis> {
    let required = std::env::var(REQUIRE_REDIS_ENV).ok();
    assert!(
        !redis_required(required.as_deref()),
        "{REQUIRE_REDIS_ENV} is set but no test Redis is available ({why}): a Redis-backed test would be skipped"
    );
    None
}

/// `None` (the test returns, skipped) when neither `LULLABY_TEST_REDIS_URL` nor a `redis-server`
/// binary is available. With `LULLABY_REQUIRE_REDIS=1` that panics instead.
pub async fn test_redis() -> Option<TestRedis> {
    let (url, child) = match std::env::var("LULLABY_TEST_REDIS_URL")
        .ok()
        .filter(|u| !u.is_empty())
    {
        Some(url) => {
            assert!(
                url.contains("127.0.0.1") || url.contains("localhost"),
                "LULLABY_TEST_REDIS_URL must be a local Redis; refusing '{url}'"
            );
            (url, None)
        }
        None => {
            let Some(port) = std::net::TcpListener::bind("127.0.0.1:0")
                .ok()
                .and_then(|l| l.local_addr().ok())
                .map(|a| a.port())
            else {
                return redis_unavailable("no free loopback port");
            };
            let Ok(child) = std::process::Command::new("redis-server")
                .args(["--port", &port.to_string(), "--bind", "127.0.0.1"])
                .args(["--save", "", "--appendonly", "no"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            else {
                return redis_unavailable("no redis-server binary on PATH");
            };
            (format!("redis://127.0.0.1:{port}"), Some(child))
        }
    };
    // `CacheStore::connect` prefers these variables; never let them send a test elsewhere.
    for var in ["DRAGONFLY_URL", "REDIS_URL"] {
        if let Ok(other) = std::env::var(var) {
            assert!(
                other.is_empty() || other == url,
                "{var} is set and would override the test Redis; unset it"
            );
        }
    }
    let mut guard = TestRedis {
        child,
        cache: CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await,
    };
    // The server needs a moment to listen.
    for _ in 0..50 {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: true,
            url: url.clone(),
            ..CacheConfig::default()
        })
        .await;
        if cache.is_available().await {
            guard.cache = cache;
            return Some(guard);
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("test Redis did not come up at {url}");
}

/// Gives `state` a real Redis as the cache the handlers count in themselves, for a test that
/// goes through `/login/mfa` (its attempt counter fails closed without a cache). Call it before
/// `app_for(state.clone())`. `None` (the test returns, skipped) when no Redis is available, as
/// for [`test_redis`]; keep the returned `TestRedis` alive for the whole test.
pub async fn give_redis(state: &mut AppState) -> Option<TestRedis> {
    let redis = test_redis().await?;
    state.cache = std::sync::Arc::new(redis.cache.clone());
    Some(redis)
}

/// A test state whose cache is a real Redis, for flows that count in the cache (the `/login/mfa`
/// attempt counter fails closed without one). `None` (the test returns, skipped) when no Redis is
/// available, as for [`test_redis`]. Keep the returned `TestRedis` alive for the whole test.
pub async fn test_state_with_redis(
    tweak: impl FnOnce(&mut Config),
) -> Option<(AppState, TestRedis)> {
    let redis = test_redis().await?;
    let state = test_state_with_cache(redis.cache.clone(), tweak).await;
    Some((state, redis))
}

/// `<workspace>/static`, independent of the test's working directory.
pub fn static_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../static")
}

/// Full application router (all layers + SPA fallback) over `test_state()`.
pub async fn test_app() -> Router {
    app_for(test_state().await).await
}

/// Full application router over a caller-built state.
///
/// Console routes (`/admin/*`, `/clients*`, `/metrics`) and the organization routes take the
/// browser-session cookie only, but most tests were written with an access token bound to a
/// session. So this router sits behind [`console_cookie_shim`]: a request to such a path that
/// carries a verified access token with a `sid` is turned into the equivalent cookie request (the
/// session is converted to a browser session once, the cookie and an `Origin` are added, the
/// `Authorization` header is dropped), and then runs through the real cookie path. A test that
/// needs the request as it is (a bearer on a console route, a foreign `Origin`, no cookie) sends
/// the header `x-test-raw` and the shim leaves it alone.
pub async fn app_for(state: AppState) -> Router {
    let shim_state = state.clone();
    crate::routes::build_app(state, &static_dir()).await.layer(
        axum::middleware::from_fn_with_state(shim_state, console_cookie_shim),
    )
}

/// Header that switches [`console_cookie_shim`] off for one request.
pub const RAW_REQUEST_HEADER: &str = "x-test-raw";

/// Cookie secrets the shim already made, by session id (or by token for a token with no session).
fn shim_secrets() -> &'static Mutex<HashMap<String, String>> {
    static SECRETS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    SECRETS.get_or_init(Default::default)
}

fn is_cookie_path(path: &str) -> bool {
    path == "/metrics"
        || ["/admin/", "/clients", "/organizations"]
            .iter()
            .any(|p| path.starts_with(p))
}

/// See [`app_for`].
async fn console_cookie_shim(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut req: Request<Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if req.headers_mut().remove(RAW_REQUEST_HEADER).is_none() && is_cookie_path(req.uri().path()) {
        if let Some(token) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::to_string)
        {
            if let Some(secret) = shim_secret_for(&state, &token).await {
                let method = req.method().clone();
                let headers = req.headers_mut();
                headers.remove(header::AUTHORIZATION);
                headers.insert(
                    header::COOKIE,
                    format!("{}={secret}", crate::cookies::SESSION_COOKIE)
                        .parse()
                        .expect("cookie header"),
                );
                if !matches!(method, Method::GET | Method::HEAD) {
                    headers.insert(
                        header::ORIGIN,
                        "http://localhost:3005".parse().expect("origin header"),
                    );
                }
            }
        }
    }
    next.run(req).await
}

/// The cookie secret of the session `token` is bound to, converting the session to a browser
/// session the first time. A token with no session (many tests mint one for an administrator
/// with no sign-in) gets a fresh session of its user. `None` for a token that does not verify,
/// or whose session cannot be converted (revoked, ended): the request then stays a bearer
/// request.
async fn shim_secret_for(state: &AppState, token: &str) -> Option<String> {
    // One conversion at a time: two requests racing on one session would see the refresh token
    // spent, which (correctly) revokes it.
    static CONVERT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one_at_a_time = CONVERT.lock().await;
    let claims = state.jwt_service.verify_access_token(token).ok()?;
    if claims.act.is_some() || claims.impersonator_id.is_some() {
        return None;
    }
    let key = match claims.sid.as_deref() {
        Some(sid) => sid.to_string(),
        None => format!("token:{token}"),
    };
    if let Some(secret) = shim_secrets().lock().unwrap().get(&key) {
        return Some(secret.clone());
    }
    let session = match claims.sid.as_deref() {
        Some(sid) => state
            .storage
            .sessions()
            .get(uuid::Uuid::parse_str(sid).ok()?)
            .await
            .ok()??,
        None => {
            let user_id = uuid::Uuid::parse_str(&claims.sub).ok()?;
            state.storage.users().get(user_id).await.ok()??;
            let session = lullaby_common::Session::new(
                user_id,
                format!("hash-{}", uuid::Uuid::new_v4()),
                chrono::Utc::now() + chrono::Duration::hours(1),
            );
            state.storage.sessions().create(&session).await.ok()?;
            session
        }
    };
    let secret = format!("shim-{}", uuid::Uuid::new_v4());
    let assurance = lullaby_common::SessionAssurance {
        amr: claims.amr.clone(),
        acr: claims.acr.clone(),
        auth_time: claims
            .auth_time
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
    };
    let outcome = state
        .storage
        .sessions()
        .convert_to_browser(
            &session.refresh_token_hash,
            &JwtService::hash_refresh_token(&secret),
            &JwtService::hash_refresh_token(&format!("discarded-{}", uuid::Uuid::new_v4())),
            &assurance,
            Some(session.id),
        )
        .await
        .ok()?;
    match outcome {
        lullaby_storage::BrowserExchange::Converted(_) => {
            shim_secrets().lock().unwrap().insert(key, secret.clone());
            Some(secret)
        }
        _ => None,
    }
}

/// A live browser session for `user`, as the exchange leaves it: the cookie secret and the
/// session id. For tests of the cookie path itself. Its stored `amr` is empty (a sign-in by code,
/// link or SSO); see [`browser_session_signed_in_with`].
pub async fn browser_session(
    state: &AppState,
    user: &lullaby_common::User,
) -> (String, uuid::Uuid) {
    browser_session_signed_in_with(state, user, &[]).await
}

/// The `amr` a password plus authenticator-code sign-in records (`/login/mfa`).
pub const AMR_PASSWORD_TOTP: &[&str] = &["password", "totp", "mfa"];

/// [`browser_session`] whose sign-in recorded `amr` (empty: none recorded).
pub async fn browser_session_signed_in_with(
    state: &AppState,
    user: &lullaby_common::User,
    amr: &[&str],
) -> (String, uuid::Uuid) {
    let assurance = lullaby_common::SessionAssurance {
        amr: amr.iter().map(|m| m.to_string()).collect(),
        acr: (!amr.is_empty()).then(|| "urn:lullaby:mfa".to_string()),
        auth_time: (!amr.is_empty()).then(chrono::Utc::now),
    };
    let session = lullaby_common::Session::new(
        user.id,
        format!("hash-{}", uuid::Uuid::new_v4()),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    state.storage.sessions().create(&session).await.unwrap();
    let secret = format!("cookie-{}", uuid::Uuid::new_v4());
    let outcome = state
        .storage
        .sessions()
        .convert_to_browser(
            &session.refresh_token_hash,
            &JwtService::hash_refresh_token(&secret),
            &JwtService::hash_refresh_token(&format!("discarded-{}", uuid::Uuid::new_v4())),
            &assurance,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        lullaby_storage::BrowserExchange::Converted(_)
    ));
    (secret, session.id)
}

/// Set `sessions.sso_org_id` of an existing session directly, to bind a session without an SSO
/// sign-in. An SSO sign-in sets it itself.
pub async fn bind_session(session_id: uuid::Uuid, org_id: uuid::Uuid) {
    let pool = sqlx::PgPool::connect(&test_database_url().expect("a test database"))
        .await
        .expect("connect to the test database");
    let done = sqlx::query("UPDATE sessions SET sso_org_id = $2 WHERE id = $1")
        .bind(session_id)
        .bind(org_id)
        .execute(&pool)
        .await
        .expect("bind the session");
    assert_eq!(done.rows_affected(), 1);
}

/// Two SSO-bound sessions of one user, bound to `org_id`: one reached by a bearer access token
/// (as the apps use it) and one by a browser cookie (as the Lullaby web app uses it).
pub struct BoundSessions {
    pub bearer: String,
    pub bearer_session: uuid::Uuid,
    pub cookie: String,
    pub cookie_session: uuid::Uuid,
}

/// A bearer session and a cookie session of `user`, both with `sso_org_id = org_id`. The
/// bearer's access token is built through the claims wrapper, so it carries `lullaby.sso_org`.
pub async fn bound_sessions(
    state: &AppState,
    user: &lullaby_common::User,
    org_id: uuid::Uuid,
) -> BoundSessions {
    bound_sessions_signed_in_with(state, user, org_id, &[]).await
}

/// [`bound_sessions`] whose sign-in recorded `amr` (the bearer's session and token, and the
/// cookie session).
pub async fn bound_sessions_signed_in_with(
    state: &AppState,
    user: &lullaby_common::User,
    org_id: uuid::Uuid,
    amr: &[&str],
) -> BoundSessions {
    let assurance = lullaby_common::SessionAssurance::verified(
        (!amr.is_empty())
            .then(|| amr.iter().map(|m| m.to_string()).collect::<Vec<_>>())
            .as_deref(),
        chrono::Utc::now(),
    );
    let mut session = lullaby_common::Session::new(
        user.id,
        format!("hash-{}", uuid::Uuid::new_v4()),
        chrono::Utc::now() + chrono::Duration::hours(1),
    )
    .with_assurance(assurance.clone());
    session.sso_org_id = Some(org_id);
    state.storage.sessions().create(&session).await.unwrap();
    let binding = crate::sso_binding::SessionBinding::of_session(&session);
    let claims = crate::handlers::claims::build_lullaby_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(user.id, &binding),
    )
    .await;
    let bearer = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            &user.email,
            None,
            None,
            None,
            claims,
            None,
            session.id,
            assurance.acr.as_deref(),
            &assurance.amr,
            assurance.auth_time_secs(),
        )
        .unwrap();
    let (cookie, cookie_session) = browser_session_signed_in_with(state, user, amr).await;
    bind_session(cookie_session, org_id).await;
    BoundSessions {
        bearer,
        bearer_session: session.id,
        cookie,
        cookie_session,
    }
}

/// How a request of [`BoundSessions`] is authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Bearer,
    Cookie,
}

impl Via {
    pub const BOTH: [Via; 2] = [Via::Bearer, Via::Cookie];
}

impl BoundSessions {
    /// One request as the bound bearer session or the bound cookie session. Both are sent
    /// `raw`, so the console shim never rewrites them: a bearer stays a bearer.
    pub async fn call(
        &self,
        app: &Router,
        via: Via,
        method: Method,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> TestResponse {
        match via {
            Via::Cookie => {
                cookie_request(app, method, uri, &self.cookie, Some(TEST_ORIGIN), body).await
            }
            Via::Bearer => {
                let mut builder = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(RAW_REQUEST_HEADER, "1")
                    .header(header::AUTHORIZATION, format!("Bearer {}", self.bearer));
                let body = match body {
                    Some(b) => {
                        builder = builder.header(header::CONTENT_TYPE, "application/json");
                        Body::from(b.to_string())
                    }
                    None => Body::empty(),
                };
                send(app, builder.body(body).expect("valid request")).await
            }
        }
    }

    /// The id of the session `via` reaches.
    pub fn session(&self, via: Via) -> uuid::Uuid {
        match via {
            Via::Bearer => self.bearer_session,
            Via::Cookie => self.cookie_session,
        }
    }
}

/// The issuer origin of the test config, which the cookie path requires on every write.
pub const TEST_ORIGIN: &str = "http://localhost:3005";

/// One request with the browser cookie `secret` and, when given, an `Origin` header; `raw`, so
/// the shim never rewrites it.
pub async fn cookie_request(
    app: &Router,
    method: Method,
    uri: &str,
    secret: &str,
    origin: Option<&str>,
    body: Option<serde_json::Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(RAW_REQUEST_HEADER, "1")
        .header(
            header::COOKIE,
            format!("{}={secret}", crate::cookies::SESSION_COOKIE),
        );
    if let Some(origin) = origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    let body = match body {
        Some(b) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b.to_string())
        }
        None => Body::empty(),
    };
    send(app, builder.body(body).expect("valid request")).await
}

/// Response captured from a one-shot request.
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl TestResponse {
    pub fn content_type(&self) -> &str {
        self.headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

/// The `name=value` pair of the first `Set-Cookie` of `res`, ready to send back as `Cookie`.
pub fn set_cookie_pair(res: &TestResponse) -> Option<String> {
    let value = res.headers.get(header::SET_COOKIE)?.to_str().ok()?;
    value.split(';').next().map(str::to_string)
}

/// `POST /sso/handoff {handoff, use}` with the browser's `lullaby_sso_handoff=<token>` cookie pair
/// when it has one.
pub fn handoff_request(secret: &str, use_: &str, cookie: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/sso/handoff")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    builder
        .body(Body::from(
            serde_json::json!({ "handoff": secret, "use": use_ }).to_string(),
        ))
        .expect("valid request")
}

/// `POST /sso/handoff {handoff, use: "auto", flow_id?}`.
pub async fn post_handoff_auto(
    app: &Router,
    secret: &str,
    flow_id: Option<&str>,
    cookie: Option<&str>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/sso/handoff")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = serde_json::json!({ "handoff": secret, "use": "auto", "flow_id": flow_id });
    send(
        app,
        builder
            .body(Body::from(body.to_string()))
            .expect("valid request"),
    )
    .await
}

/// A step-up proof of `purpose` for `session`, stored as `complete_step_up` stores it: `method`
/// is how it was proved (`passkey`, `totp`, `otp`) and `anchor` the organization its factor was
/// anchored for. Tests of the approval routes spend these.
pub async fn mint_step_up_proof(
    state: &AppState,
    user_id: uuid::Uuid,
    session: uuid::Uuid,
    purpose: &str,
    method: Option<&str>,
    anchor: Option<uuid::Uuid>,
) -> String {
    let proof = format!("spt_{}", uuid::Uuid::new_v4().simple());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof_with(&lullaby_storage::NewStepUpProof {
            token_hash: &lullaby_core::JwtService::hash_refresh_token(&proof),
            user_id,
            session_id: session,
            purpose,
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(300),
            method,
            sso_org_id: None,
            anchor_org_id: anchor,
        })
        .await
        .expect("store a step-up proof");
    proof
}

/// Make a verified domain govern and enforce, as an owner's approval and the policy route
/// would: tests written before domain approval seed their domains through this.
pub async fn govern_domain(
    state: &AppState,
    org_id: uuid::Uuid,
    domain_id: uuid::Uuid,
    by: uuid::Uuid,
) {
    let store = state.storage.organizations();
    let mut tx = state.storage.begin().await.expect("begin");
    store
        .approve_domain_in(&mut tx, org_id, domain_id, by)
        .await
        .expect("approve the domain");
    tx.commit().await.expect("commit");
    assert!(store
        .set_domain_enforced(domain_id, true)
        .await
        .expect("enforce the domain"));
}

/// Make the organization's pending SSO draft its live connection, as the interim approval route
/// does. Tests that configure a connection and then sign in call this.
pub async fn publish_draft(state: &AppState, org_id: uuid::Uuid, actor: uuid::Uuid) {
    let draft = state
        .storage
        .sso_drafts()
        .get(org_id)
        .await
        .expect("read the draft")
        .expect("a draft to publish");
    crate::handlers::sso_draft::publish(
        state,
        org_id,
        crate::handlers::sso_draft::MemberActor::User(actor),
        draft.version,
    )
    .await
    .unwrap_or_else(|e| panic!("publish failed: {}", e.message()));
}

pub async fn post_handoff(
    app: &Router,
    secret: &str,
    use_: &str,
    cookie: Option<&str>,
) -> TestResponse {
    send(app, handoff_request(secret, use_, cookie)).await
}

/// The stored handoff of a finished SSO sign-in (found by its secret's hash) and the session it
/// points at.
pub async fn handoff_session(
    state: &AppState,
    secret: &str,
) -> (lullaby_storage::SsoHandoff, lullaby_common::Session) {
    use sha2::Digest;
    let hash = hex::encode(sha2::Sha256::digest(secret.as_bytes()));
    let handoff = state
        .storage
        .sso_handoffs()
        .get(&hash)
        .await
        .expect("read the handoff")
        .expect("the handoff is stored by its hash");
    let session = state
        .storage
        .sessions()
        .get(handoff.session_id)
        .await
        .expect("read the session")
        .expect("the handoff's session");
    (handoff, session)
}

/// The `organization_id` of every audit row with exactly this key and actor, newest first. A
/// row that names no organization shows as `None`.
pub async fn audit_organizations(
    state: &AppState,
    key: &str,
    actor: uuid::Uuid,
) -> Vec<Option<uuid::Uuid>> {
    let page = state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            key_prefix: Some(key.to_string()),
            actor_id: Some(actor.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .expect("list audit events");
    page.events
        .into_iter()
        .filter(|e| e.key == key)
        .map(|e| e.organization_id)
        .collect()
}

/// Send one request through a clone of `app` and collect the response.
pub async fn send(app: &Router, req: Request<Body>) -> TestResponse {
    let resp = app
        .clone()
        .oneshot(req)
        .await
        .expect("router is infallible");
    let (parts, body) = resp.into_parts();
    let body = axum::body::to_bytes(body, 4 * 1024 * 1024)
        .await
        .expect("read response body")
        .to_vec();
    TestResponse {
        status: parts.status,
        headers: parts.headers,
        body,
    }
}

/// Request with no body.
pub async fn request(app: &Router, method: Method, uri: &str) -> TestResponse {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("valid request");
    send(app, req).await
}

/// Request with an `Accept` header and no body.
pub async fn request_accept(
    app: &Router,
    method: Method,
    uri: &str,
    accept: Option<&str>,
) -> TestResponse {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(accept) = accept {
        builder = builder.header(header::ACCEPT, accept);
    }
    send(app, builder.body(Body::empty()).expect("valid request")).await
}

/// JSON request with `content-type: application/json`.
pub async fn request_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: &serde_json::Value,
) -> TestResponse {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("valid request");
    send(app, req).await
}

/// [`request_json`] with extra request headers, such as `x-real-ip`.
pub async fn request_json_with(
    app: &Router,
    method: Method,
    uri: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str)],
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    send(
        app,
        builder
            .body(Body::from(body.to_string()))
            .expect("valid request"),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

    /// Every audit write of every test in one database queues on the one chain-head row, so a
    /// busy run makes a write wait. The production limit (5 s) failed a test in whichever
    /// place it was unlucky; the harness waits [`TEST_DB_WAIT_SECS`]. A side connection holds the
    /// head for longer than the production limit: the harness's write waits and succeeds, one
    /// with a 1 s limit fails, which shows that the limit is what decides.
    /// DB-backed; takes about 8 s.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_busy_audit_chain_head_is_waited_for_by_test_states() {
        use lullaby_common::audit::{key, AuditActor, AuditEvent};
        let Some(url) = test_database_url() else {
            return;
        };
        let state = test_state().await;
        assert_eq!(
            state.config.database.acquire_timeout_secs,
            TEST_DB_WAIT_SECS
        );
        let event = || {
            AuditEvent::new(key::INTERACTION_REGISTER_SUBMIT)
                .actor(AuditActor::system("chain-wait-test"))
        };
        let side = sqlx::PgPool::connect(&url).await.expect("side connection");
        let mut held = side.begin().await.expect("begin");
        sqlx::query("SELECT 1 FROM audit_chain_head WHERE id = TRUE FOR UPDATE")
            .execute(&mut *held)
            .await
            .expect("hold the chain head");

        let patient = {
            let storage = Arc::clone(&state.storage);
            let event = event();
            tokio::spawn(async move { storage.audit().record_event(&event).await })
        };
        let impatient = (*state.storage)
            .clone()
            .with_audit_chain_lock_timeout_secs(1);
        let refused = impatient.audit().record_event(&event()).await;
        assert!(
            refused.is_err(),
            "a 1 s limit must give up while the head is held"
        );
        // Past the production limit of 5 s.
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
        held.commit().await.expect("release the chain head");
        let written = patient.await.expect("task");
        assert!(
            written.is_ok(),
            "the test harness's write must wait for the head: {written:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn spa_pages_get_index_html() {
        let app = test_app().await;
        for path in [
            "/login",
            "/register",
            "/password/reset/abc123",
            "/email/verify/abc123",
            "/recover",
            "/authorize/consent",
        ] {
            let resp = request_accept(&app, Method::GET, path, Some(BROWSER_ACCEPT)).await;
            assert_eq!(resp.status, StatusCode::OK, "GET {path}");
            assert!(
                resp.content_type().starts_with("text/html"),
                "GET {path} content-type {}",
                resp.content_type()
            );
            assert!(
                resp.text().contains("<html") || resp.text().contains("<!doctype"),
                "GET {path} body"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn head_login_is_ok() {
        let app = test_app().await;
        let resp = request_accept(&app, Method::HEAD, "/login", Some(BROWSER_ACCEPT)).await;
        assert_eq!(resp.status, StatusCode::OK);
        assert!(resp.content_type().starts_with("text/html"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn retired_account_recover_routes_are_gone() {
        // `/account/recover` promised a link that could never be sent (no recovery email is
        // ever verified). The recovery ladder replaces it; nothing may answer here.
        let app = test_app().await;
        for path in ["/account/recover", "/account/recover/abc123"] {
            let body = serde_json::json!({"email": "a@example.com", "new_password": "x"});
            let resp = request_json(&app, Method::POST, path, &body).await;
            assert!(
                !resp.status.is_success(),
                "POST {path} answered {}",
                resp.status
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn put_login_is_json_405() {
        let app = test_app().await;
        let resp = request(&app, Method::PUT, "/login").await;
        assert_eq!(resp.status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(resp.content_type().starts_with("application/json"));
        assert_eq!(resp.json()["error"], "method_not_allowed");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn post_login_empty_body_reaches_api_handler() {
        let app = test_app().await;
        let resp = request(&app, Method::POST, "/login").await;
        assert!(resp.status.is_client_error(), "status {}", resp.status);
        assert!(!resp.content_type().starts_with("text/html"));
        eprintln!(
            "POST /login empty body -> {} content-type '{}'",
            resp.status,
            resp.content_type()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn post_login_wrong_credentials_is_json_4xx() {
        if test_database_url().is_none() {
            return;
        }
        let app = test_app().await;
        let body = serde_json::json!({
            "email": format!("nobody-{}@example.invalid", uuid::Uuid::new_v4()),
            "password": "wrong-password-123",
        });
        let resp = request_json(&app, Method::POST, "/login", &body).await;
        assert!(resp.status.is_client_error(), "status {}", resp.status);
        assert!(
            resp.content_type().starts_with("application/json"),
            "content-type {}",
            resp.content_type()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_post_only_route_with_json_accept_is_405_with_allow() {
        let app = test_app().await;
        let resp =
            request_accept(&app, Method::GET, "/oauth/token", Some("application/json")).await;
        assert_eq!(resp.status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(resp.content_type().starts_with("application/json"));
        assert_eq!(resp.json()["error"], "method_not_allowed");
        let allow = resp
            .headers
            .get(header::ALLOW)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(allow.contains("POST"), "Allow header was '{allow}'");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_post_only_route_without_accept_is_405_json() {
        let app = test_app().await;
        let resp = request_accept(&app, Method::GET, "/token/introspect", None).await;
        assert_eq!(resp.status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(resp.content_type().starts_with("application/json"));
        assert_eq!(resp.json()["error"], "method_not_allowed");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wildcard_accept_does_not_get_spa_shell() {
        let app = test_app().await;
        let resp = request_accept(&app, Method::GET, "/login", Some("*/*")).await;
        assert_eq!(resp.status, StatusCode::METHOD_NOT_ALLOWED);
        assert!(resp.content_type().starts_with("application/json"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_route_without_token_is_401_not_spa() {
        let app = test_app().await;
        // GET /admin/users is a real GET admin route.
        let resp = request_accept(&app, Method::GET, "/admin/users", Some(BROWSER_ACCEPT)).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert!(!resp.content_type().starts_with("text/html"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn protected_post_only_route_never_serves_spa_without_token() {
        let app = test_app().await;

        // Non-browser client: never the SPA shell, never 200.
        let resp = request_accept(
            &app,
            Method::GET,
            "/2fa/totp/setup",
            Some("application/json"),
        )
        .await;
        assert!(
            resp.status == StatusCode::METHOD_NOT_ALLOWED
                || resp.status == StatusCode::UNAUTHORIZED,
            "status {}",
            resp.status
        );
        assert!(!resp.content_type().starts_with("text/html"));

        // Browser navigation: the method-not-allowed fallback sits outside the
        // route's auth layer, so it serves the public SPA shell (byte-identical
        // to what the static fallback serves for any unknown path). No API data.
        let resp = request_accept(&app, Method::GET, "/2fa/totp/setup", Some(BROWSER_ACCEPT)).await;
        let shell = request_accept(&app, Method::GET, "/no-such-page", Some(BROWSER_ACCEPT)).await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body, shell.body);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn protected_get_route_without_token_is_401() {
        let app = test_app().await;
        let resp = request_accept(&app, Method::GET, "/profile", Some("application/json")).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    }
}

// ── A fake OpenID provider ──────────────────────────────────────────────────────

/// An OpenID provider on 127.0.0.1: a discovery document, a JWKS with the test RSA key, and a
/// token endpoint that accepts the code `good-code` and answers with an ID token signed with
/// that key. The upstream-provider and the organization-SSO tests both use it.
#[derive(Clone)]
pub struct Stub {
    pub base: String,
    pub key: Arc<RsaKeyPair>,
    /// Claims the token endpoint signs (iss, aud, iat, exp are added).
    pub claims: Arc<Mutex<serde_json::Value>>,
    pub token_calls: Arc<AtomicUsize>,
    pub last_form: Arc<Mutex<HashMap<String, String>>>,
    /// Client id and secret of the last token request that sent them as HTTP Basic.
    pub last_basic: Arc<Mutex<Option<(String, String)>>>,
    /// When set, the token endpoint returns this ID token as it is.
    pub forced_id_token: Arc<Mutex<Option<String>>>,
    /// When false the discovery document answers 404 (a provider without one).
    pub discovery: Arc<AtomicBool>,
    /// How many times the discovery document was requested.
    pub discovery_calls: Arc<AtomicUsize>,
    /// How many times the JWKS was requested.
    pub jwks_calls: Arc<AtomicUsize>,
    /// When set, the JWKS publishes this key instead of `key` (a provider that rotated).
    pub jwks_key: Arc<Mutex<Option<Arc<RsaKeyPair>>>>,
    /// When set, `sign` puts this in `iss` instead of the provider's own address.
    pub issuer_override: Arc<Mutex<Option<String>>>,
}

impl Stub {
    pub fn sign(&self, claims: serde_json::Value, aud: &str, exp_in: i64) -> String {
        self.sign_with(&self.key, claims, aud, exp_in)
    }

    /// Like `sign`, with another key (a forged token).
    pub fn sign_with(
        &self,
        key: &RsaKeyPair,
        mut claims: serde_json::Value,
        aud: &str,
        exp_in: i64,
    ) -> String {
        let now = chrono::Utc::now().timestamp();
        let issuer = lock(&self.issuer_override)
            .clone()
            .unwrap_or_else(|| self.base.clone());
        claims["iss"] = serde_json::json!(issuer);
        claims["aud"] = serde_json::json!(aud);
        claims["iat"] = serde_json::json!(now);
        claims["exp"] = serde_json::json!(now + exp_in);
        lullaby_core::keys::sign_claims(key, &claims).expect("sign test token")
    }
}

type StubState = axum::extract::State<Stub>;

async fn stub_config(axum::extract::State(s): StubState) -> axum::response::Response {
    use axum::response::IntoResponse;
    s.discovery_calls.fetch_add(1, Ordering::SeqCst);
    if !s.discovery.load(Ordering::SeqCst) {
        return StatusCode::NOT_FOUND.into_response();
    }
    axum::Json(serde_json::json!({
        "issuer": s.base,
        "authorization_endpoint": format!("{}/authorize", s.base),
        "token_endpoint": format!("{}/token", s.base),
        "jwks_uri": format!("{}/jwks", s.base),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
    .into_response()
}

async fn stub_jwks(axum::extract::State(s): StubState) -> axum::Json<serde_json::Value> {
    s.jwks_calls.fetch_add(1, Ordering::SeqCst);
    let published = lock(&s.jwks_key)
        .clone()
        .unwrap_or_else(|| Arc::clone(&s.key));
    axum::Json(serde_json::to_value(published.to_jwks()).unwrap_or_default())
}

/// `Authorization: Basic base64(urlencode(id):urlencode(secret))`, as the OAuth crate sends it.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).ok()?;
    let raw = String::from_utf8(raw).ok()?;
    let (id, secret) = raw.split_once(':')?;
    Some((
        urlencoding::decode(id).ok()?.into_owned(),
        urlencoding::decode(secret).ok()?.into_owned(),
    ))
}

async fn stub_token(
    axum::extract::State(s): StubState,
    headers: HeaderMap,
    axum::Form(form): axum::Form<HashMap<String, String>>,
) -> (StatusCode, axum::Json<serde_json::Value>) {
    s.token_calls.fetch_add(1, Ordering::SeqCst);
    *lock(&s.last_form) = form.clone();
    let basic = basic_credentials(&headers);
    *lock(&s.last_basic) = basic.clone();
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("code").map(String::as_str) != Some("good-code")
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "invalid_grant"})),
        );
    }
    let id_token = match lock(&s.forced_id_token).clone() {
        Some(forced) => forced,
        None => {
            let claims = lock(&s.claims).clone();
            let aud = form
                .get("client_id")
                .cloned()
                .or_else(|| basic.map(|(id, _)| id))
                .unwrap_or_default();
            s.sign(claims, &aud, 300)
        }
    };
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "access_token": "stub-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "id_token": id_token,
        })),
    )
}

/// Start a stub provider that signs and publishes with `key`.
pub async fn spawn_stub(key: Arc<RsaKeyPair>) -> Stub {
    use axum::routing::{get, post};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub provider");
    // A path unique to this stub: the provider key cache is per issuer and lives for the whole
    // test process, and a later test can be given the port of one that has finished. With the
    // port alone as the issuer, that test would be checked against the old stub's keys.
    let prefix = format!("/{}", uuid::Uuid::new_v4().simple());
    let base = format!(
        "http://{}{prefix}",
        listener.local_addr().expect("stub address")
    );
    let stub = Stub {
        base,
        key,
        claims: Arc::new(Mutex::new(serde_json::json!({}))),
        token_calls: Arc::new(AtomicUsize::new(0)),
        last_form: Arc::new(Mutex::new(HashMap::new())),
        last_basic: Arc::new(Mutex::new(None)),
        forced_id_token: Arc::new(Mutex::new(None)),
        discovery: Arc::new(AtomicBool::new(true)),
        discovery_calls: Arc::new(AtomicUsize::new(0)),
        jwks_calls: Arc::new(AtomicUsize::new(0)),
        jwks_key: Arc::new(Mutex::new(None)),
        issuer_override: Arc::new(Mutex::new(None)),
    };
    let router = Router::new()
        .route("/.well-known/openid-configuration", get(stub_config))
        .route("/jwks", get(stub_jwks))
        .route("/token", post(stub_token))
        .with_state(stub.clone());
    let router = Router::new().nest(&prefix, router);
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    stub
}

#[cfg(test)]
mod redis_tests {
    use super::*;
    use lullaby_storage::cache::RECENT_ADD_SCRIPT;

    #[test]
    fn require_redis_reads_one_and_true_only() {
        assert!(redis_required(Some("1")));
        assert!(redis_required(Some(" TRUE ")));
        assert!(!redis_required(Some("0")));
        assert!(!redis_required(Some("")));
        assert!(!redis_required(None));
    }

    #[test]
    fn recent_script_touches_only_its_declared_key() {
        // Dragonfly refuses a script that builds keys inside: every `redis.call` must name
        // KEYS[1] as its key.
        let calls: Vec<&str> = RECENT_ADD_SCRIPT
            .lines()
            .filter(|l| l.contains("redis.call("))
            .collect();
        assert!(
            calls.len() >= 6,
            "the script should make its calls: {calls:?}"
        );
        for line in calls {
            assert!(
                line.contains(", KEYS[1]"),
                "a redis.call that does not take KEYS[1] as its key: {line}"
            );
        }
        assert!(!RECENT_ADD_SCRIPT.contains("ARGV[1] .."));
    }

    /// A time well clear of zero, so `now - SPAN` stays positive.
    const T: u64 = 1_800_000_000;
    const SPAN: u64 = 3600;

    #[tokio::test]
    async fn duplicate_member_does_not_raise_the_count() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let c = &redis.cache;
        assert_eq!(
            c.recent_add("t:dup", "a", T, SPAN, 50).await.unwrap(),
            Some(1)
        );
        assert_eq!(
            c.recent_add("t:dup", "b", T, SPAN, 50).await.unwrap(),
            Some(2)
        );
        assert_eq!(
            c.recent_add("t:dup", "a", T + 1, SPAN, 50).await.unwrap(),
            Some(2)
        );
        assert_eq!(
            c.recent_add("t:dup", "b", T + 2, SPAN, 50).await.unwrap(),
            Some(2)
        );
        assert_eq!(c.recent_count("t:dup", T + 2, SPAN).await.unwrap(), Some(2));
    }

    #[tokio::test]
    async fn cap_holds_without_adding() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let c = &redis.cache;
        for m in ["a", "b", "c"] {
            c.recent_add("t:cap", m, T, SPAN, 3).await.unwrap();
        }
        // A fourth distinct member is not added; the size stays at the cap.
        assert_eq!(
            c.recent_add("t:cap", "d", T, SPAN, 3).await.unwrap(),
            Some(3)
        );
        assert_eq!(
            c.recent_add("t:cap", "e", T, SPAN, 3).await.unwrap(),
            Some(3)
        );
        // An existing member still answers the same size (and is not an error).
        assert_eq!(
            c.recent_add("t:cap", "a", T, SPAN, 3).await.unwrap(),
            Some(3)
        );
        // "d" was never stored: the set still has room for it only after it is raised.
        assert_eq!(
            c.recent_add("t:cap", "d", T, SPAN, 4).await.unwrap(),
            Some(4)
        );
    }

    #[tokio::test]
    async fn members_older_than_the_span_stop_counting_and_make_room() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let c = &redis.cache;
        c.recent_add("t:old", "a", T, SPAN, 2).await.unwrap();
        c.recent_add("t:old", "b", T + 100, SPAN, 2).await.unwrap();
        // Just inside the span both count; at exactly `SPAN` after it, "a" is out.
        assert_eq!(
            c.recent_count("t:old", T + SPAN - 1, SPAN).await.unwrap(),
            Some(2)
        );
        assert_eq!(
            c.recent_count("t:old", T + SPAN, SPAN).await.unwrap(),
            Some(1)
        );
        // A write drops it, so a new member fits under the cap.
        assert_eq!(
            c.recent_add("t:old", "c", T + SPAN, SPAN, 2).await.unwrap(),
            Some(2)
        );
        assert_eq!(
            c.recent_count("t:old", T + SPAN + 100, SPAN).await.unwrap(),
            Some(1)
        );
    }

    #[tokio::test]
    async fn a_member_time_never_moves_back() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let c = &redis.cache;
        c.recent_add("t:back", "a", T + 1000, SPAN, 50)
            .await
            .unwrap();
        // A write from an instance whose clock is behind does not age the member.
        c.recent_add("t:back", "a", T, SPAN, 50).await.unwrap();
        assert_eq!(
            c.recent_count("t:back", T + SPAN + 500, SPAN)
                .await
                .unwrap(),
            Some(1)
        );
    }

    #[tokio::test]
    async fn the_key_lives_one_span_after_its_last_write() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let c = &redis.cache;
        c.recent_add("t:ttl", "a", T, 100, 50).await.unwrap();
        let ttl = c.ttl("t:ttl").await.unwrap().expect("the key has a TTL");
        assert!((1..=100).contains(&ttl), "ttl {ttl}");
    }

    #[tokio::test]
    async fn counts_come_back_in_pairs() {
        let Some(redis) = test_redis().await else {
            return;
        };
        let c = &redis.cache;
        c.incr_by_with_ttl("t:pair:1", 3, 100).await.unwrap();
        assert_eq!(
            c.get_counts("t:pair:1", "t:pair:2").await.unwrap(),
            Some((3, 0))
        );
    }

    #[tokio::test]
    async fn no_cache_answers_none() {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        assert_eq!(cache.recent_add("k", "m", 1, 60, 5).await.unwrap(), None);
        assert_eq!(cache.recent_count("k", 1, 60).await.unwrap(), None);
        assert_eq!(cache.get_counts("k", "l").await.unwrap(), None);
    }
}
