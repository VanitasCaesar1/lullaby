//! Rate limiting middleware and cleanup

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use lullaby_storage::CacheStore;
use std::collections::HashMap;
use std::time::Instant;
use tokio::sync::Mutex;

use crate::AppState;

// ── Public endpoint rate limiter ──────────────────────────────────────────────

/// Tiered limits for public endpoints, per client address.
///
/// Counts live in Dragonfly in fixed windows (`rl:<tier>:<client>:<window>`), so
/// they hold across restarts and replicas. When the cache is unreachable each
/// tier falls back to its in-process counter, which still limits one process;
/// production refuses to boot without a cache URL, so that is a dev and test path.
pub struct PublicRateLimiter {
    /// auth endpoints: /login, /register, /login/phone, /login/passkey/*
    auth: AdminRateLimiter,
    /// routes that text a code: /phone/otp/request, /otp/send, /reset-password/initiate
    otp: AdminRateLimiter,
    /// account lookups that answer whether an account exists or start a reset:
    /// /identify, /password/reset/request, /recovery/initiate, /recovery/send
    lookup: AdminRateLimiter,
    /// token endpoints: /token, /refresh, /token/introspect, /token/revoke
    token: AdminRateLimiter,
    /// SSO starts (`GET /sso/:slug/login`, `POST /sso/:slug/start`), the SAML ACS, the OIDC
    /// callback and `/sso/handoff`: a shift change at a large organization signs many people
    /// in from one NAT address, so it is wider than `auth`.
    sso: AdminRateLimiter,
    /// anonymous SSO starts of one organization, across every address
    sso_org: AdminRateLimiter,
    /// IdP-initiated SAML logout requests of one organization, across every address:
    /// 300 a minute keyed by organization id, charged by the SLO route only, so a forged flood
    /// never spends `sso_org`, the budget real sign-ins use
    sso_slo_org: AdminRateLimiter,
    /// test sign-ins of an organization's SSO connection started by an administrator who is not
    /// an owner (QB5): 10 an hour, keyed by organization id
    sso_test: AdminRateLimiter,
    /// SP key generations (rotate and revoke) of one organization, by a caller whose proof was
    /// good: 5 an hour, keyed by organization id. An RSA-3072 key costs a blocking thread and one
    /// of the two generation slots a first save and `prepare` share
    sp_key_generation: AdminRateLimiter,
    /// test sign-ins started through a setup link: 10 an hour, keyed by link id, and
    /// never shared with `sso_test`, which an outside contact would otherwise exhaust for the
    /// organization's own owners and admins
    setup_link_test: AdminRateLimiter,
    /// every test start, whoever starts it, per client address (`POST .../sso/tests` is a
    /// protected route, so the `sso` tier does not cover it)
    sso_test_ip: AdminRateLimiter,
    /// SCIM requests of one directory token: 600 a minute, keyed by token id. The
    /// SCIM routes sit outside `public_rate_limit_middleware`; `scim::middleware` asks this tier.
    scim_token: AdminRateLimiter,
    /// SCIM requests of one directory, across its tokens: 1,200 a minute, keyed by directory id
    scim_directory: AdminRateLimiter,
    /// general public: everything else in public routes
    general: AdminRateLimiter,
    /// bad credentials of an organization's machine app at `/token`, keyed by client id and
    /// address: 10 in 15 minutes
    m2m_fail: FailureCounter,
}

impl Default for PublicRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl PublicRateLimiter {
    pub fn new() -> Self {
        Self {
            auth: AdminRateLimiter::named("auth", 10, 60),
            otp: AdminRateLimiter::named("otp", 5, 60),
            lookup: AdminRateLimiter::named("lookup", 20, 60),
            token: AdminRateLimiter::named("token", 30, 60),
            sso: AdminRateLimiter::named("sso", 120, 60),
            sso_org: AdminRateLimiter::named("sso_org", 1200, 60),
            sso_slo_org: AdminRateLimiter::named("sso_slo_org", 300, 60),
            sso_test: AdminRateLimiter::named("sso_test", 10, 3600),
            sp_key_generation: AdminRateLimiter::named("sp_key_generation", 5, 3600),
            setup_link_test: AdminRateLimiter::named("setup_link_test", 10, 3600),
            sso_test_ip: AdminRateLimiter::named("sso_test_ip", 30, 3600),
            scim_token: AdminRateLimiter::named("scim_token", 600, 60),
            scim_directory: AdminRateLimiter::named("scim_directory", 1200, 60),
            general: AdminRateLimiter::named("general", 60, 60),
            m2m_fail: FailureCounter::new("m2m_fail", 10, 15 * 60),
        }
    }

    /// The tier a public path belongs to.
    fn tier(&self, path: &str) -> &AdminRateLimiter {
        if is_sso_path(path) {
            &self.sso
        } else if path.contains("/phone/otp/request")
            || path.ends_with("/otp/send")
            || path.ends_with("/reset-password/initiate")
        {
            // Phone is in the body, not available here; the per-number SMS budget
            // is enforced in the handlers.
            &self.otp
        } else if path.ends_with("/identify")
            || path.ends_with("/password/reset/request")
            || path.ends_with("/recovery/initiate")
            || path.ends_with("/recovery/send")
        {
            &self.lookup
        } else if path.contains("/login") || path.contains("/register") {
            &self.auth
        } else if path.contains("/token") || path.contains("/refresh") {
            &self.token
        } else {
            &self.general
        }
    }

    /// The per-organization limit on anonymous SSO starts, keyed by organization id.
    pub fn sso_org(&self) -> &AdminRateLimiter {
        &self.sso_org
    }

    /// The per-organization limit on SAML logout requests, keyed by organization id.
    pub fn sso_slo_org(&self) -> &AdminRateLimiter {
        &self.sso_slo_org
    }

    /// The per-organization hourly budget of an administrator's test starts.
    pub fn sso_test(&self) -> &AdminRateLimiter {
        &self.sso_test
    }

    /// The per-organization hourly budget of SP key generations, keyed by organization id.
    pub fn sp_key_generation(&self) -> &AdminRateLimiter {
        &self.sp_key_generation
    }

    /// The per-link hourly budget of a setup link's test starts, keyed by link id.
    pub fn setup_link_test(&self) -> &AdminRateLimiter {
        &self.setup_link_test
    }

    /// The per-address hourly limit of every test start.
    pub fn sso_test_ip(&self) -> &AdminRateLimiter {
        &self.sso_test_ip
    }

    /// The per-token budget of SCIM requests, keyed by token id.
    pub fn scim_token(&self) -> &AdminRateLimiter {
        &self.scim_token
    }

    /// The per-directory budget of SCIM requests, keyed by directory id.
    pub fn scim_directory(&self) -> &AdminRateLimiter {
        &self.scim_directory
    }

    /// Failed secrets of organization machine apps, per client id and address.
    pub fn m2m_failures(&self) -> &FailureCounter {
        &self.m2m_fail
    }

    pub async fn cleanup(&self) {
        self.sso_test.cleanup().await;
        self.sp_key_generation.cleanup().await;
        self.setup_link_test.cleanup().await;
        self.sso_test_ip.cleanup().await;
        self.sso.cleanup().await;
        self.sso_org.cleanup().await;
        self.sso_slo_org.cleanup().await;
        self.auth.cleanup().await;
        self.otp.cleanup().await;
        self.lookup.cleanup().await;
        self.token.cleanup().await;
        self.general.cleanup().await;
        self.scim_token.cleanup().await;
        self.scim_directory.cleanup().await;
        self.m2m_fail.cleanup().await;
    }
}

/// The six public SSO routes of the `sso` tier (the SAML logout endpoint with them). Matched by segments, so a slug that contains
/// `login` or `token` does not change the tier (the first-link routes `/sso/link/*` keep their
/// own limits and stay in `general`).
fn is_sso_path(path: &str) -> bool {
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    matches!(
        segments.as_slice(),
        ["sso", "handoff"]
            | ["sso", _, "login" | "start"]
            | ["sso", "saml", _, "acs" | "slo"]
            | ["sso", "oidc", _, "callback"]
    ) && segments.get(1) != Some(&"link")
}

/// Rate limit middleware for public auth endpoints.
/// Applies tiered limits based on the request path.
pub async fn public_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_client_ip(&request);
    let tier = state.public_rate_limiter.tier(request.uri().path());
    let allowed = tier.check_shared(&state.cache, &ip).await;

    if !allowed {
        tracing::warn!(
            client = %lullaby_common::redact::redact(&ip),
            tier = tier.name,
            path = %crate::security_headers::loggable_path(&request),
            "Public rate limit exceeded"
        );
        return Err(too_many(tier.retry_after_secs()));
    }

    Ok(next.run(request).await)
}

/// The resolved client address (see `crate::client_ip`), or `unknown`.
fn extract_client_ip(request: &Request) -> String {
    let ip = crate::client_ip::from_headers(request.headers());
    if ip.is_empty() {
        "unknown".to_string()
    } else {
        ip
    }
}

/// Drop expired in-process fallback windows once a minute, so a cache outage
/// does not grow the maps without bound.
pub fn spawn_fallback_cleanup(
    public: std::sync::Arc<PublicRateLimiter>,
    admin: std::sync::Arc<AdminRateLimiter>,
    api_keys: std::sync::Arc<AdminRateLimiter>,
    events: std::sync::Arc<AdminRateLimiter>,
    developer: std::sync::Arc<AdminRateLimiter>,
    developer_credential: std::sync::Arc<AdminRateLimiter>,
    account: std::sync::Arc<AdminRateLimiter>,
) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            public.cleanup().await;
            admin.cleanup().await;
            api_keys.cleanup().await;
            events.cleanup().await;
            developer.cleanup().await;
            developer_credential.cleanup().await;
            account.cleanup().await;
        }
    });
}

/// `429 rate_limited` with `retry_after` and `Retry-After` (RFC 6585): the seconds until the
/// current window ends.
pub(crate) fn too_many(retry_after: u64) -> Response {
    crate::error::ApiError::from_code(
        crate::error::ErrorCode::RateLimited,
        "Too many requests. Try again later.",
    )
    .with_retry_after(retry_after)
    .into_response()
}

/// One rate-limit tier: `max_requests` per `window_secs` per key.
///
/// [`check_shared`](Self::check_shared) counts in Dragonfly; [`check`](Self::check)
/// is the in-process sliding window it falls back to.
pub struct AdminRateLimiter {
    name: &'static str,
    windows: Mutex<HashMap<String, Vec<Instant>>>,
    max_requests: usize,
    window_secs: u64,
}

impl AdminRateLimiter {
    pub fn new(max_requests: usize, window_secs: u64) -> Self {
        Self::named("admin", max_requests, window_secs)
    }

    pub fn named(name: &'static str, max_requests: usize, window_secs: u64) -> Self {
        Self {
            name,
            windows: Mutex::new(HashMap::new()),
            max_requests,
            window_secs,
        }
    }

    /// Seconds until the current fixed window ends (at least 1).
    pub fn retry_after_secs(&self) -> u64 {
        let window = self.window_secs.max(1);
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        (window - now % window).max(1)
    }

    /// Count this request in Dragonfly; fall back to the in-process window when
    /// the cache does not answer.
    pub async fn check_shared(&self, cache: &CacheStore, key: &str) -> bool {
        let window = chrono::Utc::now().timestamp().max(0) as u64 / self.window_secs.max(1);
        let cache_key = format!("rl:{}:{}:{}", self.name, key, window);
        match cache.incr_with_ttl(&cache_key, self.window_secs * 2).await {
            Ok(Some(count)) => count <= self.max_requests as u64,
            Ok(None) => self.check(key).await,
            Err(e) => {
                tracing::warn!(tier = self.name, error = %e, "Rate-limit cache unavailable; counting in process");
                self.check(key).await
            }
        }
    }

    /// Charge `cost` units (a bulk call's items) to `key` in the current window, all or nothing:
    /// false, and nothing charged, when they would pass `max_requests`. Counts in Dragonfly with
    /// the in-process window as the fallback, like [`check_shared`](Self::check_shared).
    pub async fn spend_shared(&self, cache: &CacheStore, key: &str, cost: usize) -> bool {
        let window = chrono::Utc::now().timestamp().max(0) as u64 / self.window_secs.max(1);
        let cache_key = format!("rl:{}:{}:{}", self.name, key, window);
        match cache
            .incr_by_with_ttl(&cache_key, cost as u64, self.window_secs * 2)
            .await
        {
            Ok(Some(count)) if count <= self.max_requests as u64 => return true,
            Ok(Some(_)) => {
                if let Err(e) = cache.decr_by(&cache_key, cost as u64).await {
                    tracing::warn!(tier = self.name, error = %e, "Rate-limit refund failed");
                }
                return false;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(tier = self.name, error = %e, "Rate-limit cache unavailable; counting in process");
            }
        }
        let mut windows = self.windows.lock().await;
        let now = Instant::now();
        let cutoff = now - std::time::Duration::from_secs(self.window_secs);
        let entries = windows.entry(key.to_string()).or_default();
        entries.retain(|t| *t > cutoff);
        if entries.len().saturating_add(cost) > self.max_requests {
            return false;
        }
        entries.extend(std::iter::repeat_n(now, cost));
        true
    }

    async fn check(&self, key: &str) -> bool {
        let mut windows = self.windows.lock().await;
        let now = Instant::now();
        let cutoff = now - std::time::Duration::from_secs(self.window_secs);

        let entries = windows.entry(key.to_string()).or_default();
        entries.retain(|t| *t > cutoff);

        if entries.len() >= self.max_requests {
            return false; // rate limited
        }

        entries.push(now);
        true
    }

    /// Remove expired entries across all keys
    pub async fn cleanup(&self) {
        let mut windows = self.windows.lock().await;
        let cutoff = Instant::now() - std::time::Duration::from_secs(self.window_secs);
        windows.retain(|_, entries| {
            entries.retain(|t| *t > cutoff);
            !entries.is_empty()
        });
    }
}

/// A counter of failures only: [`is_locked`](Self::is_locked) reads it and
/// [`record`](Self::record) adds one, so successes cost nothing and a caller who is locked out is
/// refused without any work. Counts live in Dragonfly in fixed windows (`rl:<name>:<key>:<window>`,
/// an atomic increment with a TTL), so they hold across restarts and replicas; with no cache, or
/// when it fails, the in-process window counts instead (production refuses to boot without a
/// cache URL, so that is a dev and test path).
pub struct FailureCounter {
    name: &'static str,
    max: u64,
    window_secs: u64,
    local: Mutex<HashMap<String, (u64, u64)>>,
}

impl FailureCounter {
    pub fn new(name: &'static str, max: u64, window_secs: u64) -> Self {
        Self {
            name,
            max,
            window_secs,
            local: Mutex::new(HashMap::new()),
        }
    }

    fn window(&self) -> u64 {
        chrono::Utc::now().timestamp().max(0) as u64 / self.window_secs.max(1)
    }

    fn cache_key(&self, key: &str) -> String {
        format!("rl:{}:{}:{}", self.name, key, self.window())
    }

    /// True once `max` failures were recorded for `key` in the current window.
    pub async fn is_locked(&self, cache: &CacheStore, key: &str) -> bool {
        if let Ok(Some(count)) = cache.get_count(&self.cache_key(key)).await {
            return count >= self.max;
        }
        let window = self.window();
        let local = self.local.lock().await;
        matches!(local.get(key), Some((w, count)) if *w == window && *count >= self.max)
    }

    /// Count one failure for `key`.
    pub async fn record(&self, cache: &CacheStore, key: &str) {
        match cache
            .incr_with_ttl(&self.cache_key(key), self.window_secs * 2)
            .await
        {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(counter = self.name, error = %e, "Failure counter cache unavailable; counting in process");
            }
        }
        let window = self.window();
        let mut local = self.local.lock().await;
        let entry = local.entry(key.to_string()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 += 1;
    }

    /// Drop windows that ended.
    pub async fn cleanup(&self) {
        let window = self.window();
        self.local.lock().await.retain(|_, (w, _)| *w == window);
    }
}

/// Strict rate limit for admin endpoints: 30 req/min per IP
pub async fn strict_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let ip = extract_client_ip(&request);

    if !state
        .admin_rate_limiter
        .check_shared(&state.cache, &ip)
        .await
    {
        tracing::warn!(
            client = %lullaby_common::redact::redact(&ip),
            "Admin rate limit exceeded"
        );
        return Err(too_many(state.admin_rate_limiter.retry_after_secs()));
    }

    Ok(next.run(request).await)
}

/// Items a machine client may send through the bulk directory routes in a minute (each bulk
/// call also costs one request in the strict directory bucket).
pub const DIRECTORY_ITEMS_PER_MINUTE: usize = 5_000;

/// The strict limit on the machine directory routes, counted apart from the other
/// `/internal/*` routes from the same address: a bulk provisioning run that reaches the limit
/// must not refuse the same caller's step-up consumes or erasures.
pub async fn directory_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let key = format!("directory:{}", extract_client_ip(&request));
    if !state
        .admin_rate_limiter
        .check_shared(&state.cache, &key)
        .await
    {
        tracing::warn!("Directory rate limit exceeded");
        return Err(too_many(state.admin_rate_limiter.retry_after_secs()));
    }
    Ok(next.run(request).await)
}

/// The limit on `POST /internal/api-keys/verify`: 600 a minute per source address (`apikeys:<ip>`),
/// counted apart from the strict 30 a minute that `/internal/step-up/consume` and the erasure
/// routes share, so a resource server that verifies on every request cannot starve them and a
/// flood of them cannot starve verification.
pub async fn api_key_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let key = format!("apikeys:{}", extract_client_ip(&request));
    if !state
        .api_key_rate_limiter
        .check_shared(&state.cache, &key)
        .await
    {
        tracing::warn!("API key verification rate limit exceeded");
        return Err(too_many(state.api_key_rate_limiter.retry_after_secs()));
    }
    Ok(next.run(request).await)
}

/// The limit on `GET /internal/events`: 120 a minute per source address (`events:<ip>`), counted
/// apart from the strict 30 a minute that `/internal/step-up/consume` and the erasure routes share
/// and from the `apikeys:` bucket, so a poller cannot starve them and they cannot starve it.
pub async fn events_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let key = format!("events:{}", extract_client_ip(&request));
    if !state
        .events_rate_limiter
        .check_shared(&state.cache, &key)
        .await
    {
        tracing::warn!("Event feed rate limit exceeded");
        return Err(too_many(state.events_rate_limiter.retry_after_secs()));
    }
    Ok(next.run(request).await)
}

/// Requests a signed-in account may make to the account routes in a minute. A hosted page or the
/// account center loads in a burst of a handful of requests and nothing polls, so 600 (ten a
/// second) is never reached by a person and still stops a token that floods.
pub const ACCOUNT_REQUESTS_PER_MINUTE: usize = 600;

/// The limit on the signed-in routes: [`ACCOUNT_REQUESTS_PER_MINUTE`] per account (`account`,
/// keyed by user id), so one person behind a shared address does not use up the others' budget
/// and one token cannot flood from many addresses. It must sit inside `auth_middleware` (added
/// before it, so it runs after it): the user id is the `Uuid` extension authentication inserts,
/// and a request that authentication refuses never reaches it, so it spends nobody's budget.
pub async fn account_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let Some(user_id) = request.extensions().get::<uuid::Uuid>().copied() else {
        // Authentication always sets it; without it there is no account to count.
        tracing::error!("Account rate limit ran before authentication");
        return Err(crate::error::ApiError::internal().into_response());
    };
    if !state
        .account_rate_limiter
        .check_shared(&state.cache, &user_id.to_string())
        .await
    {
        tracing::warn!("Account rate limit exceeded");
        return Err(too_many(state.account_rate_limiter.retry_after_secs()));
    }
    Ok(next.run(request).await)
}

/// The address limit on `/developer/v1/*`: 600 a minute per source address (`developer:<ip>`),
/// counted before the credential is looked at. The per-credential limit (120 a minute) runs inside
/// `developer_middleware` once it knows whose request it is. Both are apart from the `apikeys:`
/// bucket and from the strict 30 a minute the step-up and erasure routes share.
pub async fn developer_rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, Response> {
    let key = format!("developer:{}", extract_client_ip(&request));
    if !state
        .developer_rate_limiter
        .check_shared(&state.cache, &key)
        .await
    {
        tracing::warn!("Developer API address rate limit exceeded");
        return Err(too_many(state.developer_rate_limiter.retry_after_secs()));
    }
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lullaby_common::CacheConfig;

    #[test]
    fn paths_fall_into_their_tiers() {
        let l = PublicRateLimiter::new();
        assert_eq!(l.tier("/otp/send").name, "otp");
        assert_eq!(l.tier("/phone/otp/request").name, "otp");
        assert_eq!(l.tier("/identify").name, "lookup");
        assert_eq!(l.tier("/password/reset/request").name, "lookup");
        assert_eq!(l.tier("/recovery/initiate").name, "lookup");
        assert_eq!(l.tier("/recovery/send").name, "lookup");
        assert_eq!(l.tier("/login/mfa").name, "auth");
        assert_eq!(l.tier("/register/email/start").name, "auth");
        assert_eq!(l.tier("/token").name, "token");
        assert_eq!(l.tier("/oauth/revoke").name, "general");
    }

    #[test]
    fn the_sso_routes_share_one_tier_whatever_the_slug_says() {
        let l = PublicRateLimiter::new();
        for path in [
            "/sso/handoff",
            "/sso/acme/login",
            "/sso/acme/start",
            "/sso/login/login",
            "/sso/token-acme/start",
            "/sso/saml/acme/acs",
            "/sso/saml/acme/slo",
            "/sso/oidc/acme/callback",
            "/sso/oidc/register/callback",
        ] {
            assert_eq!(l.tier(path).name, "sso", "{path}");
        }
        // Not starts: metadata, the first-link proof routes and the re-authentication start.
        assert_eq!(l.tier("/sso/saml/acme/metadata").name, "general");
        assert_eq!(l.tier("/sso/link/verify").name, "general");
        assert_eq!(l.tier("/sso/link/email-code").name, "general");
        assert_eq!(l.sso_org().name, "sso_org");
    }

    #[test]
    fn the_slo_path_is_in_the_sso_rate_tier() {
        let l = PublicRateLimiter::new();
        for method_path in [
            "/sso/saml/acme/slo",
            "/sso/saml/token-acme/slo",
            "/sso/saml/login/slo",
        ] {
            assert_eq!(l.tier(method_path).name, "sso", "{method_path}");
        }
        // Its own per-organization budget, apart from the sign-in one.
        assert_eq!(l.sso_slo_org().name, "sso_slo_org");
        assert_ne!(l.sso_slo_org().name, l.sso_org().name);
        // Other `slo` paths are not the logout endpoint.
        assert_eq!(l.tier("/sso/oidc/acme/slo").name, "general");
        assert_eq!(l.tier("/sso/slo").name, "general");
    }

    #[tokio::test]
    async fn without_a_cache_the_process_still_limits() {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        let tier = AdminRateLimiter::named("t", 3, 60);
        for _ in 0..3 {
            assert!(tier.check_shared(&cache, "198.51.100.1").await);
        }
        assert!(!tier.check_shared(&cache, "198.51.100.1").await);
        assert!(tier.check_shared(&cache, "198.51.100.2").await);
    }

    #[tokio::test]
    async fn spending_units_is_all_or_nothing_without_a_cache() {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        let tier = AdminRateLimiter::named("units", 10, 60);
        assert!(tier.spend_shared(&cache, "c1", 6).await);
        assert!(!tier.spend_shared(&cache, "c1", 6).await, "6 more pass 10");
        assert!(
            tier.spend_shared(&cache, "c1", 4).await,
            "a refusal charges nothing"
        );
        assert!(!tier.spend_shared(&cache, "c1", 1).await);
        assert!(tier.spend_shared(&cache, "c2", 10).await, "per key");
    }

    #[tokio::test]
    async fn spending_units_is_all_or_nothing_through_the_cache() {
        let Some(redis) = crate::test_support::test_redis().await else {
            eprintln!("skipped: no redis-server");
            return;
        };
        let a = AdminRateLimiter::named("units_shared", 10, 60);
        let b = AdminRateLimiter::named("units_shared", 10, 60);
        let key = format!("c-{}", uuid::Uuid::new_v4());
        assert!(a.spend_shared(&redis.cache, &key, 6).await);
        assert!(!b.spend_shared(&redis.cache, &key, 6).await);
        assert!(
            b.spend_shared(&redis.cache, &key, 4).await,
            "the refund restored 6 of 10"
        );
        assert!(!a.spend_shared(&redis.cache, &key, 1).await);
    }

    #[tokio::test]
    async fn the_count_is_shared_through_the_cache() {
        let Some(redis) = crate::test_support::test_redis().await else {
            eprintln!("skipped: no redis-server");
            return;
        };
        // Two limiters stand for two processes sharing one Dragonfly.
        let a = AdminRateLimiter::named("shared", 3, 60);
        let b = AdminRateLimiter::named("shared", 3, 60);
        assert!(a.check_shared(&redis.cache, "198.51.100.3").await);
        assert!(b.check_shared(&redis.cache, "198.51.100.3").await);
        assert!(a.check_shared(&redis.cache, "198.51.100.3").await);
        assert!(!b.check_shared(&redis.cache, "198.51.100.3").await);
        // Neither process counted in its own window.
        assert!(a.windows.lock().await.is_empty());
    }
}
