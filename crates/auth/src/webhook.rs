//! Webhook delivery (hooks v2).
//!
//! Hook events are queued by `lullaby-storage` (`DbHookDispatcher`, fired from
//! `AuditStore::record_event`). This module makes the HTTP calls: [`WebhookService::run_worker`]
//! claims due rows from `webhook_deliveries` (`FOR UPDATE SKIP LOCKED`, see
//! `WebhookStore::claim_due`), POSTs the stored payload, and records the outcome. A 2xx answer
//! is `delivered`; anything else is retried after 1m, 5m, 30m, 2h, 6h and 24h (each +-20%
//! jitter) and marked `failed` after the seventh failed attempt.
//!
//! # Signing (Standard Webhooks)
//!
//! Every request carries
//!
//! - `webhook-id`: the delivery id. Stable across retries of one delivery, new for a replay;
//!   receivers dedupe on it.
//! - `webhook-timestamp`: unix seconds when this attempt was made. Receivers should reject
//!   timestamps more than a few minutes old.
//! - `webhook-signature`: `v1,<base64(hmac_sha256(key, "{id}.{timestamp}.{body}"))>`.
//!
//! `key` is the webhook secret. Secrets this service generates look like `whsec_<base64>`;
//! as the Standard Webhooks libraries do, the part after `whsec_` is base64-decoded to get the
//! key bytes. A secret that is not in that form (one chosen by the admin) is used as its raw
//! UTF-8 bytes, so a receiver written against this module's [`sign_v1`] verifies both.
//!
//! # Deprecated headers
//!
//! For one release after hooks v2 the old headers are still sent so existing receivers keep
//! working: `X-Lullaby-Signature: sha256=<hex hmac_sha256(secret bytes, body)>`,
//! `X-Lullaby-Event` and `X-Lullaby-Delivery`. They are removed in the release after hooks v2
//! ships; switch to the `webhook-*` headers. (The body is the v2 payload, not the old
//! `{id, event, timestamp, attempt, data}` envelope.)

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::net_guard::{GuardedClient, NetGuardError};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use lullaby_common::webhook::{ATTEMPT_TIMEOUT_SECS, MAX_RESPONSE_BODY_BYTES};
use lullaby_common::{Result, WebhookConfig};
use lullaby_storage::webhooks::{
    clean_response_body, AttemptOutcome, ClaimedDelivery, DeliveryState, WebhookDelivery,
};
use lullaby_storage::Storage;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use tokio::sync::watch;
use tracing::{error, info, warn};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Prefix of generated secrets, as in the Standard Webhooks libraries.
pub const SECRET_PREFIX: &str = "whsec_";
/// How often the worker looks for due deliveries.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Deliveries claimed per worker pass (and attempted concurrently).
pub const BATCH_SIZE: i64 = 25;

/// Host of a webhook URL for logging. The path and query can carry secrets
/// (Slack-style tokens), so they are never logged.
fn webhook_host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid-url".to_owned())
}

/// A fresh signing secret: `whsec_` and 32 random bytes in base64.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "{SECRET_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

/// The HMAC key bytes for a stored secret (see the module docs).
fn signing_key(secret: &str) -> Vec<u8> {
    secret
        .strip_prefix(SECRET_PREFIX)
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .unwrap_or_else(|| secret.as_bytes().to_vec())
}

fn mac_for(secret: &str, id: &str, timestamp: i64, body: &[u8]) -> Option<HmacSha256> {
    let mut mac = HmacSha256::new_from_slice(&signing_key(secret)).ok()?;
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    Some(mac)
}

/// The `webhook-signature` value: `v1,<base64 hmac_sha256(key, "{id}.{timestamp}.{body}")>`.
/// `None` only if the HMAC cannot be keyed, which does not happen for HMAC-SHA256.
pub fn sign_v1(secret: &str, id: &str, timestamp: i64, body: &[u8]) -> Option<String> {
    let tag = mac_for(secret, id, timestamp, body)?
        .finalize()
        .into_bytes();
    Some(format!(
        "v1,{}",
        base64::engine::general_purpose::STANDARD.encode(tag)
    ))
}

/// Check a `webhook-signature` header value (one or more space-separated `v1,<sig>` entries)
/// in constant time. The timestamp freshness check is the receiver's.
pub fn verify_v1(secret: &str, id: &str, timestamp: i64, body: &[u8], header: &str) -> bool {
    header.split_whitespace().any(|entry| {
        let Some(sig) = entry.strip_prefix("v1,") else {
            return false;
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(sig) else {
            return false;
        };
        mac_for(secret, id, timestamp, body).is_some_and(|mac| mac.verify_slice(&raw).is_ok())
    })
}

/// The deprecated `X-Lullaby-Signature` value: `sha256=<hex hmac_sha256(secret bytes, body)>`.
pub fn legacy_signature(secret: &str, body: &[u8]) -> Option<String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(body);
    Some(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

/// A webhook URL cut down to `scheme://host[:port]` for a reader who may not see the rest: the
/// path and the query can carry a token, and a login in the URL is dropped too. A string that is
/// not a URL gives an empty string rather than itself.
pub fn mask_webhook_url(raw: &str) -> String {
    let Ok(url) = url::Url::parse(raw) else {
        return String::new();
    };
    let Some(host) = url.host_str() else {
        return String::new();
    };
    match url.port() {
        Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
        None => format!("{}://{}", url.scheme(), host),
    }
}

/// Reject a webhook URL that must never be called: not `http(s)`, credentials in the URL, no
/// host, a private, link-local, multicast or unspecified IP literal, or plain `http` to
/// anything but loopback. Loopback is allowed (local development and tests). This checks the URL
/// as typed; a hostname that resolves to a private address is stopped at send time by the guarded
/// resolver of the webhook client (`net_guard`).
pub fn validate_webhook_url(raw: &str) -> std::result::Result<(), &'static str> {
    validate_webhook_url_in(raw, true)
}

/// [`validate_webhook_url`] for a deployment: `allow_loopback` is false on production, where no
/// webhook may name this machine.
pub fn validate_webhook_url_in(
    raw: &str,
    allow_loopback: bool,
) -> std::result::Result<(), &'static str> {
    use std::net::Ipv4Addr;
    if raw.len() > 2048 {
        return Err("url is too long");
    }
    let url = url::Url::parse(raw).map_err(|_| "url is not valid")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url must not contain credentials");
    }
    let loopback = match url.host() {
        None => return Err("url needs a host"),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
    };
    if loopback && !allow_loopback {
        return Err("url points at a private or reserved address");
    }
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => return Err("url must use https"),
        _ => return Err("url must use https"),
    }
    let blocked = match url.host() {
        Some(url::Host::Ipv4(ip)) => {
            ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip == Ipv4Addr::new(100, 100, 100, 200)
        }
        Some(url::Host::Ipv6(ip)) => {
            let seg = ip.segments();
            ip.is_unspecified()
                || ip.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local
                || (seg[0] & 0xffc0) == 0xfe80 // link local
                || ip.to_ipv4_mapped().is_some()
        }
        _ => false,
    };
    if blocked {
        return Err("url points at a private or reserved address");
    }
    Ok(())
}

/// What the worker calls when it suspends an organization's webhook after
/// [`AUTO_SUSPEND_AFTER`](lullaby_storage::webhooks::AUTO_SUSPEND_AFTER) failed deliveries in a row:
/// `(organization_id, webhook_id)`. The API crate installs the owner alert.
pub type SuspendedHandler =
    Arc<dyn Fn(Uuid, Uuid) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Sends queued webhook deliveries.
///
/// Two clients. A platform hook goes through `client` (loopback allowed outside production). An
/// organization's hook goes through `org_client`, which never reaches a loopback, private,
/// link-local or metadata address, by literal or by name, in any environment, and only over
/// `https` ([`WebhookService::attempt`] checks the scheme, the client the address): the check at
/// create time is the first line, this is the second (DNS can change).
pub struct WebhookService {
    client: GuardedClient,
    org_client: GuardedClient,
    on_suspended: OnceLock<SuspendedHandler>,
}

impl WebhookService {
    /// `_configs` is ignored: subscriptions live in the database (`webhooks` table) and the
    /// worker reads them there. The argument stays so existing callers (`main.rs`,
    /// `test_support.rs`) compile unchanged; drop it the next time they are edited.
    ///
    /// The client resolves every name through the guarded resolver (private, link-local, CGNAT and
    /// metadata addresses are dropped; this constructor also allows loopback, for tests and local
    /// development: the server boots through [`for_deployment`](Self::for_deployment), which
    /// refuses loopback on production), ignores `HTTP(S)_PROXY` and follows no redirect. A failure to build it is an error: the
    /// process must not run with a client that dropped those protections.
    pub fn try_new(_configs: Vec<WebhookConfig>) -> std::result::Result<Self, NetGuardError> {
        Self::try_new_with(_configs, true)
    }

    /// The service for one deployment: loopback is allowed everywhere except production.
    pub fn for_deployment(
        configs: Vec<WebhookConfig>,
        deployment: &lullaby_common::config::DeploymentConfig,
    ) -> std::result::Result<Self, NetGuardError> {
        Self::try_new_with(configs, !deployment.is_production())
    }

    fn try_new_with(
        _configs: Vec<WebhookConfig>,
        allow_loopback: bool,
    ) -> std::result::Result<Self, NetGuardError> {
        let build = |allow_loopback| {
            GuardedClient::new(
                allow_loopback,
                Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
                "Lullaby-Webhooks/2",
            )
        };
        Ok(Self::with_clients(build(allow_loopback)?, build(false)?))
    }

    /// A service with the given clients: `client` for platform hooks, `org_client` for an
    /// organization's (tests give it a stub resolver; it must not allow loopback).
    pub fn with_clients(client: GuardedClient, org_client: GuardedClient) -> Self {
        Self {
            client,
            org_client,
            on_suspended: OnceLock::new(),
        }
    }

    /// Install what runs when the worker suspends an organization's webhook. Set once; `false`
    /// when one is already installed.
    pub fn set_suspended_handler(&self, handler: SuspendedHandler) -> bool {
        self.on_suspended.set(handler).is_ok()
    }

    /// [`try_new`](Self::try_new) for callers that cannot continue without a client (tests).
    ///
    /// # Panics
    /// When the client cannot be built.
    pub fn new(configs: Vec<WebhookConfig>) -> Self {
        Self::try_new(configs).expect("the webhook HTTP client builds")
    }

    /// Make one HTTP attempt for `claim` and say how it went. Never panics and never returns
    /// the URL (it can hold a secret) in an error.
    pub async fn attempt(&self, claim: &ClaimedDelivery) -> AttemptOutcome {
        let fail = |error: String| AttemptOutcome::Failed {
            status_code: None,
            response_body: None,
            error,
        };
        let body = match serde_json::to_vec(&claim.payload) {
            Ok(b) => b,
            Err(_) => return fail("payload could not be encoded".to_string()),
        };
        let id = claim.id.to_string();
        let timestamp = chrono::Utc::now().timestamp();
        let (Some(signature), Some(legacy)) = (
            sign_v1(&claim.secret, &id, timestamp, &body),
            legacy_signature(&claim.secret, &body),
        ) else {
            return fail("payload could not be signed".to_string());
        };

        // An organization's hook: https only, and through the client that refuses every private
        // address, whatever the deployment.
        let organization_hook = claim.organization_id.is_some();
        let guarded = if organization_hook {
            if !claim.url.starts_with("https://") {
                warn!(
                    webhook_id = %claim.webhook_id,
                    delivery_id = %claim.id,
                    "Organization webhook URL refused at send time (not https)"
                );
                return fail("url is not allowed".to_string());
            }
            &self.org_client
        } else {
            &self.client
        };
        let request = match guarded.post(&claim.url) {
            Ok(request) => request,
            Err(_) => {
                warn!(
                    webhook_id = %claim.webhook_id,
                    delivery_id = %claim.id,
                    host = %webhook_host(&claim.url),
                    "Webhook URL refused at send time"
                );
                return fail("url is not allowed".to_string());
            }
        };
        let sent = request
            .header("Content-Type", "application/json")
            .header(lullaby_common::headers::WEBHOOK_ID, &id)
            .header(
                lullaby_common::headers::WEBHOOK_TIMESTAMP,
                timestamp.to_string(),
            )
            .header(lullaby_common::headers::WEBHOOK_SIGNATURE, signature)
            // Deprecated; see the module docs.
            .header(lullaby_common::headers::LEGACY_SIGNATURE, legacy)
            .header(lullaby_common::headers::LEGACY_EVENT, &claim.event_type)
            .header(lullaby_common::headers::LEGACY_DELIVERY, &id)
            .body(body)
            .send()
            .await;

        let mut response = match sent {
            Ok(r) => r,
            Err(e) => {
                let what = if e.is_timeout() {
                    format!("timed out after {ATTEMPT_TIMEOUT_SECS}s")
                } else if e.is_connect() {
                    "connection failed".to_string()
                } else {
                    "request failed".to_string()
                };
                warn!(
                    webhook_id = %claim.webhook_id,
                    delivery_id = %claim.id,
                    host = %webhook_host(&claim.url),
                    error = %e.without_url(),
                    "Webhook attempt failed"
                );
                return fail(what);
            }
        };
        let status = response.status();
        // Keep at most 1 KB of the answer; never read more than that from a stranger.
        let mut kept = Vec::new();
        while kept.len() < MAX_RESPONSE_BODY_BYTES {
            match response.chunk().await {
                Ok(Some(chunk)) => kept.extend_from_slice(&chunk),
                _ => break,
            }
        }
        let body_text = clean_response_body(&kept);
        if status.is_success() {
            AttemptOutcome::Delivered {
                status_code: i32::from(status.as_u16()),
                response_body: body_text,
            }
        } else {
            AttemptOutcome::Failed {
                status_code: Some(i32::from(status.as_u16())),
                response_body: Some(body_text),
                error: format!("receiver answered {}", status.as_u16()),
            }
        }
    }

    /// Attempt and record every claim, concurrently. Returns the state each ended in.
    async fn process(
        self: &Arc<Self>,
        storage: &Arc<Storage>,
        claims: Vec<ClaimedDelivery>,
    ) -> Vec<DeliveryState> {
        let mut set = tokio::task::JoinSet::new();
        for claim in claims {
            let svc = Arc::clone(self);
            let storage = Arc::clone(storage);
            set.spawn(async move {
                let outcome = svc.attempt(&claim).await;
                match storage.webhooks().record_attempt(&claim, &outcome).await {
                    Ok(state) => {
                        match &state {
                            DeliveryState::Delivered => info!(
                                webhook_id = %claim.webhook_id,
                                delivery_id = %claim.id,
                                event = %claim.event_type,
                                "Webhook delivered"
                            ),
                            DeliveryState::Failed => error!(
                                webhook_id = %claim.webhook_id,
                                delivery_id = %claim.id,
                                event = %claim.event_type,
                                "Webhook delivery failed for good"
                            ),
                            DeliveryState::FailedAndSuspended {
                                organization_id,
                                webhook_id,
                            } => {
                                error!(
                                    webhook_id = %webhook_id,
                                    organization_id = %organization_id,
                                    "Organization webhook suspended after repeated failures"
                                );
                                if let Some(handler) = svc.on_suspended.get() {
                                    handler(*organization_id, *webhook_id).await;
                                }
                            }
                            _ => {}
                        }
                        state
                    }
                    Err(e) => {
                        error!(delivery_id = %claim.id, error = %e, "Could not record webhook attempt");
                        DeliveryState::Stale
                    }
                }
            });
        }
        let mut states = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(state) = joined {
                states.push(state);
            }
        }
        states
    }

    /// One worker pass: claim up to `limit` due deliveries (`only`: of one webhook) and
    /// attempt them. Returns how many were attempted.
    pub async fn deliver_due(
        self: &Arc<Self>,
        storage: &Arc<Storage>,
        limit: i64,
        only: Option<Uuid>,
    ) -> Result<usize> {
        let claims = storage.webhooks().claim_due(limit, only).await?;
        let n = claims.len();
        if n > 0 {
            self.process(storage, claims).await;
        }
        Ok(n)
    }

    /// Attempt one pending delivery now (the admin `test` endpoint) and return its row.
    /// `None` when the delivery is gone or already being handled.
    pub async fn deliver_now(
        self: &Arc<Self>,
        storage: &Arc<Storage>,
        webhook_id: Uuid,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDelivery>> {
        let Some(claim) = storage.webhooks().claim_one(delivery_id).await? else {
            return storage
                .webhooks()
                .get_delivery(webhook_id, delivery_id)
                .await;
        };
        self.process(storage, vec![claim]).await;
        storage
            .webhooks()
            .get_delivery(webhook_id, delivery_id)
            .await
    }

    /// The delivery worker: every [`POLL_INTERVAL`] take due deliveries until none are left,
    /// until `shutdown` turns true. The pass in progress finishes first (at most one attempt
    /// timeout), so no attempt is abandoned half-recorded.
    pub async fn run_worker(
        self: Arc<Self>,
        storage: Arc<Storage>,
        shutdown: watch::Receiver<bool>,
    ) {
        self.run_worker_for(storage, shutdown, None).await;
    }

    /// [`WebhookService::run_worker`] restricted to one webhook's deliveries (`Some`), for
    /// tests that share a database with other tests. Production passes `None`.
    pub async fn run_worker_for(
        self: Arc<Self>,
        storage: Arc<Storage>,
        mut shutdown: watch::Receiver<bool>,
        only: Option<Uuid>,
    ) {
        info!("Webhook delivery worker started");
        loop {
            if *shutdown.borrow() {
                break;
            }
            loop {
                match self.deliver_due(&storage, BATCH_SIZE, only).await {
                    Ok(n) if n as i64 >= BATCH_SIZE && !*shutdown.borrow() => continue,
                    Ok(_) => break,
                    Err(e) => {
                        error!(error = %e, "Webhook worker pass failed");
                        break;
                    }
                }
            }
            tokio::select! {
                _ = shutdown.changed() => {}
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
        info!("Webhook delivery worker stopped");
    }

    /// Spawn [`WebhookService::run_worker`].
    pub fn spawn_worker(
        self: Arc<Self>,
        storage: Arc<Storage>,
        shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run_worker(storage, shutdown))
    }

    /// Spawn [`WebhookService::run_worker_for`].
    pub fn spawn_worker_for(
        self: Arc<Self>,
        storage: Arc<Storage>,
        shutdown: watch::Receiver<bool>,
        only: Option<Uuid>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run_worker_for(storage, shutdown, only))
    }
}

#[cfg(test)]
mod tests {
    use super::mask_webhook_url;

    #[test]
    fn a_masked_url_keeps_only_scheme_host_and_port() {
        assert_eq!(
            mask_webhook_url("https://hooks.example.com/in/tok_abc?key=1#f"),
            "https://hooks.example.com"
        );
        assert_eq!(
            mask_webhook_url("https://user:pw@hooks.example.com:8443/x"),
            "https://hooks.example.com:8443"
        );
        assert_eq!(mask_webhook_url("not a url /tok_abc"), "");
    }

    use super::*;

    // The Standard Webhooks reference vector (also reproducible with
    // `printf '%s' '<id>.<ts>.<body>' | openssl dgst -sha256 -mac HMAC -macopt hexkey:<key> -binary | base64`).
    const VECTOR_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    const VECTOR_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    const VECTOR_TS: i64 = 1_614_265_330;
    const VECTOR_BODY: &str = r#"{"test": 2432232314}"#;
    const VECTOR_SIG: &str = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

    #[test]
    fn signature_matches_the_standard_webhooks_vector() {
        assert_eq!(
            sign_v1(VECTOR_SECRET, VECTOR_ID, VECTOR_TS, VECTOR_BODY.as_bytes()).as_deref(),
            Some(VECTOR_SIG)
        );
        assert!(verify_v1(
            VECTOR_SECRET,
            VECTOR_ID,
            VECTOR_TS,
            VECTOR_BODY.as_bytes(),
            VECTOR_SIG
        ));
    }

    #[test]
    fn a_secret_without_the_prefix_is_used_as_raw_bytes() {
        // openssl: printf '{"event":"Test"}' | openssl dgst -sha256 -hmac plain-secret
        let body = br#"{"event":"Test"}"#;
        assert_eq!(
            legacy_signature("plain-secret", body).as_deref(),
            Some("sha256=c5d116655eee163ae15915f86fcbcd6f4a8ba9cd294031c237863c1d57dc6d38")
        );
        // The v1 signature of a raw secret is the HMAC over "id.ts.body" with the raw bytes.
        let sig = sign_v1("plain-secret", "d1", 5, body).unwrap();
        assert!(sig.starts_with("v1,"));
        assert!(verify_v1("plain-secret", "d1", 5, body, &sig));
        // A secret that merely starts with the prefix but is not base64 falls back to raw bytes.
        let odd = "whsec_not base64!";
        let sig = sign_v1(odd, "d1", 5, body).unwrap();
        assert!(verify_v1(odd, "d1", 5, body, &sig));
    }

    #[test]
    fn verification_rejects_every_change() {
        let ok = |secret: &str, id: &str, ts: i64, body: &str, header: &str| {
            verify_v1(secret, id, ts, body.as_bytes(), header)
        };
        assert!(ok(
            VECTOR_SECRET,
            VECTOR_ID,
            VECTOR_TS,
            VECTOR_BODY,
            VECTOR_SIG
        ));
        assert!(!ok(
            "whsec_AAAA",
            VECTOR_ID,
            VECTOR_TS,
            VECTOR_BODY,
            VECTOR_SIG
        ));
        assert!(!ok(
            VECTOR_SECRET,
            "msg_other",
            VECTOR_TS,
            VECTOR_BODY,
            VECTOR_SIG
        ));
        assert!(!ok(
            VECTOR_SECRET,
            VECTOR_ID,
            VECTOR_TS + 1,
            VECTOR_BODY,
            VECTOR_SIG
        ));
        assert!(!ok(
            VECTOR_SECRET,
            VECTOR_ID,
            VECTOR_TS,
            r#"{"test": 2432232315}"#,
            VECTOR_SIG
        ));
        for bad in [
            "",
            "v1,",
            "v1,!!!",
            "v2,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
            "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        ] {
            assert!(
                !ok(VECTOR_SECRET, VECTOR_ID, VECTOR_TS, VECTOR_BODY, bad),
                "{bad:?}"
            );
        }
        // Several signatures (a rotation window): any one matching is enough.
        let two = format!("v1,AAAA {VECTOR_SIG}");
        assert!(ok(VECTOR_SECRET, VECTOR_ID, VECTOR_TS, VECTOR_BODY, &two));
    }

    #[test]
    fn generated_secrets_are_prefixed_32_byte_base64_and_distinct() {
        let a = generate_secret();
        let b = generate_secret();
        assert_ne!(a, b);
        let raw = a.strip_prefix(SECRET_PREFIX).unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw)
            .unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(signing_key(&a), bytes, "the key is the decoded part");
    }

    #[test]
    fn webhook_urls_are_validated() {
        for ok in [
            "https://hooks.example.com/lullaby",
            "https://hooks.example.com:8443/a?b=c",
            "http://127.0.0.1:9000/hook",
            "http://localhost:9000/hook",
            "http://[::1]:9000/hook",
        ] {
            assert_eq!(validate_webhook_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "not a url",
            "ftp://example.com/x",
            "javascript:alert(1)",
            "http://hooks.example.com/x",
            "https://user:pw@hooks.example.com/x",
            "https://10.0.0.5/x",
            "https://192.168.1.1/x",
            "https://172.16.0.1/x",
            "https://169.254.169.254/latest/meta-data",
            "https://0.0.0.0/x",
            "https://[fe80::1]/x",
            "https://[fd00::1]/x",
            "https://[::ffff:10.0.0.1]/x",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad}");
        }
        assert!(validate_webhook_url(&format!("https://e.com/{}", "a".repeat(2100))).is_err());
    }

    #[test]
    fn host_for_logs_hides_path_and_query() {
        assert_eq!(
            webhook_host("https://hooks.slack.example/services/T0/B0/SECRET?token=x"),
            "hooks.slack.example"
        );
        assert_eq!(webhook_host("garbage"), "invalid-url");
    }

    // ---- the client is the guarded one ----

    /// A loopback receiver that answers 200 to every request and counts them.
    /// An organization's hook is sent over https only and never to a loopback, private,
    /// link-local or metadata address, by literal or by name, though the platform's client
    /// (loopback allowed, as in development) would reach the same receiver.
    #[tokio::test]
    async fn an_organization_hook_never_reaches_a_private_address() {
        use std::collections::HashMap;
        use std::net::IpAddr;
        use std::sync::atomic::Ordering;

        struct Names(HashMap<String, Vec<IpAddr>>);
        #[async_trait::async_trait]
        impl crate::net_guard::HostLookup for Names {
            async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
                self.0
                    .get(host)
                    .cloned()
                    .ok_or_else(|| std::io::Error::other("no such host"))
            }
        }
        let (port, hits) = receiver().await;
        let names = || {
            std::sync::Arc::new(Names(HashMap::from([
                (
                    "rebound.example.test".to_string(),
                    vec!["127.0.0.1".parse().unwrap()],
                ),
                (
                    "inside.example.test".to_string(),
                    vec!["10.1.2.3".parse().unwrap()],
                ),
            ])))
        };
        let client = |allow_loopback| {
            GuardedClient::with_lookup(names(), allow_loopback, Duration::from_secs(5), "test")
                .expect("the client builds")
        };
        // Platform: loopback allowed (a development deployment). Organization: never.
        let service = WebhookService::with_clients(client(true), client(false));
        let org = |url: String| {
            let mut d = delivery(url);
            d.organization_id = Some(Uuid::new_v4());
            d
        };
        for url in [
            format!("http://127.0.0.1:{port}/hook"),      // not https
            format!("https://127.0.0.1:{port}/hook"),     // loopback literal
            format!("https://[::1]:{port}/hook"),         // loopback v6
            "https://10.0.0.5/hook".to_string(),          // private literal
            "https://169.254.169.254/latest".to_string(), // metadata, link-local
            "https://100.100.100.200/hook".to_string(),   // metadata, CGNAT
            format!("https://rebound.example.test:{port}/hook"), // a name that answers loopback
            "https://inside.example.test/hook".to_string(), // a name that answers a private address
        ] {
            match service.attempt(&org(url.clone())).await {
                AttemptOutcome::Failed { status_code, .. } => {
                    assert_eq!(status_code, None, "{url}")
                }
                other => panic!("{url}: {other:?}"),
            }
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "nothing reached the receiver"
        );
        // The same receiver by the platform's client is reached.
        match service
            .attempt(&delivery(format!("http://127.0.0.1:{port}/hook")))
            .await
        {
            AttemptOutcome::Delivered { status_code, .. } => assert_eq!(status_code, 200),
            other => panic!("{other:?}"),
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    async fn receiver() -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let counter = std::sync::Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = vec![0u8; 8192];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (port, hits)
    }

    fn delivery(url: String) -> ClaimedDelivery {
        ClaimedDelivery {
            id: Uuid::new_v4(),
            webhook_id: Uuid::new_v4(),
            event_type: "User.Created".to_string(),
            payload: serde_json::json!({"event": "User.Created"}),
            attempts: 0,
            url,
            secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw".to_string(),
            organization_id: None,
        }
    }

    #[tokio::test]
    async fn webhook_to_localhost_still_allowed() {
        // T19: webhooks keep loopback for local development, by address and by name.
        let (port, hits) = receiver().await;
        let service = WebhookService::try_new(Vec::new()).expect("the client builds");
        for host in ["127.0.0.1", "localhost"] {
            match service
                .attempt(&delivery(format!("http://{host}:{port}/hook")))
                .await
            {
                AttemptOutcome::Delivered { status_code, .. } => assert_eq!(status_code, 200),
                other => panic!("{host}: {other:?}"),
            }
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn production_webhooks_refuse_loopback() {
        use lullaby_common::config::{DeploymentConfig, DeploymentName};
        use std::sync::atomic::Ordering;
        let (port, hits) = receiver().await;
        let production = DeploymentConfig {
            name: Some(DeploymentName::Production),
            ..Default::default()
        };
        let service = WebhookService::for_deployment(Vec::new(), &production).expect("builds");
        for host in ["127.0.0.1", "localhost", "[::1]"] {
            match service
                .attempt(&delivery(format!("http://{host}:{port}/hook")))
                .await
            {
                AttemptOutcome::Failed {
                    status_code, error, ..
                } => {
                    assert_eq!(status_code, None, "{host}");
                    // A literal is refused by the client's own check, a name by the resolver
                    // (which drops every address, so the connection fails).
                    assert!(
                        error == "url is not allowed" || error == "connection failed",
                        "{host}: {error}"
                    );
                }
                other => panic!("{host}: {other:?}"),
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "no connection was made");

        // Development and an unset name (the loopback runs and the tests) keep loopback.
        for name in [Some(DeploymentName::Development), None] {
            let deployment = DeploymentConfig {
                name,
                ..Default::default()
            };
            let service = WebhookService::for_deployment(Vec::new(), &deployment).unwrap();
            let url = format!("http://127.0.0.1:{port}/hook");
            assert!(
                matches!(
                    service.attempt(&delivery(url)).await,
                    AttemptOutcome::Delivered { .. }
                ),
                "{name:?}"
            );
        }
    }

    #[test]
    fn production_refuses_loopback_webhook_urls_when_they_are_saved() {
        for url in [
            "http://127.0.0.1:9000/hook",
            "http://localhost:9000/hook",
            "http://[::1]:9000/hook",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
        ] {
            assert_eq!(validate_webhook_url(url), Ok(()), "{url}: development");
            assert!(
                validate_webhook_url_in(url, false).is_err(),
                "{url}: production"
            );
        }
        assert_eq!(
            validate_webhook_url_in("https://hooks.example.com/x", false),
            Ok(())
        );
    }

    #[tokio::test]
    async fn a_webhook_never_reaches_private_addresses() {
        // Loopback is the only exception: the metadata address, private ranges and a mapped
        // address are refused at send time, before any connection.
        let service = WebhookService::try_new(Vec::new()).expect("the client builds");
        for url in [
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5/hook",
            "http://100.100.100.200/",
            "http://[::ffff:10.0.0.1]/",
            "http://[fd00::1]/",
        ] {
            match service.attempt(&delivery(url.to_string())).await {
                AttemptOutcome::Failed {
                    status_code, error, ..
                } => {
                    assert_eq!(status_code, None, "{url}");
                    assert_eq!(error, "url is not allowed", "{url}");
                }
                other => panic!("{url}: {other:?}"),
            }
        }
    }
}
