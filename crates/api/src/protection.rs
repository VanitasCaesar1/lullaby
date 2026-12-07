//! Abuse protection: the keyed hashes behind every counter (`site/content/docs/operations/protection.mdx`).
//!
//! A counter key or set member is `HMAC-SHA-256(PROTECTION_KEY, domain || 0x00 || value)`
//! truncated to 16 hex characters, so a stolen cache or log cannot be brute-forced back to an
//! IPv4 address or a phone number, and the same value hashed as an address, a device and
//! an account gives three unrelated keys. Raw values never go into a cache key or a log.
//!
//! The thresholds and the decision are in `lullaby_common::protection`; this file holds what needs
//! a crypto crate (the common crate has neither `hmac` nor `ipnet`) and the counters.
//!
//! **Counters** live in the cache, keyed by the keyed hashes above, and count over the last hour.
//! The distinct signals (accounts per address or device, addresses per account, identifiers per
//! address) are capped sets of last-seen times (`prot:<kind>:<key>`), so their count is exact. The
//! plain counters (failures, successes, wrong codes) keep one-hour windows
//! (`prot:<kind>:<key>:<window>`) and read the previous one in proportion to what is left of it
//! (`rules::sliding`). **The pre-check** reads them before a credential is checked, waits
//! when a level says so, and hands back a [`Pre`]; a route that then finds the credential wrong
//! asks `pre.refusal(false)` whether to answer 429, and one that finds it right never does.
//! **The recorders** ([`password_failed`], [`second_factor_failed`], [`code_failed`],
//! [`password_correct`]) write the counters after the check. Every cache error fails open:
//! the lockout book in Postgres is the first line, these are the second.

use std::net::IpAddr;
use std::time::Duration;

use axum::http::HeaderMap;
use hmac::{Hmac, KeyInit, Mac};
use ipnet::Ipv6Net;
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent};
use lullaby_common::config::PROTECTION_KEY_MIN_BYTES;
use lullaby_common::protection::{
    self as rules, Caller, Decision, Level, Levels, Signal, Surface, DELAY_MS, MAX_DELAYED,
    SET_CAP, WINDOW_SECS,
};
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::handlers::security_alert::AlertKind;
use crate::{client_ip, AppState};

type HmacSha256 = Hmac<Sha256>;

/// Hex characters kept from the MAC: 64 bits, enough to keep counters apart, too few to be a
/// useful fingerprint of anything.
const KEY_HEX_LEN: usize = 16;

/// Prefix lengths of a "client" on IPv6: one subscriber gets a /64, so a person who rotates
/// within it is still one client.
const IPV6_CLIENT_PREFIX: u8 = 64;

/// The server key behind every protection key. Never printed, never serialised.
pub struct ProtectionKey {
    key: Vec<u8>,
}

impl std::fmt::Debug for ProtectionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtectionKey(<redacted>)")
    }
}

impl ProtectionKey {
    /// A key from configured bytes (`PROTECTION_KEY`, at least 32 bytes).
    pub fn from_bytes(key: Vec<u8>) -> Result<Self, String> {
        if key.len() < PROTECTION_KEY_MIN_BYTES {
            return Err(format!(
                "PROTECTION_KEY is too short: it needs at least {PROTECTION_KEY_MIN_BYTES} bytes"
            ));
        }
        Ok(Self { key })
    }

    /// A random key for this process, for a run without `PROTECTION_KEY` (dev, tests; production
    /// refuses to boot without it). Counters keyed by it do not survive a restart.
    pub fn random() -> Self {
        let mut key = vec![0u8; PROTECTION_KEY_MIN_BYTES];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    fn mac(&self, domain: &str, value: &str) -> String {
        // HMAC accepts a key of any length, so this cannot fail; an empty tag would only make
        // every key equal, which the tests catch, rather than panic a request.
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.key) else {
            return String::new();
        };
        mac.update(domain.as_bytes());
        mac.update(&[0]);
        mac.update(value.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(KEY_HEX_LEN);
        for byte in tag.iter().take(KEY_HEX_LEN / 2) {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }

    /// The IP key of a client address. IPv6 is reduced to its /64 and an IPv4-mapped IPv6 address
    /// is read as the IPv4 address it carries, so one client has one key.
    pub fn ip_key(&self, ip: IpAddr) -> String {
        self.mac("ip", &client_network(ip))
    }

    /// The device key of a client-sent fingerprint (`device_fingerprint` or
    /// `X-Device-Fingerprint`). `None` for a blank fingerprint: a client that sends nothing has no
    /// device signal, and none is invented from the user agent.
    pub fn device_key(&self, fingerprint: &str) -> Option<String> {
        let fingerprint = fingerprint.trim();
        (!fingerprint.is_empty()).then(|| self.mac("device", fingerprint))
    }

    /// The cache key of the "this password is not in a breach" memo for an account: the account
    /// and 8 hex characters of the MAC of its stored password hash, so a password change makes a
    /// new key and the old memo is never read again.
    pub fn breach_memo_key(&self, user_id: Uuid, password_hash: &str) -> String {
        let tag = self.mac("breach", password_hash);
        format!("breach_ok:{user_id}:{}", &tag[..tag.len().min(8)])
    }

    /// The key of an IdP identity in one organization: what `sso_idp_sessions` stores in place of
    /// the NameID (64 bits of the HMAC, like every key here: within one organization's NameIDs a
    /// collision needs about 2^32 of them and would end one more same-organization person's
    /// bound sessions). The organization is part of the input, so one hash means one identity
    /// at one organization. Rotating `PROTECTION_KEY` orphans every stored row (design C.7).
    pub fn idp_session_key(&self, org_id: Uuid, name_id: &str) -> String {
        self.mac("idp_session", &format!("{org_id}\u{0}{name_id}"))
    }

    /// The account key of an identifier (an email, a phone number or a username), normalised so
    /// the spellings of one identifier agree. Used for unknown identifiers, so they count like
    /// known ones.
    pub fn account_key(&self, identifier: &str) -> String {
        self.mac("account", &normalise_identifier(identifier))
    }
}

/// The address a client is counted as: IPv4 as is, IPv6 as its /64 network.
fn client_network(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let net = Ipv6Net::new(v6, IPV6_CLIENT_PREFIX)
                .map(|n| n.trunc().network())
                .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
            format!("{net}/{IPV6_CLIENT_PREFIX}")
        }
    }
}

/// One spelling per identifier: an email is lowercased and trimmed; a phone number keeps its
/// digits behind a leading `+` (as the user store does); anything else (a directory username) is
/// lowercased and trimmed.
fn normalise_identifier(identifier: &str) -> String {
    let trimmed = identifier.trim();
    if trimmed.contains('@') {
        return trimmed.to_lowercase();
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    let looks_like_phone = !digits.is_empty()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '-' | '(' | ')' | '.'));
    if looks_like_phone {
        format!("+{digits}")
    } else {
        trimmed.to_lowercase()
    }
}

// ── Counters, the pre-check and the recorders ───────────────────────

/// Plain counters live two windows: a read counts part of the previous one (`rules::sliding`).
const COUNTER_TTL_SECS: u64 = 2 * WINDOW_SECS;

/// Nobody who reaches a pre-check can show a widget here: the sends that read S4 already demand
/// a token from every widget-capable caller, so a soft level only has the wait left to add.
const NO_WIDGET: Caller = Caller {
    widget_capable: false,
};

/// Header a client may send its device fingerprint in when the body has no field for it (read by
/// the session-binding middleware as well).
const DEVICE_FINGERPRINT_HEADER: &str = "x-device-fingerprint";

/// The plain counters' window now: seconds since the epoch over [`WINDOW_SECS`] (tests name
/// counter keys with it).
#[cfg(test)]
pub(crate) fn window_index() -> u64 {
    Now::current().window()
}

/// The `Retry-After` of a refusal. Only the hard level refuses, and it needs a distinct count
/// that counts the last hour: without new failures it has gone an hour after the latest one.
const RETRY_AFTER_SECS: u64 = WINDOW_SECS;

/// One reading of the clock: a pre-check or recorder takes it once, so the window, the weight of
/// the previous window and the cut-off of the distinct sets all agree.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Now(u64);

impl Now {
    pub(crate) fn current() -> Self {
        Self(now_secs())
    }

    /// A given time in seconds since the epoch (tests write in the past with it).
    #[cfg(test)]
    pub(crate) fn at(secs: u64) -> Self {
        Self(secs)
    }

    pub(crate) fn secs(self) -> u64 {
        self.0
    }

    fn window(self) -> u64 {
        self.0 / WINDOW_SECS
    }

    fn elapsed(self) -> u64 {
        self.0 % WINDOW_SECS
    }
}

fn now_secs() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// `prot:<kind>:<key>:<window>`: a plain counter. `key` is a keyed hash or an account id, never a
/// raw value.
pub(crate) fn counter_key(kind: &str, key: &str, window: u64) -> String {
    format!("prot:{kind}:{key}:{window}")
}

/// `prot:<kind>:<key>`: a distinct set of last-seen times. `key` as in [`counter_key`].
pub(crate) fn set_key(kind: &str, key: &str) -> String {
    format!("prot:{kind}:{key}")
}

/// Who a request is, as far as the counters can tell: the keys of its address and its device.
/// An address that names a server (`client_ip::IpSource`) has no key, and a client that sent no
/// fingerprint has no device key.
pub struct Ctx {
    ip_key: Option<String>,
    device_key: Option<String>,
}

impl Ctx {
    /// From the request headers the client-address middleware wrote, and the fingerprint the body
    /// carried (`device_fingerprint`), falling back to `X-Device-Fingerprint`.
    pub fn new(state: &AppState, headers: &HeaderMap, fingerprint: Option<&str>) -> Self {
        let ip_key = client_ip::source_from_headers(headers)
            .is_attributed()
            .then(|| client_ip::from_headers(headers).parse::<IpAddr>().ok())
            .flatten()
            .map(|ip| state.protection_key.ip_key(ip));
        let fingerprint = fingerprint
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .or_else(|| {
                headers
                    .get(DEVICE_FINGERPRINT_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|f| !f.is_empty())
            });
        let device_key = fingerprint.and_then(|f| state.protection_key.device_key(f));
        Self { ip_key, device_key }
    }

    /// The address key, `None` for an unattributed address.
    pub fn ip_key(&self) -> Option<&str> {
        self.ip_key.as_deref()
    }

    /// The device key, `None` when the client sent no fingerprint.
    pub fn device_key(&self) -> Option<&str> {
        self.device_key.as_deref()
    }
}

/// The account a check was about: its id when the route had resolved one, otherwise the
/// identifier the caller typed (an unknown one counts like a known one).
#[derive(Debug, Clone, Copy)]
pub enum Who<'a> {
    Account(Uuid),
    Identifier(&'a str),
}

impl Who<'_> {
    /// The `<acct>` of the counters: the account id, or the account key of the identifier.
    fn member(&self, state: &AppState) -> String {
        match self {
            Who::Account(id) => id.to_string(),
            Who::Identifier(identifier) => state.protection_key.account_key(identifier),
        }
    }
}

/// What the pre-check decided for one request, to be asked again once the credential is checked.
#[derive(Debug, Clone, Copy)]
pub struct Pre {
    decision: Decision,
    retry_after: u64,
}

impl Pre {
    /// What was decided: the captcha gate of a free start route acts on it
    /// (`require_captcha_if_risky`); the others ask [`Pre::refusal`].
    pub fn decision(&self) -> Decision {
        self.decision
    }

    /// `Some(seconds to wait)` when the request must be answered 429: only a failing credential
    /// at the hard level. A correct one never is.
    pub fn refusal(&self, credential_correct: bool) -> Option<u64> {
        self.decision
            .refuses(credential_correct)
            .then_some(self.retry_after)
    }
}

/// Read the signals a `surface` reads, wait when a level says so, and return the decision.
/// Cache errors fail open: no level, no wait.
pub async fn precheck(state: &AppState, ctx: &Ctx, surface: Surface) -> Pre {
    let now = Now::current();
    let mut levels = Levels::default();
    if surface == Surface::Password {
        if let Some(ip) = ctx.ip_key() {
            levels.ip = read_spread(
                state,
                ("ip_acct", "ip_fail", "ip_ok"),
                ip,
                now,
                rules::ip_level,
            )
            .await;
        }
    }
    if matches!(surface, Surface::Password | Surface::SecondFactor) {
        if let Some(device) = ctx.device_key() {
            levels.device = read_spread(
                state,
                ("dev_acct", "dev_fail", "dev_ok"),
                device,
                now,
                rules::device_level,
            )
            .await;
        }
    }
    let decision = rules::decide(surface, levels, NO_WIDGET);
    let (signal, level) = if levels.ip >= levels.device {
        (Signal::IpSpread, levels.ip)
    } else {
        (Signal::DeviceSpread, levels.device)
    };
    settle(state, surface, decision, signal, level).await
}

/// The pre-check of a message send (an OTP, a reset or a recovery code): reads S4 for the
/// account. A soft level makes the send wait; it never refuses one.
pub async fn precheck_send(state: &AppState, who: Who<'_>) -> Pre {
    let wrong_codes = count(state, "otp_fail", &who.member(state), Now::current()).await;
    let levels = Levels {
        otp: rules::otp_level(wrong_codes),
        ..Levels::default()
    };
    let decision = rules::decide(Surface::MessageSend, levels, NO_WIDGET);
    settle(
        state,
        Surface::MessageSend,
        decision,
        Signal::OtpGuessing,
        levels.otp,
    )
    .await
}

/// The pre-check of `/identify` and `/recovery/initiate` (S6): counts `identifier` among the
/// distinct identifiers this client has asked about in the last hour, and decides from the count. A
/// widget-capable caller past the level is `Challenge` (the route then demands a captcha token);
/// anyone else only waits. Never a refusal. Unlike the other signals this one records what the
/// request does, since these routes never fail. An unattributed address has no key: no count.
pub async fn precheck_identify(
    state: &AppState,
    ctx: &Ctx,
    identifier: &str,
    widget_capable: bool,
) -> Pre {
    let mut levels = Levels::default();
    if let Some(ip) = ctx.ip_key() {
        let member = state.protection_key.account_key(identifier);
        let size = add(state, "id_ident", ip, &member, Now::current()).await;
        levels.identify = rules::identify_level(size);
    }
    let decision = rules::decide(Surface::RiskGatedStart, levels, Caller { widget_capable });
    settle(
        state,
        Surface::RiskGatedStart,
        decision,
        Signal::IdentifySpread,
        levels.identify,
    )
    .await
}

/// S2 for one account: how many distinct addresses failed against it in the last hour. At `Soft` the
/// account is under a spread attack: adaptive MFA reads it as `recent_failures`. Fails open (no
/// cache, no level).
pub async fn account_level(state: &AppState, user_id: Uuid) -> Level {
    rules::account_level(card(state, "acct_ips", &user_id.to_string(), Now::current()).await)
}

/// Writes the audit event for a decision above allow and waits when the decision says so.
async fn settle(
    state: &AppState,
    surface: Surface,
    decision: Decision,
    signal: Signal,
    level: Level,
) -> Pre {
    if decision != Decision::Allow {
        audit_trip(state, surface, signal, level).await;
    }
    if decision.delays() {
        wait().await;
    }
    Pre {
        decision,
        retry_after: RETRY_AFTER_SECS,
    }
}

/// `Security.Signal.Tripped`: the signal, its level and the surface. No address, identifier or
/// count, and no account (the pre-check runs before the account is known). A failed write is
/// logged and never changes the decision.
async fn audit_trip(state: &AppState, surface: Surface, signal: Signal, level: Level) {
    tracing::warn!(
        signal = signal.as_str(),
        level = level.as_str(),
        surface = surface.as_str(),
        "Protection signal tripped"
    );
    let event = AuditEvent::new(audit_key::SECURITY_SIGNAL_TRIPPED)
        .actor(AuditActor::system(surface.as_str()))
        .metadata(serde_json::json!({
            "signal": signal.as_str(),
            "level": level.as_str(),
            "surface": surface.as_str(),
        }));
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!("Failed to record Security.Signal.Tripped: {}", e);
    }
}

/// Requests waiting at once. Past [`MAX_DELAYED`] the wait is skipped, never the request refused:
/// a queue is not worth refusing a correct sign-in.
static DELAY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_DELAYED);

async fn wait() {
    if let Ok(slot) = DELAY_SLOTS.try_acquire() {
        tokio::time::sleep(delay()).await;
        drop(slot);
    }
}

/// The wait of a tripped request; short in tests so a spray does not take a minute.
fn delay() -> Duration {
    if cfg!(test) {
        Duration::from_millis(25)
    } else {
        Duration::from_millis(DELAY_MS)
    }
}

// ── Operator signals: S5 (platform-wide rises) and S7 (the SMS budget) ─────────────────────────

/// Seconds the S7 hourly counters live: the alert level reads the previous day's 24 buckets.
const SMS_COUNTER_TTL_SECS: u64 = 2 * 86_400;

/// The five-minute bucket now: the unit of S5.
pub(crate) fn s5_bucket() -> u64 {
    now_secs() / lullaby_common::protection::S5_BUCKET_SECS
}

/// The hour now, the unit of the SMS budget.
pub(crate) fn sms_hour() -> u64 {
    now_secs() / 3600
}

/// `prot:<kind>:<bucket>`: a platform-wide counter (`glob_fail`, `glob_send`, `glob_sms`). No
/// account, address or identifier is in it.
pub(crate) fn glob_key(kind: &str, bucket: u64) -> String {
    format!("prot:{kind}:{bucket}")
}

/// Counts a failed credential check or a send in the five-minute bucket and raises the operator
/// alert when the bucket passes [`rules::spike_threshold`] of the previous hour. Fails open.
async fn count_platform(state: &AppState, kind: &str, signal: &str) {
    let bucket = s5_bucket();
    let count = match state
        .cache
        .incr_with_ttl(&glob_key(kind, bucket), COUNTER_TTL_SECS)
        .await
    {
        Ok(Some(count)) => count,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter write failed: {}", e);
            return;
        }
    };
    // Under the floor there is nothing to compare with the history: skip the twelve reads.
    if count <= rules::S5_FLOOR {
        return;
    }
    let previous = previous_buckets(state, kind, bucket, 12).await;
    if count > rules::spike_threshold(&previous) {
        raise_operator(state, AlertKind::SigninSpike, signal).await;
    }
}

/// The `n` buckets of `kind` before `bucket` (0 for an absent one).
async fn previous_buckets(state: &AppState, kind: &str, bucket: u64, n: u64) -> Vec<u64> {
    let reads = (1..=n.min(bucket)).map(|back| async move {
        state
            .cache
            .get_count(&glob_key(kind, bucket - back))
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
    });
    futures_util::future::join_all(reads).await
}

async fn raise_operator(state: &AppState, kind: AlertKind, signal: &str) {
    crate::handlers::security_alert::raise(
        state,
        &HeaderMap::new(),
        crate::handlers::security_alert::Alert {
            kind,
            scope: crate::handlers::security_alert::Scope::Operators,
            user_id: None,
            method: None,
            email: true,
            extra: Some(serde_json::json!({ "signal": signal })),
            actor: None,
        },
    )
    .await;
}

/// Counts an e-mail send (a code, a magic link) in S5. Not a cost signal, so it never refuses and
/// fails open.
pub async fn count_email_send(state: &AppState) {
    count_platform(state, "glob_send", "sends").await;
}

/// `prot:sms_cc:<calling code>:<hour>`: the SMS sends to one country this hour.
fn country_key(code: &str, hour: u64) -> String {
    format!("prot:sms_cc:{code}:{hour}")
}

/// Seconds until the clock hour ends: the `Retry-After` of a budget refusal.
fn secs_to_next_hour() -> u64 {
    (3600 - now_secs() % 3600).max(1)
}

fn sms_budget_exhausted() -> ApiError {
    ApiError::from_code(
        ErrorCode::RateLimited,
        "Too many requests. Try again later.",
    )
    .with_retry_after(secs_to_next_hour())
}

/// A text costs money, so a budget that cannot be counted refuses (503) unless the operator set
/// `sms.fail_open_when_cache_down`.
fn sms_budget_unreadable(state: &AppState) -> Result<(), ApiError> {
    if state.config.sms.fail_open_when_cache_down {
        return Ok(());
    }
    tracing::error!("SMS budget unavailable: the cache cannot count, so the send is refused");
    Err(ApiError::from_code(
        ErrorCode::RateLimitUnavailable,
        "Phone verification is temporarily unavailable. Try again shortly.",
    ))
}

/// The destination policy alone (`sms.blocked_prefixes`, `sms.allowed_country_codes`): pure, so a
/// route can refuse a number before it spends a per-number limit. [`admit_sms`] checks it again.
pub fn check_sms_destination(state: &AppState, phone: &str) -> Result<(), ApiError> {
    destination(state, phone).map(|_| ())
}

/// The calling code of the configured country `phone` is in, when the policy allows it.
fn destination(state: &AppState, phone: &str) -> Result<Option<String>, ApiError> {
    state.config.sms.check_destination(phone).map_err(|why| {
        tracing::warn!(reason = ?why, "SMS destination refused by policy");
        ApiError::from_code(
            ErrorCode::PhoneNumberRejected,
            "We can't send codes to this number.",
        )
    })
}

/// The gate in front of every SMS code send: the destination policy, then the budgets.
///
/// 1. `phone` (E.164) must pass `sms.blocked_prefixes` and `sms.allowed_country_codes`
///    (`PhoneNumberRejected`, 400). Nothing is counted and no provider is called for a refusal.
/// 2. The send is counted against the country's hourly budget (`sms.country_hourly_limits`) and the
///    platform's (`sms.hourly_ceiling`). A send past either is refused (`RateLimited`, 429 with
///    `Retry-After` to the end of the hour) and gives its count back, so a flood at the ceiling
///    cannot keep raising the history the alert level reads. The count past the alert level
///    raises the operator alert.
/// 3. A cache that cannot count refuses (`RateLimitUnavailable`, 503), or sends when the operator
///    set `sms.fail_open_when_cache_down`.
///
/// Call it once per send, after the checks that need no cost and right before the provider.
pub async fn admit_sms(state: &AppState, phone: &str) -> Result<(), ApiError> {
    let cfg = &state.config.sms;
    let country = destination(state, phone)?;
    count_platform(state, "glob_send", "sends").await;

    let hour = sms_hour();
    // The country's budget first: it is the narrower one.
    let country_budget = country.as_deref().and_then(|code| {
        cfg.country_limit(code)
            .map(|limit| (country_key(code, hour), limit))
    });
    if let Some((key, limit)) = &country_budget {
        match state.cache.incr_with_ttl(key, SMS_COUNTER_TTL_SECS).await {
            Ok(Some(count)) if count > *limit => {
                refund(state, key).await;
                return Err(sms_budget_exhausted());
            }
            Ok(Some(_)) => {}
            Ok(None) => sms_budget_unreadable(state)?,
            Err(e) => {
                tracing::warn!(counter = "sms_cc", "Protection counter write failed: {}", e);
                sms_budget_unreadable(state)?;
            }
        }
    }
    let global = glob_key("glob_sms", hour);
    let count = match state
        .cache
        .incr_with_ttl(&global, SMS_COUNTER_TTL_SECS)
        .await
    {
        Ok(Some(count)) => count,
        Ok(None) => return sms_budget_unreadable(state),
        Err(e) => {
            tracing::warn!(
                counter = "glob_sms",
                "Protection counter write failed: {}",
                e
            );
            return sms_budget_unreadable(state);
        }
    };
    if count > cfg.hourly_ceiling {
        refund(state, &global).await;
        if let Some((key, _)) = &country_budget {
            refund(state, key).await;
        }
        return Err(sms_budget_exhausted());
    }
    if count > rules::SMS_ALERT_FLOOR && count > sms_alert_level(state).await {
        raise_operator(state, AlertKind::SmsBudget, "sms").await;
    }
    Ok(())
}

/// Gives back the count of a send that was refused.
async fn refund(state: &AppState, key: &str) {
    if let Err(e) = state.cache.decr_by(key, 1).await {
        tracing::warn!("Protection counter refund failed: {}", e);
    }
}

/// The SMS count above which the operators are told: the larger of the floor and five times the
/// median of the previous day's hourly buckets.
pub(crate) async fn sms_alert_level(state: &AppState) -> u64 {
    let hour = sms_hour();
    let reads = (1..=24u64.min(hour)).map(|back| async move {
        state
            .cache
            .get_count(&glob_key("glob_sms", hour - back))
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
    });
    let previous = futures_util::future::join_all(reads).await;
    rules::sms_alert_threshold(&previous)
}

/// `Some(refusal)` when this hour's SMS sends have reached `sms.hourly_ceiling`, or when the
/// cache cannot say (unless `sms.fail_open_when_cache_down`): the password-reset and recovery
/// routes answer it before any lookup. It depends on the platform-wide count only, so it tells
/// nothing about any account. The refusal is `429` with `Retry-After` at the ceiling and `503`
/// when the count is unreadable. [`admit_sms`] still counts and checks each send.
pub async fn sms_ceiling(state: &AppState) -> Option<ApiError> {
    // With SMS off nothing is sent, so there is no budget to read.
    if !state.sms_service.is_enabled() {
        return None;
    }
    let count = match state
        .cache
        .get_count(&glob_key("glob_sms", sms_hour()))
        .await
    {
        Ok(Some(count)) => count,
        // Nothing counted yet this hour: a cache that answers says `None` for an absent key,
        // and one that is not connected says it too, so tell them apart.
        Ok(None) if state.cache.is_available().await => 0,
        Ok(None) => return sms_budget_unreadable(state).err(),
        Err(e) => {
            tracing::warn!(
                counter = "glob_sms",
                "Protection counter read failed: {}",
                e
            );
            return sms_budget_unreadable(state).err();
        }
    };
    (count >= state.config.sms.hourly_ceiling).then(sms_budget_exhausted)
}

/// A wrong password, or an unknown identifier: S1 and S3 count the account and the failure, S2
/// counts the address against the account.
pub async fn password_failed(state: &AppState, ctx: &Ctx, who: Who<'_>) {
    password_failed_at(state, ctx, who, Now::current()).await;
}

/// [`password_failed`] at a given time.
pub(crate) async fn password_failed_at(state: &AppState, ctx: &Ctx, who: Who<'_>, now: Now) {
    let member = who.member(state);
    let (_, _, spread) = tokio::join!(
        note_spread(state, ("ip_acct", "ip_fail"), ctx.ip_key(), &member, now),
        note_spread(
            state,
            ("dev_acct", "dev_fail"),
            ctx.device_key(),
            &member,
            now
        ),
        note_account_spread(state, ctx, &member, now),
    );
    alert_on_spread(state, who, spread).await;
    count_platform(state, "glob_fail", "failures").await;
}

/// A wrong second factor. S1 counts it only when the challenge began with a password (a stranger
/// can start those); S2 counts every one.
pub async fn second_factor_failed(state: &AppState, ctx: &Ctx, who: Who<'_>, password_first: bool) {
    let now = Now::current();
    let member = who.member(state);
    let ip = ctx.ip_key().filter(|_| password_first);
    let (_, spread) = tokio::join!(
        note_spread(state, ("ip_acct", "ip_fail"), ip, &member, now),
        note_account_spread(state, ctx, &member, now),
    );
    alert_on_spread(state, who, spread).await;
    count_platform(state, "glob_fail", "failures").await;
}

/// A wrong code at a code-verify route. S2 and S4 only: never S1, so a crowd typing codes behind
/// one address cannot trip the address signal.
pub async fn code_failed(state: &AppState, ctx: &Ctx, who: Who<'_>) {
    let now = Now::current();
    let member = who.member(state);
    let (spread, _) = tokio::join!(
        note_account_spread(state, ctx, &member, now),
        bump(state, "otp_fail", &member, now),
    );
    alert_on_spread(state, who, spread).await;
    count_platform(state, "glob_fail", "failures").await;
}

/// S2 at soft for a known account: the holder is told (`many_ips_failed`, once an hour: the alert
/// de-duplicates, so every failure past the threshold may ask). An unknown identifier has no
/// holder to tell.
async fn alert_on_spread(state: &AppState, who: Who<'_>, distinct_addresses: u64) {
    if let Who::Account(user_id) = who {
        if rules::account_level(distinct_addresses) >= Level::Soft {
            crate::handlers::security_alert::raise_account(
                state,
                None,
                crate::handlers::security_alert::AlertKind::ManyIpsFailed,
                user_id,
                true,
            )
            .await;
        }
    }
}

/// A correct password: the successes the hard level's ratio compares the failures with.
pub async fn password_correct(state: &AppState, ctx: &Ctx) {
    let now = Now::current();
    tokio::join!(
        async {
            if let Some(ip) = ctx.ip_key() {
                bump(state, "ip_ok", ip, now).await;
            }
        },
        async {
            if let Some(device) = ctx.device_key() {
                bump(state, "dev_ok", device, now).await;
            }
        },
    );
}

async fn note_spread(
    state: &AppState,
    (accounts, failures): (&str, &str),
    key: Option<&str>,
    member: &str,
    now: Now,
) {
    let Some(key) = key else { return };
    tokio::join!(
        add(state, accounts, key, member, now),
        bump(state, failures, key, now),
    );
}

/// S2: the address counted against the account. Returns how many distinct addresses have failed
/// against it in the last hour (0 when this request has no address key or the cache is down).
async fn note_account_spread(state: &AppState, ctx: &Ctx, member: &str, now: Now) -> u64 {
    match ctx.ip_key() {
        Some(ip) => add(state, "acct_ips", member, ip, now).await,
        None => 0,
    }
}

async fn read_spread(
    state: &AppState,
    (accounts, failures, successes): (&str, &str, &str),
    key: &str,
    now: Now,
    level: fn(u64, u64, u64) -> Level,
) -> Level {
    let (distinct, failed, ok) = tokio::join!(
        card(state, accounts, key, now),
        count(state, failures, key, now),
        count(state, successes, key, now),
    );
    level(distinct, failed, ok)
}

/// Records `member` as seen now in the capped set `<kind>:<key>` and returns how many distinct
/// members it has seen in the last hour (0 when the cache is down or errors). Fails open.
async fn add(state: &AppState, kind: &str, key: &str, member: &str, now: Now) -> u64 {
    match state
        .cache
        .recent_add(
            &set_key(kind, key),
            member,
            now.secs(),
            WINDOW_SECS,
            SET_CAP,
        )
        .await
    {
        Ok(size) => size.unwrap_or(0),
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter write failed: {}", e);
            0
        }
    }
}

/// Counts one more on `<kind>:<key>` in the current window. Fails open.
async fn bump(state: &AppState, kind: &str, key: &str, now: Now) {
    if let Err(e) = state
        .cache
        .incr_with_ttl(&counter_key(kind, key, now.window()), COUNTER_TTL_SECS)
        .await
    {
        tracing::warn!(counter = kind, "Protection counter write failed: {}", e);
    }
}

/// Distinct members of the set `<kind>:<key>` seen in the last hour; 0 when absent, unreachable
/// or erroring (fail open).
async fn card(state: &AppState, kind: &str, key: &str, now: Now) -> u64 {
    match state
        .cache
        .recent_count(&set_key(kind, key), now.secs(), WINDOW_SECS)
        .await
    {
        Ok(size) => size.unwrap_or(0),
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter read failed: {}", e);
            0
        }
    }
}

/// The counter `<kind>:<key>` over the last hour: the current window and the weighted previous one
/// (`rules::sliding`); 0 when unreachable or erroring (fail open).
async fn count(state: &AppState, kind: &str, key: &str, now: Now) -> u64 {
    let window = now.window();
    let current = counter_key(kind, key, window);
    let previous = counter_key(kind, key, window.saturating_sub(1));
    match state.cache.get_counts(&current, &previous).await {
        Ok(Some((current, previous))) => rules::sliding(current, previous, now.elapsed()),
        Ok(None) => 0,
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter read failed: {}", e);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> ProtectionKey {
        ProtectionKey::from_bytes(vec![byte; 32]).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn keys_are_keyed_and_stable() {
        let k = key(1);
        let a = k.ip_key(ip("203.0.113.5"));
        // Stable: the same key and value give the same answer.
        assert_eq!(a, k.ip_key(ip("203.0.113.5")));
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        // Different values differ.
        assert_ne!(a, k.ip_key(ip("203.0.113.6")));
        // Not an unkeyed hash of the value: a second key disagrees (and so does the plain value).
        assert_ne!(a, key(2).ip_key(ip("203.0.113.5")));
        assert!(!a.contains("203"));
        // The same text in two roles is two unrelated keys.
        assert_ne!(
            k.device_key("203.0.113.5").unwrap(),
            k.ip_key(ip("203.0.113.5"))
        );
        assert_ne!(k.account_key("203.0.113.5"), k.ip_key(ip("203.0.113.5")));
    }

    #[test]
    fn the_mac_matches_a_known_answer() {
        // Persisted counters are keyed by this value; a library change must not move it.
        let k = ProtectionKey::from_bytes(vec![7; 32]).unwrap();
        assert_eq!(k.mac("ip", "203.0.113.5"), "d75aad5b76882634");
    }

    #[test]
    fn key_change_changes_every_key() {
        let (a, b) = (key(1), key(2));
        assert_ne!(a.ip_key(ip("203.0.113.5")), b.ip_key(ip("203.0.113.5")));
        assert_ne!(a.ip_key(ip("2001:db8::1")), b.ip_key(ip("2001:db8::1")));
        assert_ne!(a.device_key("fp-1"), b.device_key("fp-1"));
        assert_ne!(
            a.account_key("someone@example.com"),
            b.account_key("someone@example.com")
        );
    }

    #[test]
    fn ipv6_groups_by_slash_64() {
        let k = key(1);
        // One subscriber's /64: any host part is the same client.
        assert_eq!(
            k.ip_key(ip("2001:db8:1:2::1")),
            k.ip_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        // Another /64 is another client.
        assert_ne!(
            k.ip_key(ip("2001:db8:1:2::1")),
            k.ip_key(ip("2001:db8:1:3::1"))
        );
        // An IPv4-mapped IPv6 address is the IPv4 address.
        assert_eq!(
            k.ip_key(ip("::ffff:203.0.113.5")),
            k.ip_key(ip("203.0.113.5"))
        );
    }

    #[test]
    fn breach_memo_key_follows_the_account_and_the_stored_hash() {
        let k = key(1);
        let user = Uuid::new_v4();
        let memo = k.breach_memo_key(user, "$argon2id$hash-one");
        assert_eq!(memo, k.breach_memo_key(user, "$argon2id$hash-one"));
        assert!(memo.starts_with(&format!("breach_ok:{user}:")));
        let tag = memo.rsplit(':').next().unwrap();
        assert_eq!(tag.len(), 8);
        assert!(tag.chars().all(|c| c.is_ascii_hexdigit()));
        // A password change (a new stored hash), another account or another server key: new key.
        assert_ne!(memo, k.breach_memo_key(user, "$argon2id$hash-two"));
        assert_ne!(
            memo,
            k.breach_memo_key(Uuid::new_v4(), "$argon2id$hash-one")
        );
        assert_ne!(memo, key(2).breach_memo_key(user, "$argon2id$hash-one"));
        // The hash itself is not in the key.
        assert!(!memo.contains("argon2"));
    }

    #[test]
    fn a_device_key_needs_a_fingerprint() {
        let k = key(1);
        assert_eq!(k.device_key(""), None);
        assert_eq!(k.device_key("   "), None);
        assert_eq!(k.device_key(" fp-1 "), k.device_key("fp-1"));
        assert_ne!(k.device_key("fp-1"), k.device_key("fp-2"));
    }

    #[test]
    fn account_key_normalises_the_spelling() {
        let k = key(1);
        assert_eq!(
            k.account_key(" Someone@Example.COM "),
            k.account_key("someone@example.com")
        );
        assert_eq!(
            k.account_key("+91 98765-43210"),
            k.account_key("+919876543210")
        );
        assert_eq!(
            k.account_key("919876543210"),
            k.account_key("+919876543210")
        );
        assert_eq!(k.account_key("Dr.Rao"), k.account_key("dr.rao"));
        assert_ne!(
            k.account_key("a@example.com"),
            k.account_key("b@example.com")
        );
    }

    #[test]
    fn a_short_key_is_refused_and_never_printed() {
        let err = ProtectionKey::from_bytes(b"SHORTSECRETVALUE".to_vec()).unwrap_err();
        assert!(err.contains("too short"), "{err}");
        assert!(!err.contains("SHORTSECRETVALUE"), "{err}");
        let shown = format!("{:?}", key(7));
        assert!(
            !shown.contains('7') && shown.contains("redacted"),
            "{shown}"
        );
    }

    #[test]
    fn a_random_key_differs_per_process_call() {
        let (a, b) = (ProtectionKey::random(), ProtectionKey::random());
        assert_ne!(a.ip_key(ip("203.0.113.5")), b.ip_key(ip("203.0.113.5")));
    }
}
