//! The operator signals: S5, the platform-wide rise of failed credential checks
//! and of sends per five minutes, and S7, the SMS budget per hour with its hard ceiling.
//!
//! They need a real Redis (a throwaway local `redis-server`, or `LULLABY_TEST_REDIS_URL`) and the
//! audit table of a `lullaby_test_*` database: each returns at once without them, and fails under
//! `LULLABY_REQUIRE_REDIS=1` / `LULLABY_REQUIRE_DB=1`. The counters are seeded straight into the
//! test Redis; nothing here sends an SMS.

use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_storage::audit::AuditEventFilter;
use serde_json::json;

use super::security_alert_tests::{mail_config, mail_stub};
use crate::client_ip::{CLIENT_IP_HEADER, CLIENT_IP_SOURCE_HEADER};
use crate::protection::{self, Ctx, Who};
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_redis, test_state_with_cache, TestRedis,
};
use crate::AppState;

const OPERATOR: &str = "ops@example.invalid";
const TTL: u64 = 7200;
const PHONE: &str = "+919876543210";

/// Operator alerts have no account to tell them apart by, and the audit table is shared, so the
/// tests of this module run one at a time and each reads only what was written since it began.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn fixture() -> Option<(
    AppState,
    TestRedis,
    chrono::DateTime<chrono::Utc>,
    tokio::sync::MutexGuard<'static, ()>,
)> {
    test_database_url()?;
    let redis = test_redis().await?;
    let turn = ONE_AT_A_TIME.lock().await;
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.security.platform_alert_email = OPERATOR.into();
    })
    .await;
    Some((state, redis, chrono::Utc::now(), turn))
}

fn ctx(state: &AppState) -> Ctx {
    let mut h = HeaderMap::new();
    h.insert(CLIENT_IP_HEADER, HeaderValue::from_static("203.0.113.7"));
    h.insert(CLIENT_IP_SOURCE_HEADER, HeaderValue::from_static("edge"));
    Ctx::new(state, &h, None)
}

/// The `Security.Spike` events since `since` whose `metadata.alert` is `alert`.
async fn spikes(
    state: &AppState,
    since: chrono::DateTime<chrono::Utc>,
    alert: &str,
) -> Vec<StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("Security.Spike".to_string()),
            since: Some(since),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .into_iter()
        .filter(|e| e.metadata.as_ref().is_some_and(|m| m["alert"] == alert))
        .collect()
}

/// Seeds the previous hour's twelve five-minute buckets of `kind` with `each`.
async fn seed_previous_hour(redis: &TestRedis, kind: &str, each: u64) {
    let now = protection::s5_bucket();
    for back in 1..=12u64 {
        redis
            .cache
            .set(
                &protection::glob_key(kind, now - back),
                &each.to_string(),
                TTL,
            )
            .await
            .unwrap();
    }
}

async fn set_current(redis: &TestRedis, kind: &str, count: u64) {
    redis
        .cache
        .set(
            &protection::glob_key(kind, protection::s5_bucket()),
            &count.to_string(),
            TTL,
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn spike_over_five_times_the_median_raises_one_event() {
    let Some((state, redis, since, _turn)) = fixture().await else {
        return;
    };
    // A median of 60 a bucket: the threshold is 300 (above the floor of 100).
    seed_previous_hour(&redis, "glob_fail", 60).await;
    set_current(&redis, "glob_fail", 298).await;
    let c = ctx(&state);
    let who = Who::Identifier("someone@example.invalid");
    protection::password_failed(&state, &c, who).await; // 299
    protection::password_failed(&state, &c, who).await; // 300: not over it
    assert!(spikes(&state, since, "signin_spike").await.is_empty());
    protection::password_failed(&state, &c, who).await; // 301
    let raised = spikes(&state, since, "signin_spike").await;
    assert_eq!(raised.len(), 1);
    let metadata = raised[0].metadata.clone().unwrap();
    assert_eq!(metadata["signal"], "failures");
    // No account, no count, no address.
    assert!(raised[0].targets.is_empty());
    assert_eq!(metadata.as_object().unwrap().len(), 2, "{metadata}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quiet_hour_needs_the_floor_not_five_times_nothing() {
    let Some((state, redis, since, _turn)) = fixture().await else {
        return;
    };
    // No history: the median is 0, so the floor of 100 decides.
    set_current(&redis, "glob_fail", 99).await;
    let c = ctx(&state);
    let who = Who::Identifier("someone@example.invalid");
    protection::password_failed(&state, &c, who).await; // 100: at the floor, not over it
    assert!(spikes(&state, since, "signin_spike").await.is_empty());
    protection::password_failed(&state, &c, who).await; // 101
    assert_eq!(spikes(&state, since, "signin_spike").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn spike_alert_is_not_repeated_within_30_minutes() {
    let Some((state, redis, since, _turn)) = fixture().await else {
        return;
    };
    set_current(&redis, "glob_fail", 100).await;
    let c = ctx(&state);
    let who = Who::Identifier("someone@example.invalid");
    for _ in 0..25 {
        protection::password_failed(&state, &c, who).await;
    }
    assert_eq!(spikes(&state, since, "signin_spike").await.len(), 1);
    // Failures and sends are two signals, each with its own 30 minutes.
    set_current(&redis, "glob_send", 100).await;
    protection::count_email_send(&state).await;
    protection::count_email_send(&state).await;
    let all = spikes(&state, since, "signin_spike").await;
    assert_eq!(all.len(), 2);
    let signals: Vec<_> = all
        .iter()
        .map(|e| e.metadata.as_ref().unwrap()["signal"].clone())
        .collect();
    assert!(signals.contains(&json!("failures")) && signals.contains(&json!("sends")));
}

#[tokio::test(flavor = "multi_thread")]
async fn otp_send_spike_counts() {
    let Some((state, redis, since, _turn)) = fixture().await else {
        return;
    };
    set_current(&redis, "glob_send", 100).await;
    // Every kind of send counts, the e-mail ones too.
    protection::count_email_send(&state).await;
    for _ in 0..3 {
        protection::admit_sms(&state, PHONE).await.unwrap();
    }
    let raised = spikes(&state, since, "signin_spike").await;
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].metadata.as_ref().unwrap()["signal"], "sends");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_spike_is_mailed_to_the_platform_address_only() {
    if test_database_url().is_none() {
        return;
    }
    let Some(redis) = test_redis().await else {
        return;
    };
    let _turn = ONE_AT_A_TIME.lock().await;
    let (base, mail) = mail_stub().await;
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        mail_config(base)(c);
        c.security.platform_alert_email = OPERATOR.into();
    })
    .await;
    set_current(&redis, "glob_fail", 100).await;
    protection::password_failed(&state, &ctx(&state), Who::Identifier("x@example.invalid")).await;
    assert_eq!(mail.wait_for(OPERATOR, 1).await, 1);
    assert_eq!(mail.sent.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn sms_over_the_alert_level_raises_one_operator_alert() {
    let Some((state, redis, since, _turn)) = fixture().await else {
        return;
    };
    let hour = protection::sms_hour();
    let key = protection::glob_key("glob_sms", hour);
    // No history: the alert level is the floor, 500.
    redis.cache.set(&key, "499", 2 * 86_400).await.unwrap();
    protection::admit_sms(&state, PHONE).await.unwrap(); // 500: at the floor
    assert!(spikes(&state, since, "sms_budget").await.is_empty());
    protection::admit_sms(&state, PHONE).await.unwrap(); // 501
    protection::admit_sms(&state, PHONE).await.unwrap();
    let raised = spikes(&state, since, "sms_budget").await;
    assert_eq!(raised.len(), 1);
    assert_eq!(raised[0].metadata.as_ref().unwrap()["signal"], "sms");

    // A busy day sets its own level: a median of 400 an hour puts it at 2,000.
    for back in 1..=24u64 {
        redis
            .cache
            .set(
                &protection::glob_key("glob_sms", hour - back),
                "400",
                2 * 86_400,
            )
            .await
            .unwrap();
    }
    assert_eq!(protection::sms_alert_level(&state).await, 2000);
}

#[tokio::test(flavor = "multi_thread")]
async fn sms_ceiling_refuses_every_sms_send_with_retry_after() {
    let Some((_state, redis, _since, _turn)) = fixture().await else {
        return;
    };
    // SMS on (a gateway nobody listens on: nothing here is sent), or there is no budget to read.
    let state = test_state_with_cache(redis.cache.clone(), |c| {
        c.security.platform_alert_email = OPERATOR.into();
        c.sms.enabled = true;
        c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
        c.sms.webhook.url = "http://127.0.0.1:9/sms".into();
        c.sms.webhook.secret = "a-test-signing-secret-of-32-bytes!!".into();
    })
    .await;
    let key = protection::glob_key("glob_sms", protection::sms_hour());
    redis.cache.set(&key, "1998", 2 * 86_400).await.unwrap();
    assert!(
        protection::sms_ceiling(&state).await.is_none(),
        "below the ceiling"
    );
    // The send that reaches 2,000 is the last one.
    protection::admit_sms(&state, PHONE).await.unwrap();
    protection::admit_sms(&state, PHONE).await.unwrap();
    let refusal = protection::sms_ceiling(&state)
        .await
        .expect("at the ceiling");
    assert_eq!(refusal.error_code(), crate::error::ErrorCode::RateLimited);
    let err = protection::admit_sms(&state, PHONE)
        .await
        .expect_err("a sign-in send past the ceiling is refused, not delayed");
    assert_eq!(err.error_code(), crate::error::ErrorCode::RateLimited);

    let app = app_for(state.clone()).await;
    let from = |ip: &'static str| [("x-real-ip", ip)];
    let retry_after = |res: &crate::test_support::TestResponse| -> u64 {
        res.headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .expect("Retry-After")
    };
    // Reset: 429 with Retry-After, before any lookup or provider call.
    let res = request_json_with(
        &app,
        Method::POST,
        "/reset-password/initiate",
        &json!({"phone": "+919876543210"}),
        &from("198.51.100.21"),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!((1..=3600).contains(&retry_after(&res)));
    // Recovery: the same, whatever the attempt id says.
    let res = request_json_with(
        &app,
        Method::POST,
        "/recovery/send",
        &json!({"attempt_id": "no-such-attempt", "rung": "phone_code"}),
        &from("198.51.100.22"),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn email_routes_are_untouched_at_the_ceiling() {
    let Some((state, redis, _since, _turn)) = fixture().await else {
        return;
    };
    let key = protection::glob_key("glob_sms", protection::sms_hour());
    redis.cache.set(&key, "5000", 2 * 86_400).await.unwrap();
    let app = app_for(state.clone()).await;
    // The e-mail reset answers as it always does, and the e-mail code and link routes are not
    // refused for the SMS budget.
    let res = request_json_with(
        &app,
        Method::POST,
        "/password/reset/request",
        &json!({"email": "nobody@example.invalid"}),
        &[("x-real-ip", "198.51.100.31")],
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    for (path, ip) in [
        ("/email/otp/send", "198.51.100.32"),
        ("/magic-link/send", "198.51.100.33"),
    ] {
        let res = request_json_with(
            &app,
            Method::POST,
            path,
            &json!({"email": "nobody@example.invalid"}),
            &[("x-real-ip", ip)],
        )
        .await;
        assert_ne!(
            res.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}: {}",
            res.text()
        );
    }
}
