//! SMS pumping: the destination policy and the hourly budgets in front of every code send.
//! DB- and Redis-backed (skipped without `LULLABY_TEST_DATABASE_URL` or a Redis). A gateway on
//! 127.0.0.1 stands in for the provider, so "nothing was sent" is read from its inbox.

use axum::http::{header, Method, StatusCode};
use serde_json::json;
use uuid::Uuid;

use super::sms_delivery_tests::{gateway, Inbox, SECRET};
use crate::protection;
use crate::test_support::{
    app_for, request_json_with, test_database_url, test_redis, test_state_with,
    test_state_with_cache, TestRedis,
};
use crate::AppState;
use lullaby_common::config::Config;

fn own_ip() -> String {
    let b = Uuid::new_v4().into_bytes();
    format!("10.{}.{}.{}", b[0], b[1], b[2].max(1))
}

fn us_phone() -> String {
    format!("+1415{:07}", Uuid::new_v4().as_u128() % 10_000_000)
}

fn in_phone() -> String {
    format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

fn gateway_config(url: String, tweak: impl FnOnce(&mut Config)) -> impl FnOnce(&mut Config) {
    move |c| {
        c.sms.enabled = true;
        c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
        c.sms.webhook.url = url;
        c.sms.webhook.secret = SECRET.into();
        tweak(c);
    }
}

async fn fixture(
    tweak: impl FnOnce(&mut Config),
) -> Option<(AppState, axum::Router, Inbox, TestRedis)> {
    test_database_url()?;
    let redis = test_redis().await?;
    let (url, inbox) = gateway(StatusCode::OK).await;
    let state = test_state_with_cache(redis.cache.clone(), gateway_config(url, tweak)).await;
    let app = app_for(state.clone()).await;
    Some((state, app, inbox, redis))
}

async fn request(app: &axum::Router, path: &str, phone: &str) -> crate::test_support::TestResponse {
    let ip = own_ip();
    request_json_with(
        app,
        Method::POST,
        path,
        &json!({ "phone": phone }),
        &[("x-real-ip", ip.as_str())],
    )
    .await
}

fn sent(inbox: &Inbox) -> usize {
    inbox.lock().unwrap().len()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_country_outside_the_allow_list_is_refused_before_the_provider() {
    let Some((_state, app, inbox, _redis)) =
        fixture(|c| c.sms.allowed_country_codes = vec!["91".into()]).await
    else {
        return;
    };
    let res = request(&app, "/phone/otp/request", &us_phone()).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "phone_number_rejected");
    assert_eq!(sent(&inbox), 0, "the provider must not be called");
    // The same refusal on the other code routes.
    let res = request(&app, "/reset-password/initiate", &us_phone()).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let ip = own_ip();
    let res = request_json_with(
        &app,
        Method::POST,
        "/otp/send",
        &json!({ "identifier": us_phone() }),
        &[("x-real-ip", ip.as_str())],
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(sent(&inbox), 0);
    // A listed country still gets its code.
    let res = request(&app, "/phone/otp/request", &in_phone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(sent(&inbox), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_prefix_is_refused_even_in_an_allowed_country() {
    let Some((_state, app, inbox, _redis)) = fixture(|c| {
        c.sms.allowed_country_codes = vec!["1".into()];
        c.sms.blocked_prefixes = vec!["+1900".into()];
    })
    .await
    else {
        return;
    };
    let res = request(&app, "/phone/otp/request", "+19005551234").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "phone_number_rejected");
    assert_eq!(sent(&inbox), 0);
    let res = request(&app, "/phone/otp/request", &us_phone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(sent(&inbox), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_hourly_ceiling_refuses_with_retry_after() {
    let Some((_state, app, inbox, _redis)) = fixture(|c| c.sms.hourly_ceiling = 2).await else {
        return;
    };
    for _ in 0..2 {
        let res = request(&app, "/phone/otp/request", &us_phone()).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    let res = request(&app, "/phone/otp/request", &us_phone()).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(res.json()["error"], "rate_limited");
    let retry: u64 = res
        .headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .expect("Retry-After");
    assert!((1..=3600).contains(&retry), "{retry}");
    assert_eq!(sent(&inbox), 2, "the refused send reached no provider");
    // The refusal does not keep spending the budget: still refused, not counted up.
    let key = protection::glob_key("glob_sms", protection::sms_hour());
    let _ = request(&app, "/phone/otp/request", &us_phone()).await;
    assert_eq!(_redis.cache.get_count(&key).await.unwrap(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_country_budget_refuses_that_country_only() {
    let Some((_state, app, inbox, _redis)) = fixture(|c| {
        c.sms.country_hourly_limits = [("1".to_string(), 1)].into();
    })
    .await
    else {
        return;
    };
    let res = request(&app, "/phone/otp/request", &us_phone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = request(&app, "/phone/otp/request", &us_phone()).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert!(res.headers.get(header::RETRY_AFTER).is_some());
    assert_eq!(sent(&inbox), 1);
    // Another country has no entry: only the platform ceiling limits it.
    let res = request(&app, "/phone/otp/request", &in_phone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(sent(&inbox), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_cache_an_sms_is_refused_unless_the_operator_opts_in() {
    if test_database_url().is_none() {
        return;
    }
    // The default test cache is disabled: it cannot count anything.
    let on = |c: &mut Config| {
        c.sms.enabled = true;
        c.sms.provider = Some(lullaby_common::SmsProviderKind::Webhook);
        c.sms.webhook.url = "http://127.0.0.1:9/sms".into();
        c.sms.webhook.secret = SECRET.into();
    };
    let closed = test_state_with(|c| {
        on(c);
        c.sms.fail_open_when_cache_down = false;
    })
    .await;
    let err = protection::admit_sms(&closed, "+919876543210")
        .await
        .expect_err("a send nobody can count is refused");
    assert_eq!(
        err.error_code(),
        crate::error::ErrorCode::RateLimitUnavailable
    );
    assert!(protection::sms_ceiling(&closed).await.is_some());

    let open = test_state_with(|c| {
        on(c);
        c.sms.fail_open_when_cache_down = true;
    })
    .await;
    protection::admit_sms(&open, "+919876543210")
        .await
        .expect("the operator chose to send uncounted");
    assert!(protection::sms_ceiling(&open).await.is_none());
    // The destination policy does not depend on the cache.
    let policy = test_state_with(|c| {
        c.sms.fail_open_when_cache_down = true;
        c.sms.allowed_country_codes = vec!["1".into()];
    })
    .await;
    let err = protection::admit_sms(&policy, "+919876543210")
        .await
        .expect_err("not an allowed country");
    assert_eq!(
        err.error_code(),
        crate::error::ErrorCode::PhoneNumberRejected
    );
    // E-mail codes are not a cost signal: counting one never fails or refuses.
    protection::count_email_send(&closed).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_defaults_allow_every_country() {
    let Some((state, app, inbox, _redis)) = fixture(|_| {}).await else {
        return;
    };
    assert!(state.config.sms.allowed_country_codes.is_empty());
    assert!(state.config.sms.blocked_prefixes.is_empty());
    assert!(state.config.sms.country_hourly_limits.is_empty());
    assert!(!state.config.sms.fail_open_when_cache_down);
    assert_eq!(state.config.sms.hourly_ceiling, 2000);
    for phone in [us_phone(), in_phone(), "+447700900123".to_string()] {
        let res = request(&app, "/phone/otp/request", &phone).await;
        assert_eq!(res.status, StatusCode::OK, "{phone}: {}", res.text());
    }
    assert_eq!(sent(&inbox), 3);
}
