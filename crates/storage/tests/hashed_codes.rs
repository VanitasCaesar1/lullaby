//! One-time codes are stored as SHA-256 hashes:
//! `authorization_codes.code`, `email_verifications.token` and `device_codes.device_code`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*` database; otherwise each
//! test is a no-op (and fails when `LULLABY_REQUIRE_DB=1`). Every test uses random codes and
//! removes its rows.

mod support;

use std::sync::Arc;

use chrono::{Duration, Utc};
use lullaby_common::config::DatabaseConfig;
use lullaby_common::{
    sha256_hex, AuthorizationCode, DeviceCode, DeviceCodeStatus, EmailVerificationToken, SecretBox,
};
use lullaby_storage::Storage;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

/// Fixed, public, test-only key, the one the other test binaries seal under, so a row left behind
/// by a failed run still opens in their rotation tests. Never used outside tests.
const KEY: &str = "t1:dGVzdC1vbmx5LW1hc3Rlci1rZXktMDEyMzQ1Njc4OTA=";

struct Env {
    storage: Storage,
    pool: PgPool,
}

/// A `Storage` with a real `SecretBox`, and a second pool for raw SQL; `None` (the test is a
/// no-op) when no test database is set.
async fn setup() -> Option<Env> {
    let url = support::test_url()?;
    let sealing = Arc::new(SecretBox::parse(KEY).unwrap());
    // Connecting through Storage runs the migrations.
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(Arc::clone(&sealing));
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .unwrap();
    Some(Env { storage, pool })
}

fn token() -> String {
    format!("tok-{}", Uuid::new_v4().simple())
}

fn auth_code(code: &str, client_id: &str) -> AuthorizationCode {
    let now = Utc::now();
    AuthorizationCode {
        code: code.to_string(),
        client_id: client_id.to_string(),
        user_id: Uuid::new_v4(),
        redirect_uri: "x://cb".into(),
        scopes: vec!["openid".into()],
        code_challenge: Some("c".into()),
        code_challenge_method: Some("S256".into()),
        nonce: None,
        created_at: now,
        expires_at: now + Duration::seconds(120),
        used: false,
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    }
}

impl Env {
    async fn count(&self, sql: &str, bind: &str) -> i64 {
        sqlx::query_scalar(sql)
            .bind(bind)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn an_authorization_code_is_stored_hashed_and_found_by_the_raw_code() {
    let Some(env) = setup().await else { return };
    let raw = token();
    let code = auth_code(&raw, "hashed-codes-app");
    env.storage.codes().create(&code).await.unwrap();

    let hash = sha256_hex(&raw);
    const BY_CODE: &str = "SELECT count(*) FROM authorization_codes WHERE code = $1";
    assert_eq!(
        env.count(BY_CODE, &raw).await,
        0,
        "the raw code is not stored"
    );
    assert_eq!(env.count(BY_CODE, &hash).await, 1, "its SHA-256 hex is");

    // get and consume take the raw code and hand it back, never the hash.
    let got = env.storage.codes().get(&raw).await.unwrap().unwrap();
    assert_eq!(got.code, raw);
    assert!(env.storage.codes().get(&hash).await.unwrap().is_none());
    let used = env
        .storage
        .codes()
        .consume(&raw, uuid::Uuid::new_v4())
        .await
        .unwrap()
        .unwrap();
    assert!(used.used);
    assert_eq!(used.code, raw);
    assert!(
        env.storage
            .codes()
            .consume(&raw, uuid::Uuid::new_v4())
            .await
            .unwrap()
            .is_none(),
        "one use"
    );
    // The hash of a code is not a code: presenting what a database read yields redeems nothing.
    let other = token();
    env.storage
        .codes()
        .create(&auth_code(&other, "hashed-codes-app"))
        .await
        .unwrap();
    assert!(env
        .storage
        .codes()
        .consume(&sha256_hex(&other), uuid::Uuid::new_v4())
        .await
        .unwrap()
        .is_none());

    env.storage.codes().delete(&raw).await.unwrap();
    env.storage.codes().delete(&other).await.unwrap();
    assert_eq!(
        env.count(BY_CODE, &hash).await,
        0,
        "delete takes the raw code too"
    );
}

#[tokio::test]
async fn an_email_verification_token_is_stored_hashed_and_found_by_the_raw_token() {
    let Some(env) = setup().await else { return };
    let user_id = Uuid::new_v4();
    let mut verification = EmailVerificationToken::new(user_id, "verify@example.invalid");
    verification.token = token();
    let raw = verification.token.clone();
    let store = env.storage.verification();
    store
        .create_email_verification(&verification)
        .await
        .unwrap();

    const BY_TOKEN: &str = "SELECT count(*) FROM email_verifications WHERE token = $1";
    assert_eq!(
        env.count(BY_TOKEN, &raw).await,
        0,
        "the raw token is not stored"
    );
    assert_eq!(env.count(BY_TOKEN, &sha256_hex(&raw)).await, 1);

    let got = store.get_email_verification(&raw).await.unwrap().unwrap();
    assert_eq!((got.token.as_str(), got.user_id), (raw.as_str(), user_id));
    assert!(store
        .get_email_verification(&sha256_hex(&raw))
        .await
        .unwrap()
        .is_none());
    let used = store.use_email_verification(&raw).await.unwrap().unwrap();
    assert!(used.used);
    assert_eq!(used.token, raw);
    assert!(store.use_email_verification(&raw).await.unwrap().is_none());

    store.delete_user_verifications(user_id).await.unwrap();
}

#[tokio::test]
async fn a_device_code_is_stored_hashed_and_its_user_code_is_not() {
    let Some(env) = setup().await else { return };
    let raw = token();
    let user_code = format!(
        "T{}",
        &Uuid::new_v4().simple().to_string()[..7].to_uppercase()
    );
    let now = Utc::now();
    let code = DeviceCode {
        device_code: raw.clone(),
        user_code: user_code.clone(),
        client_id: "hashed-codes-app".into(),
        scopes: vec!["openid".into()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
        interval: 5,
        status: DeviceCodeStatus::Pending,
        user_id: None,
    };
    let store = env.storage.device_codes();
    store.create(&code).await.unwrap();

    let hash = sha256_hex(&raw);
    const BY_CODE: &str = "SELECT count(*) FROM device_codes WHERE device_code = $1";
    assert_eq!(
        env.count(BY_CODE, &raw).await,
        0,
        "the raw device code is not stored"
    );
    assert_eq!(env.count(BY_CODE, &hash).await, 1);
    assert_eq!(
        env.count(
            "SELECT count(*) FROM device_codes WHERE user_code = $1",
            &user_code
        )
        .await,
        1,
        "the user code stays readable"
    );

    // The device polls with the raw code; the row it gets back holds the hash.
    let polled = store.get_by_device_code(&raw).await.unwrap().unwrap();
    assert_eq!(polled.device_code, hash);
    assert!(store.get_by_device_code(&hash).await.unwrap().is_none());
    // The verification page finds it by user code, and the row it gets back is the same.
    let shown = store.get_by_user_code(&user_code).await.unwrap().unwrap();
    assert_eq!(shown.device_code, hash);

    let user_id = Uuid::new_v4();
    store
        .update_by_hash(
            &shown.device_code,
            DeviceCodeStatus::Authorized,
            Some(user_id),
        )
        .await
        .unwrap();
    let polled = store.get_by_device_code(&raw).await.unwrap().unwrap();
    assert_eq!(polled.status, DeviceCodeStatus::Authorized);
    assert_eq!(polled.user_id, Some(user_id));

    store.delete_by_hash(&polled.device_code).await.unwrap();
    assert!(store.get_by_device_code(&raw).await.unwrap().is_none());
}

#[tokio::test]
async fn a_used_code_keeps_its_session_for_a_replay_until_cleanup_ages_it_out() {
    let Some(env) = setup().await else { return };
    let raw = token();
    env.storage
        .codes()
        .create(&auth_code(&raw, "hashed-codes-replay"))
        .await
        .unwrap();
    let hash = sha256_hex(&raw);

    assert!(env
        .storage
        .codes()
        .replayed_session(&raw)
        .await
        .unwrap()
        .is_none());
    let session_id = uuid::Uuid::new_v4();
    let used = env
        .storage
        .codes()
        .consume(&raw, session_id)
        .await
        .unwrap()
        .unwrap();
    let found = env.storage.codes().replayed_session(&raw).await.unwrap();
    assert_eq!(found, Some((used.user_id, session_id)));
    // A second consume does not replace the recorded session.
    assert!(env
        .storage
        .codes()
        .consume(&raw, uuid::Uuid::new_v4())
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        env.storage.codes().replayed_session(&raw).await.unwrap(),
        found
    );

    // Cleanup keeps a recent used code and drops one past the retention window.
    env.storage.codes().cleanup_expired().await.unwrap();
    const BY_CODE: &str = "SELECT count(*) FROM authorization_codes WHERE code = $1";
    assert_eq!(env.count(BY_CODE, &hash).await, 1);
    sqlx::query("UPDATE authorization_codes SET consumed_at = NOW() - INTERVAL '11 minutes' WHERE code = $1")
        .bind(&hash)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(env
        .storage
        .codes()
        .replayed_session(&raw)
        .await
        .unwrap()
        .is_none());
    env.storage.codes().cleanup_expired().await.unwrap();
    assert_eq!(env.count(BY_CODE, &hash).await, 0);
}
