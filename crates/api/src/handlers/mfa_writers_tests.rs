//! DB-backed: the second-factor columns have their own writers. Each test returns at once
//! without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use lullaby_common::{UserRole, UserStatus};
use lullaby_core::{hash_backup_codes, legacy_hash_backup_code};
use serde_json::json;

use crate::middleware::suspension_tests::{call, make_user, session_token};
use crate::test_support::{app_for, test_database_url, test_state};

/// Eight requests present the same backup code at once: exactly one is accepted and the code is
/// gone afterwards, for each code in turn. Rows in the salted Argon2 format.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_uses_of_one_backup_code_succeed_once() {
    concurrent_backup_code_use(false).await;
}

/// The same for rows written before backup codes were salted (unsalted SHA-256).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_uses_of_one_legacy_backup_code_succeed_once() {
    concurrent_backup_code_use(true).await;
}

async fn concurrent_backup_code_use(legacy: bool) {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let codes: [&'static str; 3] = ["AAAA-1111", "BBBB-2222", "CCCC-3333"];
    let hashed: Vec<String> = if legacy {
        codes.map(legacy_hash_backup_code).to_vec()
    } else {
        hash_backup_codes(&codes.map(String::from)).unwrap()
    };
    state
        .storage
        .users()
        .set_mfa(user.id, Some("JBSWY3DPEHPK3PXP"), true, &hashed)
        .await
        .unwrap();
    let (token, _) = session_token(&state, &user).await;

    // Each code is presented by eight requests at once, one code after the other.
    for (round, &code) in codes.iter().enumerate() {
        let mut attempts = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (app, token) = (app.clone(), token.clone());
            attempts.spawn(async move {
                call(
                    &app,
                    Method::POST,
                    "/2fa/backup/verify",
                    &token,
                    Some(json!({ "code": code })),
                )
                .await
            });
        }
        let mut statuses = Vec::new();
        while let Some(done) = attempts.join_next().await {
            statuses.push(done.unwrap().status);
        }
        let accepted = statuses.iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(accepted, 1, "round {round}: {statuses:?}");
        // A loser gets 400 `invalid_code`; one that reads the account after the last code is
        // spent finds none left and gets 400 `no_backup_codes`, which can only happen in the
        // last round.
        assert!(
            statuses
                .iter()
                .all(|s| *s == StatusCode::OK || *s == StatusCode::BAD_REQUEST),
            "round {round}: {statuses:?}"
        );
        let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert_eq!(stored.backup_codes.len(), codes.len() - round - 1);
        assert!(
            !stored.backup_codes.contains(&hashed[round]),
            "round {round}: the code is still stored"
        );
    }
    state.storage.users().delete(user.id).await.unwrap();
}

/// Regenerating backup codes stores the new set and drops the old one; an account with no second
/// factor cannot get codes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regenerated_backup_codes_replace_the_old_ones_and_need_a_factor() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;

    let refused = call(&app, Method::POST, "/2fa/backup/regenerate", &token, None).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert!(stored.backup_codes.is_empty());

    let old = legacy_hash_backup_code("OLD0-0000");
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            Some(
                lullaby_core::TotpService::generate_secret()
                    .unwrap()
                    .as_str(),
            ),
            true,
            std::slice::from_ref(&old),
        )
        .await
        .unwrap();
    // A bearer alone is not enough (`factor_change_tests`); an unused backup code is.
    let res = call(&app, Method::POST, "/2fa/backup/regenerate", &token, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = call(
        &app,
        Method::POST,
        "/2fa/backup/regenerate",
        &token,
        Some(json!({ "code": "OLD0-0000" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let issued: Vec<String> = res.json()["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_eq!(issued.len(), 10);
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    // Regenerating always writes the salted Argon2 format, never the legacy SHA-256.
    assert_eq!(stored.backup_codes.len(), 10);
    for (code, entry) in issued.iter().zip(&stored.backup_codes) {
        assert!(
            entry.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "not the salted format"
        );
        assert_ne!(entry, &legacy_hash_backup_code(code));
    }
    assert!(!stored.backup_codes.contains(&old));
    // The issued codes work, once.
    let verify = |code: String| {
        let (app, token) = (app.clone(), token.clone());
        async move {
            call(
                &app,
                Method::POST,
                "/2fa/backup/verify",
                &token,
                Some(json!({ "code": code })),
            )
            .await
            .status
        }
    };
    assert_eq!(verify(issued[3].clone()).await, StatusCode::OK);
    assert_eq!(verify(issued[3].clone()).await, StatusCode::BAD_REQUEST);
    assert_eq!(verify("ZZZZ-ZZZZ".into()).await, StatusCode::BAD_REQUEST);
    assert_eq!(
        state
            .storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap()
            .backup_codes
            .len(),
        9
    );
    state.storage.users().delete(user.id).await.unwrap();
}

/// Two accounts holding the same code store different hashes, and neither is the plain SHA-256.
#[tokio::test]
async fn the_same_code_for_two_users_stores_different_hashes() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let codes = ["AAAA-1111".to_string()];
    let mut stored = Vec::new();
    for _ in 0..2 {
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        state
            .storage
            .users()
            .set_mfa(
                user.id,
                Some("JBSWY3DPEHPK3PXP"),
                true,
                &hash_backup_codes(&codes).unwrap(),
            )
            .await
            .unwrap();
        let row = state.storage.users().get(user.id).await.unwrap().unwrap();
        stored.push(row.backup_codes[0].clone());
        state.storage.users().delete(user.id).await.unwrap();
    }
    assert_ne!(stored[0], stored[1]);
    assert_ne!(stored[0], legacy_hash_backup_code(&codes[0]));
}
