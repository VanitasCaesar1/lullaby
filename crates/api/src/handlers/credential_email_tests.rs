//! An e-mail credential added with `POST /credentials` is mailed a verification link, and the
//! link verifies that credential (not the account's primary address).
//!
//! DB-backed: the link flow needs the database and a mail stand-in (`reauth::test_helpers::
//! MailStub`, a local Resend). Every test returns at once, and says so, without
//! `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use lullaby_common::{CredentialType, User, UserRole};
use serde_json::json;

use super::reauth::test_helpers::MailStub;
use super::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, request_json, test_database_url, test_state_with};
use crate::AppState;
use uuid::Uuid;

struct Env {
    state: AppState,
    app: axum::Router,
    stub: MailStub,
    user: User,
    token: String,
}

async fn env() -> Option<Env> {
    if test_database_url().is_none() {
        eprintln!("skipped: no LULLABY_TEST_DATABASE_URL");
        return None;
    }
    let stub = MailStub::start().await;
    let base = stub.base.clone();
    let state = test_state_with(move |c| {
        c.email.api_key = "test-key".to_string();
        c.email.api_base = base;
    })
    .await;
    let app = app_for(state.clone()).await;
    let (user, token) = user_with_token(&state, UserRole::User).await;
    // Adding a sign-in method needs the account's current password.
    let hash = lullaby_core::PasswordService::hash(PASSWORD).unwrap();
    state
        .storage
        .users()
        .set_password(user.id, &hash, None, None)
        .await
        .unwrap();
    Some(Env {
        state,
        app,
        stub,
        user,
        token,
    })
}

const PASSWORD: &str = "Credential-Proof-4711!";

fn new_address() -> String {
    format!("added-{}@example.invalid", Uuid::new_v4())
}

async fn add_email(env: &Env, address: &str) -> crate::test_support::TestResponse {
    authed(
        &env.app,
        Method::POST,
        "/credentials",
        &env.token,
        Some(&json!({ "credential_type": "email", "identifier": address, "password": PASSWORD })),
    )
    .await
}

#[tokio::test]
async fn adding_a_sign_in_method_needs_the_current_password() {
    let Some(env) = env().await else { return };
    for (password, status) in [
        (None, StatusCode::BAD_REQUEST),
        (Some("not-the-password"), StatusCode::UNAUTHORIZED),
    ] {
        let address = new_address();
        let mut body = json!({ "credential_type": "email", "identifier": address });
        if let Some(p) = password {
            body["password"] = json!(p);
        }
        let res = authed(
            &env.app,
            Method::POST,
            "/credentials",
            &env.token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, status, "{}", res.text());
        // Nothing was created and nothing was mailed.
        let creds = env
            .state
            .storage
            .credentials()
            .list_by_user(env.user.id)
            .await
            .unwrap();
        assert!(
            creds.iter().all(|c| c.identifier_normalized != address),
            "{creds:?}"
        );
        assert!(token_mailed_to(&env.stub, &address).is_none());
    }
}

/// The verification token in the mails sent to `address`, if one was.
fn token_mailed_to(stub: &MailStub, address: &str) -> Option<String> {
    stub.sent()
        .iter()
        .filter(|b| b.contains(address))
        .find_map(|b| {
            let at = b.find("verify-email?token=")? + "verify-email?token=".len();
            let token: String = b[at..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            (!token.is_empty()).then_some(token)
        })
}

async fn credential_verified(env: &Env, address: &str) -> Option<bool> {
    env.state
        .storage
        .credentials()
        .list_by_user(env.user.id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.credential_type == CredentialType::Email && c.identifier_normalized == address)
        .map(|c| c.is_verified)
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_an_email_sends_one_verification_and_the_link_verifies_that_credential() {
    let Some(env) = env().await else { return };
    let address = new_address();

    let res = add_email(&env, &address).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["is_verified"], false);
    let mails: Vec<String> = env
        .stub
        .sent()
        .into_iter()
        .filter(|b| b.contains(&address))
        .collect();
    assert_eq!(mails.len(), 1, "exactly one verification mail");
    assert_eq!(credential_verified(&env, &address).await, Some(false));

    let token = token_mailed_to(&env.stub, &address).expect("the mail carries a link token");
    let primary_before = env.user.email.clone();
    let res = request_json(
        &env.app,
        Method::POST,
        &format!("/email/verify/{token}"),
        &json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["email"], address.as_str());

    // That credential is verified; the primary address is untouched.
    assert_eq!(credential_verified(&env, &address).await, Some(true));
    let user = env
        .state
        .storage
        .users()
        .get(env.user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.email, primary_before);
    assert_eq!(user.email_verified, env.user.email_verified);

    // The link works once.
    let again = request_json(
        &env.app,
        Method::POST,
        &format!("/email/verify/{token}"),
        &json!({}),
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.text());

    env.state.storage.users().delete(env.user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_email_is_rate_limited_per_address_and_a_bad_address_sends_nothing() {
    let Some(env) = env().await else { return };

    let res = add_email(&env, "not-an-address").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(env.stub.sent().is_empty());

    // The per-address cap (3 an hour) is shared with `/email/resend`; a fourth send is refused
    // and creates nothing.
    let address = new_address();
    for _ in 0..3 {
        let res = add_email(&env, &address).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    let res = add_email(&env, &address).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    let sent = env
        .stub
        .sent()
        .iter()
        .filter(|b| b.contains(&address))
        .count();
    assert_eq!(sent, 3);

    env.state.storage.users().delete(env.user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_for_an_address_another_account_proved_meanwhile_verifies_nothing() {
    let Some(env) = env().await else { return };
    let address = new_address();
    let res = add_email(&env, &address).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let token = token_mailed_to(&env.stub, &address).expect("link mailed");

    // Someone else proves the same address before the link is opened.
    let (other, _) = user_with_token(&env.state, UserRole::User).await;
    let now = chrono::Utc::now();
    env.state
        .storage
        .credentials()
        .create(&lullaby_common::Credential {
            id: Uuid::new_v4(),
            user_id: other.id,
            credential_type: CredentialType::Email,
            identifier: address.clone(),
            identifier_normalized: address.clone(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: false,
            metadata: json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        })
        .await
        .unwrap();

    let res = request_json(
        &env.app,
        Method::POST,
        &format!("/email/verify/{token}"),
        &json!({}),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(credential_verified(&env, &address).await, Some(false));

    env.state.storage.users().delete(other.id).await.unwrap();
    env.state.storage.users().delete(env.user.id).await.unwrap();
}
