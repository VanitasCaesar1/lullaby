//! Characterization of the access token an app gets when it has no JWT template: the
//! claims are exactly what they were before templates existed, `iat`, `exp`, `jti` and the random
//! session id aside. Written against HTTP so it runs unchanged on the commit before T2.
//!
//! DB-backed: returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use base64::Engine;
use lullaby_common::{MemberRole, OAuthClient, Organization, OrganizationMember, User};
use lullaby_core::PasswordService;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::test_support::{app_for, request_json, test_database_url, test_state};

const PASSWORD: &str = "Str0ng-Passw0rd";

fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .expect("base64url payload");
    serde_json::from_slice(&bytes).expect("json payload")
}

#[tokio::test(flavor = "multi_thread")]
async fn no_template_claims_unchanged() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let tag = Uuid::new_v4().simple().to_string();

    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(format!("baseline-{tag}@example.invalid"), hash);
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    crate::test_support::ensure_test_vocabulary().await;
    state
        .storage
        .rbac()
        .assign_global_role(user.id, crate::test_support::TEST_GLOBAL_ROLE, None)
        .await
        .unwrap();
    let org = Organization::new(format!("Baseline {tag}"), format!("base-{tag}"), user.id);
    let orgs = state.storage.organizations();
    orgs.create_organization(&org).await.unwrap();
    orgs.add_member(&OrganizationMember::new(org.id, user.id, MemberRole::Admin))
        .await
        .unwrap();
    state
        .storage
        .user_admin()
        .set_metadata(
            user.id,
            Some(&json!({"department": "engineering"})),
            Some(&json!({"note": "private"})),
            user.id,
        )
        .await
        .unwrap();
    let client_id = format!("baseline-{tag}");
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client_id.clone(),
            "Baseline".into(),
            vec!["https://app.example.invalid/cb".into()],
            vec!["openid".into(), "profile".into()],
        ))
        .await
        .unwrap();
    assert!(state
        .storage
        .jwt_templates()
        .get(&client_id)
        .await
        .unwrap()
        .is_none());

    let res = request_json(
        &app,
        Method::POST,
        "/login",
        &json!({"email": user.email, "password": PASSWORD, "client_id": client_id}),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&res.body)
    );
    let body: Value = res.json();
    let signed_in = masked(payload(body["access_token"].as_str().unwrap()));

    // The session id is random: it must be one, and then it is masked too.
    let sid = signed_in["sid"].as_str().unwrap().to_string();
    assert!(Uuid::parse_str(&sid).is_ok());
    // The tenant's scopes are the role table's business, not this test's.
    let scopes = signed_in["lullaby"]["tenants"][0]["scopes"].clone();
    assert!(scopes.as_array().is_some_and(|s| !s.is_empty()));
    let version = state
        .storage
        .authz_outbox()
        .authz_version(user.id)
        .await
        .unwrap();

    let expected = json!({
        // A direct sign-in for a third-party client is addressed to the issuer.
        "aud": [state.config.jwt.issuer],
        "email": user.email,
        "email_verified": true,
        "iss": state.config.jwt.issuer,
        "name": null,
        "sid": sid,
        "sub": user.id.to_string(),
        "lullaby": {
            "authz_version": version,
            "global_roles": [crate::test_support::TEST_GLOBAL_ROLE],
            "mfa_enabled": false,
            "public_metadata": {"department": "engineering"},
            "tenants": [{
                "id": org.id.to_string(),
                "kind": "organization",
                "roles": ["admin"],
                "scopes": scopes,
                "slug": org.slug,
            }],
        },
    });
    assert_eq!(signed_in, expected);
    // No template means no `custom` and no `custom_truncated`, and nothing else is new.
    assert!(signed_in["lullaby"].get("custom").is_none());
    assert!(signed_in["lullaby"].get("custom_truncated").is_none());

    // A refresh mints the same claims for the same session, addressed to the session's client:
    // `/refresh` never turns a third-party client's session into an own token.
    let res = request_json(
        &app,
        Method::POST,
        "/refresh",
        &json!({"refresh_token": body["refresh_token"], "client_id": client_id}),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&res.body)
    );
    let refreshed: Value = res.json();
    let mut expected_refreshed = expected.clone();
    expected_refreshed["aud"] = json!([client_id]);
    assert_eq!(
        masked(payload(refreshed["access_token"].as_str().unwrap())),
        expected_refreshed
    );

    let _ = state.storage.clients().delete(&client_id).await;
    let _ = orgs.delete_organization(org.id).await;
    let _ = state.storage.users().delete(user.id).await;
}

/// The claims with `iat`, `exp` and `jti` removed: they differ on every mint.
fn masked(mut claims: Value) -> Value {
    for field in ["iat", "exp", "jti"] {
        claims.as_object_mut().unwrap().remove(field);
    }
    claims
}
