//! Factor and phone provenance: every site that enrols a
//! passkey or the authenticator app, attaches a phone, or signs a session in records where the
//! factor came from, and `passkey_login` refuses a passkey enrolled in an SSO-bound session. The
//! rules that read the records are tested in `factor_anchor`.
//!
//! DB-backed: every test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Extension, Json,
};
use chrono::{Duration, Utc};
use lullaby_common::factor::{AttachProof, EnrolmentRecord, FactorRef};
use lullaby_common::{Session, SessionAssurance, User, UserRole, UserStatus};
use lullaby_core::{Claims, PasswordService};
use serde_json::{json, Value};
use uuid::Uuid;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

use super::factor_anchor::{enrolment_record, phone_factor_ref};
use super::passkey::{
    passkey_register_finish, passkey_register_start, PasskeyFinishRequest, PasskeyStartResponse,
};
use crate::middleware::suspension_tests::make_user;
use crate::test_support::{
    app_for, bound_sessions, request_json, send, test_database_url, test_state,
};
use crate::AppState;

const PASSWORD: &str = "provenance-Test-pass-5521";

/// A session of `user` that was signed in with `amr` by `factor`, and an access token for it.
pub(super) async fn session_signed_in_with(
    state: &AppState,
    user: &User,
    amr: &[&str],
    factor: Option<FactorRef>,
) -> (String, Uuid) {
    let assurance = SessionAssurance::verified(
        (!amr.is_empty())
            .then(|| amr.iter().map(|m| m.to_string()).collect::<Vec<_>>())
            .as_deref(),
        Utc::now(),
    );
    let session = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    )
    .with_assurance(assurance.clone())
    .with_auth_factor_ref(factor);
    state.storage.sessions().create(&session).await.unwrap();
    let token = state
        .jwt_service
        .create_access_token_with_rbac_for_session_and_assurance(
            user.id,
            &user.email,
            None,
            None,
            None,
            None,
            None,
            session.id,
            assurance.acr.as_deref(),
            &assurance.amr,
            assurance.auth_time_secs(),
        )
        .unwrap();
    (token, session.id)
}

pub(super) fn claims_of(state: &AppState, token: &str) -> Claims {
    state.jwt_service.verify_access_token(token).unwrap()
}

fn phone_number() -> String {
    format!("+9195{:08}", Uuid::new_v4().as_u128() % 100_000_000)
}

async fn post(
    app: &axum::Router,
    uri: &str,
    token: &str,
    body: Value,
) -> crate::test_support::TestResponse {
    send(
        app,
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
}

/// What the enrolling request says about itself is what gets recorded: the session's `amr`, the
/// factor that signed it in, and its binding; no claims record nothing, and the token flag is
/// never set here.
#[tokio::test(flavor = "multi_thread")]
async fn an_enrolment_records_the_session_it_was_made_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;

    let (token, _) =
        session_signed_in_with(&state, &user, &["password", "totp"], Some(FactorRef::Totp)).await;
    let record = enrolment_record(&state, Some(&claims_of(&state, &token))).await;
    assert_eq!(
        record,
        EnrolmentRecord {
            amr: Some(vec!["password".into(), "totp".into(), "mfa".into()]),
            sso_org_id: None,
            via_factor: Some("totp".into()),
            via_enrol_token: false,
        }
    );

    // A session with no recorded factor and no `amr`.
    let (token, _) = session_signed_in_with(&state, &user, &[], None).await;
    let record = enrolment_record(&state, Some(&claims_of(&state, &token))).await;
    assert_eq!(record.amr, Some(vec![]));
    assert_eq!(record.via_factor, None);

    // A bound session: the binding is recorded.
    let org = Uuid::new_v4();
    let bound = bound_sessions(&state, &user, org).await;
    let record = enrolment_record(&state, Some(&claims_of(&state, &bound.bearer))).await;
    assert_eq!(record.sso_org_id, Some(org));

    // No session (a sign-in's enrolment token): nothing is known, and it is not a token proof.
    assert_eq!(
        enrolment_record(&state, None).await,
        EnrolmentRecord::default()
    );
    let _ = state.storage.users().delete(user.id).await;
}

/// `POST /2fa/totp/enable` records the enrolment with the session's provenance.
#[tokio::test(flavor = "multi_thread")]
async fn enabling_the_authenticator_app_records_the_session() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let phone_credential = Uuid::new_v4();
    let (token, _) = session_signed_in_with(
        &state,
        &user,
        &["sms"],
        Some(FactorRef::Phone(phone_credential)),
    )
    .await;

    let res = post(&app, "/2fa/totp/setup", &token, json!({})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    let code = lullaby_core::TotpService::generate_current(
        stored.totp_secret.as_deref().unwrap(),
        &stored.email,
        "Lullaby",
    )
    .unwrap();
    let res = post(&app, "/2fa/totp/enable", &token, json!({ "code": code })).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let got = state
        .storage
        .users()
        .totp_provenance(user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(got.enabled && got.enrolled_at.is_some());
    assert_eq!(got.record.amr, Some(vec!["sms".to_string()]));
    assert_eq!(
        got.record.via_factor,
        Some(FactorRef::Phone(phone_credential).to_string())
    );
    assert_eq!(got.record.sso_org_id, None);
    assert!(!got.record.via_enrol_token);
    let _ = state.storage.users().delete(user.id).await;
}

/// Register a soft passkey for `user` through the real handlers, enrolled by the request that
/// carries `claims`. Returns the authenticator, so it can sign in afterwards.
pub(super) async fn register_passkey(
    state: &AppState,
    user: &User,
    claims: Option<Claims>,
) -> WebauthnAuthenticator<SoftPasskey> {
    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
    let Json(PasskeyStartResponse {
        challenge,
        session_id,
    }) = passkey_register_start(
        State(state.clone()),
        Extension(user.id),
        HeaderMap::new(),
        claims.clone().map(Extension),
        None,
    )
    .await
    .unwrap();
    let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
    let created = authenticator
        .do_registration(origin, serde_json::from_value(challenge).unwrap())
        .unwrap();
    let _added = passkey_register_finish(
        State(state.clone()),
        Extension(user.id),
        claims.map(Extension),
        None,
        Json(PasskeyFinishRequest {
            session_id,
            name: "Soft key".into(),
            credential: serde_json::to_value(&created).unwrap(),
        }),
    )
    .await
    .unwrap();
    authenticator
}

pub(super) async fn passkey_user(state: &AppState) -> User {
    let user = User::new(
        format!("provenance-{}@example.invalid", Uuid::new_v4()),
        String::new(),
    );
    state.storage.users().create(&user).await.unwrap();
    user
}

/// A passkey enrolled in a session signed in by an authenticator app keeps that provenance.
#[tokio::test(flavor = "multi_thread")]
async fn a_registered_passkey_keeps_the_provenance_of_its_session() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let user = passkey_user(&state).await;
    let (token, _) = session_signed_in_with(
        &state,
        &user,
        &["password"],
        Some(FactorRef::Passkey("abcd".into())),
    )
    .await;
    register_passkey(&state, &user, Some(claims_of(&state, &token))).await;
    let rows = state
        .storage
        .passkeys()
        .provenance_for_user(user.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record.amr, Some(vec!["password".to_string()]));
    assert_eq!(rows[0].record.via_factor.as_deref(), Some("passkey:abcd"));
    assert_eq!(rows[0].record.sso_org_id, None);
    assert!(!rows[0].record.via_enrol_token);

    // One enrolled with no session at all (a first factor, by a sign-in's enrolment token).
    let other = passkey_user(&state).await;
    register_passkey(&state, &other, None).await;
    let rows = state
        .storage
        .passkeys()
        .provenance_for_user(other.id)
        .await
        .unwrap();
    assert_eq!(rows[0].record, EnrolmentRecord::default());
    let _ = state.storage.users().delete(other.id).await;
    let _ = state.storage.users().delete(user.id).await;
}

/// Sign in with `authenticator` by identifier at `/login/passkey/*`.
pub(super) async fn passkey_sign_in(
    app: &axum::Router,
    user: &User,
    authenticator: &mut WebauthnAuthenticator<SoftPasskey>,
    client_id: &str,
) -> crate::test_support::TestResponse {
    let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();
    let start = request_json(
        app,
        Method::POST,
        "/login/passkey/start",
        &json!({ "identifier": user.email }),
    )
    .await;
    if start.status != StatusCode::OK {
        return start;
    }
    let start = start.json();
    let assertion = authenticator
        .do_authentication(
            origin,
            serde_json::from_value(start["challenge"].clone()).unwrap(),
        )
        .unwrap();
    request_json(
        app,
        Method::POST,
        "/login/passkey/finish",
        &json!({
            "session_id": start["session_id"],
            "credential": serde_json::to_value(&assertion).unwrap(),
            "client_id": client_id,
        }),
    )
    .await
}

/// A passkey enrolled in an SSO-bound session is the IdP's doing, not the person's: it cannot
/// sign in, for any client. One enrolled in an ordinary session signs in and its session records
/// the passkey as the factor.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_enrolled_in_a_bound_session_cannot_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    state.jwt_service.add_expected_audience("test-native");
    let app = app_for(state.clone()).await;

    // Enrolled in a bound session (a legacy passkey, or one the IdP admin got in).
    let bound_user = passkey_user(&state).await;
    let org = Uuid::new_v4();
    let bound = bound_sessions(&state, &bound_user, org).await;
    let mut bound_key =
        register_passkey(&state, &bound_user, Some(claims_of(&state, &bound.bearer))).await;
    let rows = state
        .storage
        .passkeys()
        .list_for_user(bound_user.id)
        .await
        .unwrap();
    assert_eq!(rows[0].enrolled_sso_org_id, Some(org));
    for client in ["test-native", "test-web"] {
        let res = passkey_sign_in(&app, &bound_user, &mut bound_key, client).await;
        assert!(
            res.status.is_client_error(),
            "{client}: a bound-enrolled passkey signed in: {} {}",
            res.status,
            res.text()
        );
        assert!(res.json().get("access_token").is_none(), "{client}");
    }

    // Enrolled in an ordinary session, it signs in; the session names it.
    let user = passkey_user(&state).await;
    let (token, _) = session_signed_in_with(&state, &user, &["password"], None).await;
    let mut key = register_passkey(&state, &user, Some(claims_of(&state, &token))).await;
    let res = passkey_sign_in(&app, &user, &mut key, "test-native").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let sid = Uuid::parse_str(res.json()["session_id"].as_str().unwrap()).unwrap();
    let session = state.storage.sessions().get(sid).await.unwrap().unwrap();
    let credential_id = state
        .storage
        .passkeys()
        .provenance_for_user(user.id)
        .await
        .unwrap()[0]
        .credential_id_hex
        .clone();
    assert_eq!(
        session.auth_factor_ref,
        Some(format!("passkey:{credential_id}"))
    );
    assert_eq!(session.sso_org_id, None);

    for id in [bound_user.id, user.id] {
        let _ = state.storage.users().delete(id).await;
    }
}

/// `POST /login/mfa`: an authenticator code makes the app the session's factor; a backup code is
/// never a factor.
#[tokio::test(flavor = "multi_thread")]
async fn a_totp_second_factor_is_the_sessions_factor_and_a_backup_code_is_not() {
    if test_database_url().is_none() {
        return;
    }
    let mut state = test_state().await;
    // `/login/mfa` counts its attempts in the cache.
    let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
        return;
    };
    let app = app_for(state.clone()).await;
    let mut user = make_user(&state, UserStatus::Active, UserRole::User).await;
    user.password_hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    user.email_verified = true;
    user.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
    user.totp_enabled = true;
    user.backup_codes = vec![lullaby_core::legacy_hash_backup_code("backup-code-1")];
    state.storage.users().update(&user).await.unwrap();
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            user.totp_secret.as_deref(),
            user.totp_enabled,
            &user.backup_codes,
        )
        .await
        .unwrap();
    state
        .storage
        .users()
        .set_password(user.id, &user.password_hash, None, None)
        .await
        .unwrap();

    for (method, factor) in [("totp", Some("totp")), ("backup", None)] {
        let res = request_json(
            &app,
            Method::POST,
            "/login",
            &json!({ "email": user.email, "password": PASSWORD }),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let mfa_token = res.json()["mfa_token"].as_str().unwrap().to_string();
        let code = if method == "totp" {
            lullaby_core::TotpService::generate_current(
                user.totp_secret.as_deref().unwrap(),
                &user.email,
                "Lullaby",
            )
            .unwrap()
        } else {
            "backup-code-1".to_string()
        };
        let res = request_json(
            &app,
            Method::POST,
            "/login/mfa",
            &json!({ "mfa_token": mfa_token, "code": code, "method": method }),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{method}: {}", res.text());
        let sid = Uuid::parse_str(res.json()["session_id"].as_str().unwrap()).unwrap();
        let session = state.storage.sessions().get(sid).await.unwrap().unwrap();
        assert_eq!(session.auth_factor_ref.as_deref(), factor, "{method}");
    }
    let _ = state.storage.users().delete(user.id).await;
}

/// `add_credential`: a phone added with no proof is `none`, with the session's `amr` and factor.
/// A later code sign-in on that number never lands in this account: the claim was never proved,
/// so the code holder gets their own account and the claim is released (`proven_identifier`,
/// security audit 30 Oct 2026; before, the code verified the row and signed into this account).
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_added_without_proof_is_none_and_released_by_a_code_sign_in() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let hash = PasswordService::hash("Provenance-Proof-4711!").unwrap();
    state
        .storage
        .users()
        .set_password(user.id, &hash, None, None)
        .await
        .unwrap();
    let (token, _) =
        session_signed_in_with(&state, &user, &["password"], Some(FactorRef::Totp)).await;
    let phone = phone_number();

    let res = post(
        &app,
        "/credentials",
        &token,
        json!({ "credential_type": "phone", "identifier": phone, "password": "Provenance-Proof-4711!" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rows = state
        .storage
        .credentials()
        .phone_provenance(user.id)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].is_verified);
    let attached = rows[0].attachment.clone().unwrap();
    assert_eq!(attached.proof, AttachProof::None);
    assert_eq!(attached.amr, vec!["password".to_string()]);
    assert_eq!(attached.via_factor.as_deref(), Some("totp"));
    assert_eq!(attached.sso_org_id, None);

    // A phone-code sign-in on that number makes the code holder's own account (`otp.rs`) ...
    let mut headers = HeaderMap::new();
    headers.insert(
        crate::client_ip::CLIENT_IP_HEADER,
        crate::test_http::own_ip().parse().unwrap(),
    );
    let (signed_in, is_new) = super::otp::resolve_or_create_user(&state, &phone, &phone, &headers)
        .await
        .unwrap();
    assert_ne!(
        signed_in.id, user.id,
        "the code signed into the unproven claimant"
    );
    assert!(is_new);
    // ... and this account's unproven claim is gone.
    let rows = state
        .storage
        .credentials()
        .phone_provenance(user.id)
        .await
        .unwrap();
    assert!(rows.is_empty(), "the unproven claim survived the sign-in");
    assert_eq!(phone_factor_ref(&state, &phone, user.id).await, None);
    let _ = state.storage.users().delete(user.id).await;
    let _ = state.storage.users().delete(signed_in.id).await;
}

/// A phone that made its own account with a code is `sms_signup`; a legacy `users.phone` that gets
/// its credential row at sign-in has no recorded proof, so it never anchors.
#[tokio::test(flavor = "multi_thread")]
async fn phone_sign_up_is_sms_signup_and_a_legacy_phone_has_no_proof() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let mut headers = HeaderMap::new();
    headers.insert(
        crate::client_ip::CLIENT_IP_HEADER,
        crate::test_http::own_ip().parse().unwrap(),
    );

    // `/otp/verify`.
    let phone = phone_number();
    let (user, is_new) = super::otp::resolve_or_create_user(&state, &phone, &phone, &headers)
        .await
        .unwrap();
    assert!(is_new);
    let rows = state
        .storage
        .credentials()
        .phone_provenance(user.id)
        .await
        .unwrap();
    let attached = rows[0].attachment.clone().unwrap();
    assert_eq!(attached.proof, AttachProof::SmsSignup);
    assert_eq!(attached.amr, vec!["sms".to_string()]);
    assert!(rows[0].is_verified);

    // `/phone/otp/verify`.
    let phone = phone_number();
    let (user2, is_new) = super::phone::resolve_phone_user(&state, &headers, &phone)
        .await
        .unwrap();
    assert!(is_new);
    let rows = state
        .storage
        .credentials()
        .phone_provenance(user2.id)
        .await
        .unwrap();
    assert_eq!(
        rows[0].attachment.as_ref().unwrap().proof,
        AttachProof::SmsSignup
    );

    // A legacy `users.phone` with no credential row, at both sign-ins.
    for via_phone_route in [false, true] {
        let phone = phone_number();
        let legacy = User::new_with_phone(phone.clone());
        state.storage.users().create(&legacy).await.unwrap();
        let (found, is_new) = if via_phone_route {
            super::phone::resolve_phone_user(&state, &headers, &phone)
                .await
                .unwrap()
        } else {
            super::otp::resolve_or_create_user(&state, &phone, &phone, &headers)
                .await
                .unwrap()
        };
        assert_eq!(found.id, legacy.id);
        assert!(!is_new);
        let rows = state
            .storage
            .credentials()
            .phone_provenance(legacy.id)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "the credential row was created");
        assert_eq!(rows[0].attachment, None, "no proof recorded: never anchors");
        let _ = state.storage.users().delete(legacy.id).await;
    }
    for id in [user.id, user2.id] {
        let _ = state.storage.users().delete(id).await;
    }
}
