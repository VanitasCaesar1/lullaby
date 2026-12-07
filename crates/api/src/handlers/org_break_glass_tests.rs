//! Passkeys and LDAP obey enforced SSO, and an owner can still get in: a governed passkey sign-in
//! is `403 sso_required`; `allow_password_login` keeps passkeys; the organization's owner signs in
//! with an anchored passkey, or with the password followed by an anchored authenticator app, and
//! that is audited and alerted.
//!
//! DB-backed: every test returns at once without `LULLABY_TEST_DATABASE_URL`. The e-mail to the
//! owners is queued by `security_alert::raise` (the recipients are tested in that module); the
//! audit row is what these tests read.

use axum::http::{Method, StatusCode};
use chrono::Utc;
use lullaby_common::factor::EnrolmentRecord;
use lullaby_common::{
    DomainVerification, MemberRole, Organization, OrganizationMember, User, VerificationMethod,
};
use lullaby_core::{PasswordService, TotpService};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use super::factor_anchor::{is_anchored_for_org, FactorId};
use super::factor_provenance_tests::{
    claims_of, passkey_sign_in, register_passkey, session_signed_in_with,
};
use super::sign_in_experience::tests::ROW_LOCK;
use crate::test_support::{app_for, request_json, test_database_url, test_state, TestResponse};
use crate::AppState;

const PASSWORD: &str = "Str0ng-Passw0rd";

struct Fx {
    state: AppState,
    app: axum::Router,
    org: Organization,
    domain: String,
    users: Vec<Uuid>,
    /// The cache `/login/mfa` counts its attempts in; alive as long as the fixture.
    _redis: Option<crate::test_support::TestRedis>,
}

impl Fx {
    /// An organization on a verified domain that enforces SSO once [`Fx::go_live`] gives it a
    /// connection (that is its enterprise start: factors enrolled before it are anchored); the
    /// owner (`owner_id`, with an Owner seat) is the first user.
    async fn new(allow_password_login: bool) -> (Self, User) {
        let mut state = test_state().await;
        state.jwt_service.add_expected_audience("test-native");
        let redis = crate::test_support::give_redis(&mut state).await;
        let app = app_for(state.clone()).await;
        let tag = Uuid::new_v4().simple().to_string();
        let domain = format!("bg-{tag}.example.invalid");
        let hash = PasswordService::hash_async(PASSWORD.to_string())
            .await
            .unwrap();
        let mut owner = User::new(format!("owner-{tag}@{domain}"), hash);
        // A password signs in only by a proven address.
        owner.email_verified = true;
        state.storage.users().create(&owner).await.unwrap();
        let mut org = Organization::new(format!("BG {tag}"), format!("bg-{tag}"), owner.id);
        org.settings.enforce_sso = true;
        org.settings.allow_password_login = allow_password_login;
        let store = state.storage.organizations();
        store.create_organization(&org).await.unwrap();
        store
            .add_member(&OrganizationMember::new(
                org.id,
                owner.id,
                MemberRole::Owner,
            ))
            .await
            .unwrap();
        let row = DomainVerification {
            id: Uuid::new_v4(),
            organization_id: org.id,
            domain: domain.clone(),
            verification_method: VerificationMethod::DnsText,
            verification_token: "t".to_string(),
            verified: false,
            verified_at: None,
            created_at: Utc::now(),
        };
        store.create_domain_verification(&row).await.unwrap();
        store.mark_domain_verified(row.id).await.unwrap();
        crate::test_support::govern_domain(&state, org.id, row.id, org.owner_id).await;
        let fx = Self {
            state,
            app,
            org,
            domain,
            users: vec![owner.id],
            _redis: redis,
        };
        (fx, owner)
    }

    /// The organization's SSO connection is saved: the policy now applies, and the enterprise
    /// start is now.
    async fn go_live(&self) {
        let store = self.state.storage.organizations();
        let mut org = store.get_organization(self.org.id).await.unwrap().unwrap();
        org.sso_config = Some(lullaby_common::SsoConfig::Oidc(
            lullaby_common::OidcConfig {
                issuer: "https://idp.example.invalid".to_string(),
                client_id: "x".to_string(),
                client_secret: "not-a-secret".to_string(),
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                jwks_uri: None,
                scopes: vec!["openid".to_string()],
                claim_mapping: Default::default(),
                idp_enforces_mfa: false,
            },
        ));
        store.update_organization(&org).await.unwrap();
    }

    /// A member (not an owner) on the domain, with a password.
    async fn member(&mut self) -> User {
        self.seat(MemberRole::Member).await
    }

    /// A user on the domain with a password and a seat of `role`.
    async fn seat(&mut self, role: MemberRole) -> User {
        let hash = PasswordService::hash_async(PASSWORD.to_string())
            .await
            .unwrap();
        let mut user = User::new(
            format!("m-{}@{}", Uuid::new_v4().simple(), self.domain),
            hash,
        );
        user.email_verified = true;
        self.state.storage.users().create(&user).await.unwrap();
        self.users.push(user.id);
        self.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(self.org.id, user.id, role))
            .await
            .unwrap();
        user
    }

    /// The authenticator app, enabled and recorded as enrolled in a session signed in by `amr`.
    async fn give_totp(&self, user: &User, amr: &str) -> String {
        let secret = TotpService::generate_secret().unwrap();
        let mut u = self
            .state
            .storage
            .users()
            .get(user.id)
            .await
            .unwrap()
            .unwrap();
        u.totp_secret = Some(secret.clone());
        u.totp_enabled = true;
        u.backup_codes = vec![lullaby_core::legacy_hash_backup_code("backup-code-1")];
        self.state.storage.users().update(&u).await.unwrap();
        self.state
            .storage
            .users()
            .set_mfa(
                u.id,
                u.totp_secret.as_deref(),
                u.totp_enabled,
                &u.backup_codes,
            )
            .await
            .unwrap();
        self.state
            .storage
            .users()
            .record_totp_enrolment(
                user.id,
                &EnrolmentRecord {
                    amr: Some(vec![amr.to_string()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        secret
    }

    async fn passkey_for(
        &self,
        user: &User,
        amr: &str,
    ) -> webauthn_authenticator_rs::WebauthnAuthenticator<
        webauthn_authenticator_rs::softpasskey::SoftPasskey,
    > {
        let (token, _) = session_signed_in_with(&self.state, user, &[amr], None).await;
        register_passkey(&self.state, user, Some(claims_of(&self.state, &token))).await
    }

    async fn login(&self, user: &User) -> TestResponse {
        request_json(
            &self.app,
            Method::POST,
            "/login",
            &json!({"email": user.email, "password": PASSWORD}),
        )
        .await
    }

    async fn mfa(&self, token: &str, method: &str, code: &str) -> TestResponse {
        request_json(
            &self.app,
            Method::POST,
            "/login/mfa",
            &json!({"mfa_token": token, "method": method, "code": code}),
        )
        .await
    }

    async fn break_glass_events(&self) -> Vec<Value> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                organization_id: Some(self.org.id),
                key_prefix: Some("Organization.Sso.OwnerBreakGlass".to_string()),
                limit: 20,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
            .into_iter()
            .map(|e| serde_json::to_value(e).unwrap())
            .collect()
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for id in self.users {
            let _ = self.state.storage.users().delete(id).await;
        }
    }
}

fn refused(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()["error"] == "sso_required"
        && res.json().get("access_token").is_none()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_governed_passkey_sign_in_is_sso_required_unless_the_password_fallback_is_on() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let (mut fx, _owner) = Fx::new(false).await;
    let member = fx.member().await;
    let mut key = fx.passkey_for(&member, "password").await;
    fx.go_live().await;

    let res = passkey_sign_in(&fx.app, &member, &mut key, "test-native").await;
    assert!(refused(&res), "{} {}", res.status, res.text());
    let body = res.json();
    assert_eq!(body["org_slug"], json!(fx.org.slug));
    assert_eq!(
        body["sso_url"],
        json!(format!("/sso/{}/login", fx.org.slug))
    );

    // The fallback an organization keeps for an IdP outage covers the passkey too.
    let store = fx.state.storage.organizations();
    let mut org = store.get_organization(fx.org.id).await.unwrap().unwrap();
    org.settings.allow_password_login = true;
    store.update_organization(&org).await.unwrap();
    let res = passkey_sign_in(&fx.app, &member, &mut key, "test-native").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A member's passkey sign-in is no break-glass.
    assert!(fx.break_glass_events().await.is_empty());

    // Not enforcing: nothing governs the passkey.
    org.settings.enforce_sso = false;
    org.settings.allow_password_login = false;
    store.update_organization(&org).await.unwrap();
    let res = passkey_sign_in(&fx.app, &member, &mut key, "test-native").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_signs_in_with_an_anchored_passkey_and_it_is_audited() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let (fx, owner) = Fx::new(false).await;

    // A passkey enrolled by an SSO session is the IdP's: no break-glass, even for an owner (a
    // co-owner with an Owner seat here). It cannot sign in at all when the session was bound;
    // here only the amr says sso.
    let mut fx = fx;
    let co_owner = fx.seat(MemberRole::Owner).await;
    let mut tainted = fx.passkey_for(&co_owner, "sso").await;
    // One enrolled in an ordinary password session, before the enterprise start, is anchored.
    let mut key = fx.passkey_for(&owner, "password").await;
    fx.go_live().await;

    let res = passkey_sign_in(&fx.app, &co_owner, &mut tainted, "test-native").await;
    assert!(refused(&res), "{} {}", res.status, res.text());
    assert!(fx.break_glass_events().await.is_empty());

    let rows = fx
        .state
        .storage
        .passkeys()
        .provenance_for_user(owner.id)
        .await
        .unwrap();
    assert!(is_anchored_for_org(
        &fx.state,
        owner.id,
        fx.org.id,
        FactorId::Passkey(rows[0].id)
    )
    .await
    .unwrap());
    let res = passkey_sign_in(&fx.app, &owner, &mut key, "test-native").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let sid = Uuid::parse_str(res.json()["session_id"].as_str().unwrap()).unwrap();
    let session = fx.state.storage.sessions().get(sid).await.unwrap().unwrap();
    assert_eq!(
        session.sso_org_id, None,
        "a normal session, not a bound one"
    );

    let events = fx.break_glass_events().await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["alert"], "owner_break_glass");
    assert_eq!(events[0]["metadata"]["method"], "passkey");
    assert_eq!(
        events[0]["metadata"]["user_id"],
        json!(owner.id.to_string())
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_without_a_seat_signs_in_with_the_password_and_an_anchored_app() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    // `owner_id` is the owner even with no seat.
    let (fx, owner) = Fx::new(false).await;
    fx.state
        .storage
        .organizations()
        .remove_member(fx.org.id, owner.id)
        .await
        .unwrap();
    let secret = fx.give_totp(&owner, "password").await;
    fx.go_live().await;

    // A trusted device does not skip the app for a break-glass sign-in.
    super::devices::trust_device(&fx.state, owner.id, "fp-trusted", "", "").await;
    let res = request_json(
        &fx.app,
        Method::POST,
        "/login",
        &json!({"email": owner.email, "password": PASSWORD, "device_fingerprint": "fp-trusted"}),
    )
    .await;
    assert_eq!(res.json()["requires_mfa"], json!(true), "{}", res.text());
    assert!(res.json().get("access_token").is_none(), "{}", res.text());

    // The password alone is refused no more, and no token comes with it: the app is asked for.
    let res = fx.login(&owner).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["requires_mfa"], json!(true), "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
    let mfa_token = body["mfa_token"].as_str().unwrap().to_string();
    assert!(
        fx.break_glass_events().await.is_empty(),
        "not yet signed in"
    );

    // A backup code does not finish it, and does not get spent by trying.
    let res = fx.mfa(&mfa_token, "backup", "backup-code-1").await;
    assert!(refused(&res), "{} {}", res.status, res.text());
    let kept = fx
        .state
        .storage
        .users()
        .get(owner.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.backup_codes.len(), 1);

    // A wrong app code does not either.
    let res = fx.mfa(&mfa_token, "totp", "000000").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // The app does.
    let code = TotpService::generate_current(&secret, &owner.email, "Lullaby").unwrap();
    let res = fx.mfa(&mfa_token, "totp", &code).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["access_token"].is_string());

    let events = fx.break_glass_events().await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["metadata"]["method"], "password_totp");
    assert_eq!(events[0]["metadata"]["alert"], "owner_break_glass");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_else_gets_the_password_break_glass() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let (mut fx, owner) = Fx::new(false).await;

    // A member with the password and the app: refused at the password.
    let member = fx.member().await;
    fx.give_totp(&member, "password").await;
    fx.give_totp(&owner, "sso").await;
    fx.go_live().await;
    let res = fx.login(&member).await;
    assert!(refused(&res), "{} {}", res.status, res.text());

    // An owner whose app an SSO session enrolled: not anchored, refused.
    let res = fx.login(&owner).await;
    assert!(refused(&res), "{} {}", res.status, res.text());

    // An owner with no app at all: refused.
    let mut u = fx
        .state
        .storage
        .users()
        .get(owner.id)
        .await
        .unwrap()
        .unwrap();
    u.totp_enabled = false;
    u.totp_secret = None;
    fx.state.storage.users().update(&u).await.unwrap();
    fx.state
        .storage
        .users()
        .set_mfa(
            u.id,
            u.totp_secret.as_deref(),
            u.totp_enabled,
            &u.backup_codes,
        )
        .await
        .unwrap();
    let res = fx.login(&owner).await;
    assert!(refused(&res), "{} {}", res.status, res.text());
    assert!(fx.break_glass_events().await.is_empty());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ldap_is_governed_like_a_password() {
    if test_database_url().is_none() {
        return;
    }
    let _row = ROW_LOCK.lock().await;
    let (mut fx, _owner) = Fx::new(false).await;
    let member = fx.member().await;
    fx.go_live().await;
    let req = super::login::LdapLoginRequest {
        login: member.email.clone(),
        password: "directory-password".to_string(),
        app_source: None,
        client_id: None,
    };
    let outcome = super::login::complete_ldap_sign_in(
        &fx.state,
        &axum::http::HeaderMap::new(),
        member.clone(),
        &req,
    )
    .await;
    match outcome {
        Err(super::org_sign_in::SignInError::OrgPolicy(refusal)) => {
            assert_eq!(refusal.error, "sso_required");
        }
        other => panic!("expected sso_required, got {other:?}"),
    }
    fx.cleanup().await;
}
