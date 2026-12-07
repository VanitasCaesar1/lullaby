pub mod api_key;
pub mod breach;
pub mod captcha;
pub mod delivery;
pub mod domain_verification;
pub mod email;
pub mod email_otp;
pub mod jwt;
pub mod key_lifecycle;
pub mod key_ring;
pub mod keys;
pub mod ldap;
pub mod log_stream;
pub mod message_central;
pub mod net_guard;
pub mod password;
pub mod pkce;
pub mod saml;
pub mod saml_encryption;
#[cfg(test)]
mod saml_encryption_tests;
pub mod saml_keys;
pub mod saml_slo;
#[cfg(test)]
mod saml_slo_tests;
#[cfg(test)]
mod saml_spike_tests;
pub mod sms;
pub mod sms_provider;
pub mod totp;
pub mod upstream_oidc;
pub mod webauthn;
pub mod webhook;

pub use breach::{BreachChecker, BreachError, BreachResult};
pub use captcha::{CaptchaError, TurnstileVerifier};
pub use delivery::DeliveryObserver;
pub use domain_verification::{DomainProbe, HickoryProbe, ProbeError};
pub use email::EmailService;
pub use email_otp::{
    stored_code as email_otp_stored_code, EmailOtpPurpose, EmailOtpService, PendingEmailOtp,
};
pub use jwt::{Claims, JwtService, LullabyActiveOrg, LullabyClaims, OrgM2mClaims};
pub use key_ring::KeyRing;
pub use keys::RsaKeyPair;
pub use ldap::{
    LdapConfig, LdapError, LdapIdentity, LdapPoolConfig, LdapService, LdapSyncStatus, LdapTlsConfig,
};
pub use message_central::MessageCentralClient;
pub use password::PasswordService;
pub use pkce::{generate_code_challenge, generate_code_verifier, verify_pkce};
pub use saml_keys::SamlKeys;
pub use sms::{OtpCheck, SmsService};
pub use totp::{
    generate_backup_codes, hash_backup_codes, hash_backup_codes_async, legacy_hash_backup_code,
    verify_backup_code, verify_backup_code_async, TotpService,
};
pub use upstream_oidc::{
    all_claims, backdate_cached_discovery, claim_value, is_https_issuer, is_microsoft_multi_tenant,
    microsoft_tenant_issuer, ExtraClaims, ManualEndpoints, PkceCodes, ProviderQuirks,
    UpstreamConfig, UpstreamError, UpstreamIdentity, UpstreamOidc, VerifiedClaims,
    MALFORMED_ID_TOKEN,
};
pub use webauthn::{
    AuthenticationOutcome, AuthenticationState, DiscoverableState, RegistrationState,
    StoredPasskey, WebAuthnError, WebAuthnService,
};
pub use webhook::WebhookService;

/// Generate a random refresh token
pub fn generate_refresh_token() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
