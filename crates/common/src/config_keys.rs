//! Every `config.toml` key and environment variable of the server, as one typed table
//! (`docs/designs/flows-and-contracts.md` §4.1): the source of `contracts/config.txt`.
//!
//! The table is kept in step with the code by tests in this file, not by hand:
//! - every key `Config` deserializes (walked from a serialized `Config`) is a row, and every row
//!   (but an environment-only one, a secret and the `[branding]` look keys) is a key `Config` has;
//! - each row's type and default equal what the walk finds;
//! - every environment variable the configuration code names (`config.rs`, `sms.rs`, `email.rs`,
//!   `branding.rs`) is in the table, and every variable in the table is named there.
//!
//! So a new key or a new environment variable cannot be added without its row.

/// One configuration key and the environment variable(s) that override it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigKey {
    /// `section.key` as written in `config.toml` (`clients[].id` for a `[[clients]]` entry), or
    /// empty for an environment-only variable.
    pub key: &'static str,
    /// The environment variable, or several separated by a comma (the first one set wins). Empty:
    /// the key is not read from the environment.
    pub env: &'static str,
    /// `bool`, `int`, `string`, `list`, `table`, `enum:a|b|c`, or `secret` (an environment-only
    /// value that `config.toml` never carries).
    pub kind: &'static str,
    /// The value when nothing sets it, as JSON (`true`, `300`, `"en"`, `[]`); `unset` for none
    /// and `-` when the key is required or has no fixed default.
    pub default: &'static str,
}

const fn key(
    key: &'static str,
    env: &'static str,
    kind: &'static str,
    default: &'static str,
) -> ConfigKey {
    ConfigKey {
        key,
        env,
        kind,
        default,
    }
}

use crate::config::{PROTECTION_KEY_ENV, TURNSTILE_SECRET_ENV};

/// Every configuration key and environment variable.
pub const CONFIG_KEYS: &[ConfigKey] = &[
    key("server.host", "HOST", "string", "-"),
    key("server.port", "PORT", "int", "-"),
    key("server.request_timeout_secs", "", "int", "30"),
    key("server.max_body_bytes", "", "int", "65536"),
    key("jwt.access_token_ttl_secs", "", "int", "-"),
    key("jwt.refresh_token_ttl_secs", "", "int", "-"),
    key("jwt.issuer", "JWT_ISSUER", "string", "-"),
    key("jwt.mobile_refresh_token_ttl_secs", "", "int", "7776000"),
    key("storage.database_url", "DATABASE_URL", "string", "\"\""),
    key("storage.path", "", "string", "\"\""),
    key("security.password_min_length", "", "int", "-"),
    key("security.max_login_attempts", "", "int", "-"),
    key("security.lockout_duration_secs", "", "int", "-"),
    key("security.otp_ttl_secs", "", "int", "300"),
    key("security.mfa_challenge_ttl_secs", "", "int", "300"),
    key("security.require_email_verification", "", "bool", "false"),
    key("security.enforce_session_binding", "", "bool", "false"),
    key("security.progressive_lockout", "", "bool", "true"),
    key("security.refresh_token_rotation", "", "bool", "true"),
    key("security.detect_suspicious_logins", "", "bool", "false"),
    key("security.require_reverify_new_ip", "", "bool", "false"),
    key("security.allow_admin_impersonation", "", "bool", "true"),
    key("security.impersonation_ttl_secs", "", "int", "900"),
    key(
        "security.admin_mfa_required",
        "ADMIN_MFA_REQUIRED",
        "bool",
        "true",
    ),
    key(
        "security.test_account_register",
        "AUTH_ENABLE_UNVERIFIED_REGISTER",
        "bool",
        "false",
    ),
    key(
        "security.console_step_up_required",
        "CONSOLE_STEP_UP_REQUIRED",
        "bool",
        "true",
    ),
    key(
        "security.enterprise_sso_enabled",
        "ENTERPRISE_SSO_ENABLED",
        "bool",
        "false",
    ),
    key("security.scim_enabled", "SCIM_ENABLED", "bool", "false"),
    key(
        "security.platform_alert_email",
        "PLATFORM_ALERT_EMAIL",
        "string",
        "\"\"",
    ),
    key("keys.hs256_secret_path", "", "string", "\"\""),
    key("keys.rsa_private_key_path", "", "string", "\"\""),
    key("keys.rsa_public_key_path", "", "string", "\"\""),
    key("cors.allowed_origins", "CORS_ALLOWED_ORIGINS", "list", "[]"),
    key("cors.max_age_secs", "", "int", "3600"),
    key("retention.login_history_days", "", "int", "90"),
    key("retention.audit_log_days", "", "int", "365"),
    key("retention.expired_session_days", "", "int", "30"),
    key("retention.temp_data_days", "", "int", "1"),
    key("retention.cleanup_interval_hours", "", "int", "24"),
    key("retention.webhook_delivery_days", "", "int", "30"),
    key("incidents.authority_report_hours", "", "int", "24"),
    key("incidents.regulator_report_hours", "", "int", "72"),
    key("cache.enabled", "", "bool", "false"),
    key("cache.url", "DRAGONFLY_URL,REDIS_URL", "string", "\"\""),
    key("cache.default_ttl_secs", "", "int", "300"),
    key("cache.pool_size", "", "int", "10"),
    key(
        "database.max_connections",
        "DATABASE_MAX_CONNECTIONS",
        "int",
        "20",
    ),
    key(
        "database.min_connections",
        "DATABASE_MIN_CONNECTIONS",
        "int",
        "1",
    ),
    key(
        "database.acquire_timeout_secs",
        "DATABASE_ACQUIRE_TIMEOUT_SECS",
        "int",
        "5",
    ),
    key(
        "database.idle_timeout_secs",
        "DATABASE_IDLE_TIMEOUT_SECS",
        "int",
        "600",
    ),
    key(
        "database.max_lifetime_secs",
        "DATABASE_MAX_LIFETIME_SECS",
        "int",
        "1800",
    ),
    key("password_policy.min_length", "", "int", "8"),
    key("password_policy.max_length", "", "int", "128"),
    key("password_policy.require_uppercase", "", "bool", "true"),
    key("password_policy.require_lowercase", "", "bool", "true"),
    key("password_policy.require_digit", "", "bool", "true"),
    key("password_policy.require_special", "", "bool", "false"),
    key("password_policy.password_history_count", "", "int", "5"),
    key("password_policy.max_age_days", "", "int", "0"),
    key("password_policy.expiry_warning_days", "", "int", "14"),
    key("password_policy.reject_breached", "", "bool", "true"),
    key(
        "password_policy.breach_check_mode",
        "PASSWORD_BREACH_CHECK_MODE",
        "enum:enforce|warn|off",
        "\"enforce\"",
    ),
    key(
        "conditional_access.ip_allowlist_enabled",
        "",
        "bool",
        "false",
    ),
    key("conditional_access.allowed_ips", "", "list", "[]"),
    key("conditional_access.trusted_ips", "", "list", "[]"),
    key(
        "conditional_access.require_mfa_untrusted",
        "",
        "bool",
        "false",
    ),
    key("conditional_access.allowed_countries", "", "list", "[]"),
    key(
        "webauthn.rp_id",
        "WEBAUTHN_RP_ID",
        "string",
        "\"localhost\"",
    ),
    key("webauthn.rp_name", "WEBAUTHN_RP_NAME", "string", "unset"),
    key(
        "webauthn.origins",
        "WEBAUTHN_RP_ORIGINS",
        "list",
        "[\"http://localhost:3005\"]",
    ),
    key(
        "webauthn.android_apk_key_hashes",
        "WEBAUTHN_ANDROID_APK_KEY_HASHES",
        "list",
        "[]",
    ),
    key(
        "webauthn.allow_subdomains",
        "WEBAUTHN_ALLOW_SUBDOMAINS",
        "bool",
        "true",
    ),
    key("webauthn.require_user_verification", "", "bool", "true"),
    key(
        "social.google.enabled",
        "SOCIAL_GOOGLE_ENABLED",
        "bool",
        "unset",
    ),
    key(
        "social.google.web_client_id",
        "GOOGLE_CLIENT_ID",
        "string",
        "unset",
    ),
    key(
        "social.google.native_client_ids",
        "GOOGLE_IOS_CLIENT_ID,GOOGLE_ANDROID_CLIENT_ID",
        "list",
        "[]",
    ),
    key(
        "social.apple.enabled",
        "SOCIAL_APPLE_ENABLED",
        "bool",
        "unset",
    ),
    key(
        "social.apple.web_client_id",
        "APPLE_CLIENT_ID",
        "string",
        "unset",
    ),
    key(
        "social.apple.native_client_ids",
        "APPLE_BUNDLE_ID",
        "list",
        "[]",
    ),
    key(
        "domain_verification.cname_zone",
        "DOMAIN_VERIFICATION_CNAME_ZONE",
        "string",
        "unset",
    ),
    key(
        "test_mode.identifiers",
        "TEST_MODE_IDENTIFIERS",
        "list",
        "[]",
    ),
    key("test_mode.code", "TEST_MODE_CODE", "string", "unset"),
    key(
        "test_mode.allow_loopback_http_issuer",
        "TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER",
        "bool",
        "false",
    ),
    key(
        "telemetry.sign_in_counters",
        "TELEMETRY_SIGN_IN_COUNTERS",
        "bool",
        "true",
    ),
    key("step_up.app_purposes", "", "list", "[]"),
    key("openfga.api_url", "", "string", "-"),
    key("openfga.store_id", "", "string", "-"),
    key("openfga.model_id", "", "string", "-"),
    key("openfga.token_env", "", "string", "unset"),
    key("openfga.write", "", "bool", "false"),
    key("openfga.reconcile_apply", "", "bool", "false"),
    key("openfga.types.user", "", "string", "\"user\""),
    key(
        "openfga.types.organization",
        "",
        "string",
        "\"organization\"",
    ),
    key("openfga.types.role", "", "string", "\"role\""),
    key("sms.enabled", "SMS_ENABLED", "bool", "false"),
    key(
        "sms.provider",
        "SMS_PROVIDER",
        "enum:message_central|twilio|webhook|log",
        "unset",
    ),
    key("sms.otp_length", "", "int", "6"),
    key(
        "sms.allowed_country_codes",
        "SMS_ALLOWED_COUNTRY_CODES",
        "list",
        "[]",
    ),
    key("sms.blocked_prefixes", "SMS_BLOCKED_PREFIXES", "list", "[]"),
    key("sms.hourly_ceiling", "SMS_HOURLY_CEILING", "int", "2000"),
    key(
        "sms.country_hourly_limits",
        "SMS_COUNTRY_HOURLY_LIMITS",
        "table",
        "{}",
    ),
    key(
        "sms.fail_open_when_cache_down",
        "SMS_FAIL_OPEN_WHEN_CACHE_DOWN",
        "bool",
        "false",
    ),
    key("sms.otp_expiry_secs", "", "int", "300"),
    key(
        "sms.message",
        "",
        "string",
        "\"{code} is your {product} verification code. It expires in {minutes} minutes.\"",
    ),
    key(
        "sms.twilio.account_sid",
        "TWILIO_ACCOUNT_SID",
        "string",
        "\"\"",
    ),
    key("sms.twilio.auth_token", "TWILIO_AUTH_TOKEN", "secret", "-"),
    key("sms.twilio.from", "TWILIO_FROM", "string", "\"\""),
    key(
        "sms.twilio.messaging_service_sid",
        "TWILIO_MESSAGING_SERVICE_SID",
        "string",
        "\"\"",
    ),
    key(
        "sms.twilio.api_base",
        "",
        "string",
        "\"https://api.twilio.com\"",
    ),
    key("sms.webhook.url", "SMS_WEBHOOK_URL", "string", "\"\""),
    key("sms.webhook.secret", "SMS_WEBHOOK_SECRET", "secret", "-"),
    key(
        "sms.message_central.customer_id",
        "MESSAGE_CENTRAL_CUSTOMER_ID",
        "string",
        "\"\"",
    ),
    key(
        "sms.message_central.password",
        "MESSAGE_CENTRAL_PASSWORD",
        "secret",
        "-",
    ),
    key(
        "sms.message_central.account_country",
        "MESSAGE_CENTRAL_COUNTRY",
        "string",
        "\"\"",
    ),
    key(
        "sms.message_central.api_base",
        "",
        "string",
        "\"https://cpaas.messagecentral.com\"",
    ),
    key(
        "email.provider",
        "EMAIL_PROVIDER",
        "enum:smtp|resend|webhook|log",
        "unset",
    ),
    key("email.api_key", "RESEND_API_KEY,RESEND_API", "secret", "-"),
    key(
        "email.api_base",
        "RESEND_API_BASE",
        "string",
        "\"https://api.resend.com\"",
    ),
    key("email.from_email", "EMAIL_FROM", "string", "\"\""),
    key("email.from_name", "EMAIL_FROM_NAME", "string", "unset"),
    key(
        "email.base_url",
        "BASE_URL",
        "string",
        "\"http://localhost:3005\"",
    ),
    key("email.smtp.host", "SMTP_HOST", "string", "\"\""),
    key("email.smtp.port", "SMTP_PORT", "int", "unset"),
    key(
        "email.smtp.security",
        "SMTP_SECURITY",
        "enum:starttls|tls|none",
        "\"starttls\"",
    ),
    key("email.smtp.username", "SMTP_USERNAME", "string", "\"\""),
    key("email.smtp.password", "SMTP_PASSWORD", "secret", "-"),
    key("email.webhook.url", "EMAIL_WEBHOOK_URL", "string", "\"\""),
    key(
        "email.webhook.secret",
        "EMAIL_WEBHOOK_SECRET",
        "secret",
        "-",
    ),
    key("ldap.enabled", "", "bool", "false"),
    key("ldap.url", "", "string", "\"\""),
    key("ldap.base_dn", "", "string", "\"\""),
    key("ldap.bind_dn", "", "string", "\"\""),
    key("ldap.bind_password", "LDAP_BIND_PASSWORD", "string", "\"\""),
    key("ldap.user_search_base", "", "string", "\"\""),
    key(
        "ldap.user_search_filter",
        "",
        "string",
        "\"(|(sAMAccountName={login})(userPrincipalName={login}))\"",
    ),
    key("ldap.attr_email", "", "string", "\"mail\""),
    key("ldap.attr_display_name", "", "string", "\"displayName\""),
    key("ldap.attr_first_name", "", "string", "\"givenName\""),
    key("ldap.attr_last_name", "", "string", "\"sn\""),
    key("ldap.attr_employee_id", "", "string", "\"employeeID\""),
    key("ldap.group_search_base", "", "string", "\"\""),
    key(
        "ldap.group_search_filter",
        "",
        "string",
        "\"(member={user_dn})\"",
    ),
    key("ldap.attr_group_name", "", "string", "\"cn\""),
    key("ldap.role_mappings", "", "table", "{}"),
    key("ldap.pool.min_connections", "", "int", "1"),
    key("ldap.pool.max_connections", "", "int", "10"),
    key("ldap.pool.connection_timeout_secs", "", "int", "5"),
    key("ldap.pool.idle_timeout_secs", "", "int", "300"),
    key("ldap.tls.danger_accept_invalid_certs", "", "bool", "false"),
    key("ldap.tls.ca_cert_path", "", "string", "\"\""),
    key("ldap.tls.starttls", "", "bool", "false"),
    key("ldap.tls.allow_plaintext", "", "bool", "false"),
    key("clients[].id", "", "string", "-"),
    key("clients[].name", "", "string", "-"),
    key("clients[].type", "", "enum:public|confidential", "-"),
    key("clients[].redirect_uris", "", "list", "[]"),
    key("clients[].post_logout_redirect_uris", "", "list", "[]"),
    key("clients[].allowed_origins", "", "list", "[]"),
    key("clients[].scopes", "", "list", "[]"),
    key("clients[].first_party", "", "bool", "false"),
    key("clients[].native", "", "bool", "false"),
    key("clients[].passwordless_sign_up", "", "bool", "false"),
    key("clients[].rotate_refresh_tokens", "", "bool", "true"),
    key("clients[].max_sessions_per_user", "", "int", "5"),
    key("clients[].require_pkce", "", "bool", "true"),
    key("clients[].access_token_ttl_secs", "", "int", "unset"),
    key("clients[].refresh_inactivity_ttl_secs", "", "int", "unset"),
    key("clients[].refresh_absolute_ttl_secs", "", "int", "unset"),
    key("clients[].secret_env", "", "string", "unset"),
    key(
        "branding.product_name",
        "PRODUCT_NAME",
        "string",
        "\"Lullaby\"",
    ),
    key(
        "branding.default_locale",
        "DEFAULT_LOCALE",
        "string",
        "\"en\"",
    ),
    key("branding.logo_url", "BRAND_LOGO_URL", "string", "unset"),
    key(
        "branding.logo_dark_url",
        "BRAND_LOGO_DARK_URL",
        "string",
        "unset",
    ),
    key("branding.icon_url", "BRAND_ICON_URL", "string", "unset"),
    key(
        "branding.primary_color",
        "BRAND_PRIMARY_COLOR",
        "string",
        "unset",
    ),
    key(
        "branding.primary_color_dark",
        "BRAND_PRIMARY_COLOR_DARK",
        "string",
        "unset",
    ),
    key(
        "branding.background_color",
        "BRAND_BACKGROUND_COLOR",
        "string",
        "unset",
    ),
    key("branding.background_color_dark", "", "string", "unset"),
    key("branding.accent_color", "", "string", "unset"),
    key("branding.gray_tint", "", "string", "unset"),
    key("branding.density", "", "enum", "unset"),
    key("branding.elevation", "", "enum", "unset"),
    key("branding.motion", "", "enum", "unset"),
    key("branding.background_image_url", "", "string", "unset"),
    key("branding.layout", "", "enum", "unset"),
    key("branding.corners", "", "enum", "unset"),
    key("branding.font", "", "enum", "unset"),
    key("branding.custom_font_url", "", "string", "unset"),
    key("branding.button_style", "", "enum", "unset"),
    key("branding.color_scheme", "", "enum", "unset"),
    key("branding.login_message", "", "string", "unset"),
    key(
        "branding.privacy_url",
        "BRAND_PRIVACY_URL",
        "string",
        "unset",
    ),
    key("branding.terms_url", "BRAND_TERMS_URL", "string", "unset"),
    key(
        "branding.support_url",
        "BRAND_SUPPORT_URL",
        "string",
        "unset",
    ),
    key("branding.show_powered_by", "", "bool", "unset"),
    key("branding.custom_css", "", "string", "unset"),
    // Environment only: no `config.toml` key.
    key(
        "",
        "DEPLOYMENT_NAME",
        "enum:development|production",
        "unset",
    ),
    key("", "PEER_CONSOLE_URL", "string", "unset"),
    key("", "SIGNING_KEY_REVOKE_ENABLED", "bool", "false"),
    key("", "LULLABY_ALLOW_INSECURE", "bool", "false"),
    key("", TURNSTILE_SECRET_ENV, "secret", "-"),
    key("", PROTECTION_KEY_ENV, "secret", "-"),
    key("", "LULLABY_CONFIG,CONFIG_PATH", "string", "-"),
];

impl ConfigKey {
    /// The environment variables, in the order they are tried.
    pub fn env_names(&self) -> impl Iterator<Item = &'static str> {
        self.env.split(',').filter(|e| !e.is_empty())
    }

    /// The name of the row in `contracts/config.txt`: the key, or `env:NAME` for a variable with
    /// no key.
    pub fn name(&self) -> String {
        if self.key.is_empty() {
            format!("env:{}", self.env)
        } else {
            self.key.to_string()
        }
    }

    /// The attributes of the row: `type=… [env=…] default=…` (the default last, as it may hold
    /// spaces).
    pub fn attributes(&self) -> String {
        let mut out = format!("type={}", self.kind);
        if !self.env.is_empty() && !self.key.is_empty() {
            out.push_str(&format!(" env={}", self.env));
        }
        out.push_str(&format!(" default={}", self.default));
        out
    }
}

/// The rows of `contracts/config.txt`: `(name, attributes)`.
pub fn contract_entries() -> Vec<(String, String)> {
    CONFIG_KEYS
        .iter()
        .map(|k| (k.name(), k.attributes()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, CONFIG_PATH_VARS};
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};

    /// The fewest keys a `Config` needs, plus the optional sections that are otherwise absent, so
    /// the walk reaches every field.
    const MINIMAL: &str = r#"
[server]
host = "127.0.0.1"
port = 3000
[jwt]
access_token_ttl_secs = 900
refresh_token_ttl_secs = 2592000
issuer = "https://x.example"
[storage]
[security]
password_min_length = 8
max_login_attempts = 5
lockout_duration_secs = 900
[ldap]
[openfga]
api_url = "http://x"
store_id = "s"
model_id = "m"
[[clients]]
id = "a"
name = "A"
type = "public"
"#;

    /// Keys whose value is a free-form table: the walk does not enter them.
    const TABLES: &[&str] = &["ldap.role_mappings", "sms.country_hourly_limits"];

    fn walk(prefix: &str, v: &Value, out: &mut BTreeMap<String, Value>) {
        match v {
            Value::Object(m) if !TABLES.contains(&prefix) => {
                for (k, v) in m {
                    let p = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    walk(&p, v, out);
                }
            }
            Value::Array(a) if a.first().is_some_and(Value::is_object) => {
                walk(&format!("{prefix}[]"), &a[0], out)
            }
            _ => {
                out.insert(prefix.to_string(), v.clone());
            }
        }
    }

    fn walked() -> BTreeMap<String, Value> {
        let config: Config = toml::from_str(MINIMAL).expect("the minimal config parses");
        let mut out = BTreeMap::new();
        walk("", &serde_json::to_value(&config).unwrap(), &mut out);
        out
    }

    fn render(v: &Value) -> String {
        match v {
            Value::Null => "unset".to_string(),
            other => other.to_string(),
        }
    }

    fn json_kind(v: &Value) -> Option<&'static str> {
        match v {
            Value::Bool(_) => Some("bool"),
            Value::Number(_) => Some("int"),
            Value::String(_) => Some("string"),
            Value::Array(_) => Some("list"),
            Value::Object(_) => Some("table"),
            Value::Null => None,
        }
    }

    /// The `[branding]` look keys are `Option`s that serialize only when set, so the walk cannot
    /// see them: they are checked against `LOOK_FIELDS`.
    fn is_look_key(key: &str) -> bool {
        key.strip_prefix("branding.")
            .is_some_and(|f| f != "product_name" && f != "default_locale")
    }

    #[test]
    fn every_config_field_has_a_row_and_every_row_a_field() {
        let walked = walked();
        let rows: BTreeSet<&str> = CONFIG_KEYS
            .iter()
            .map(|k| k.key)
            .filter(|k| !k.is_empty())
            .collect();
        let missing: Vec<&String> = walked
            .keys()
            .filter(|k| !rows.contains(k.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "Config has keys with no row in CONFIG_KEYS (crates/common/src/config_keys.rs): {missing:?}"
        );
        let stale: Vec<&str> = CONFIG_KEYS
            .iter()
            .filter(|k| !k.key.is_empty() && k.kind != "secret" && !is_look_key(k.key))
            .map(|k| k.key)
            .filter(|k| !walked.contains_key(*k))
            .collect();
        assert!(
            stale.is_empty(),
            "CONFIG_KEYS has rows that Config no longer has: {stale:?}"
        );
        let no_name_twice: BTreeSet<String> = CONFIG_KEYS.iter().map(ConfigKey::name).collect();
        assert_eq!(
            no_name_twice.len(),
            CONFIG_KEYS.len(),
            "a row is listed twice"
        );
    }

    #[test]
    fn a_secret_is_never_a_config_key() {
        let walked = walked();
        for k in CONFIG_KEYS.iter().filter(|k| k.kind == "secret") {
            assert!(
                !walked.contains_key(k.key),
                "{} is a secret, so Config must not write it out",
                k.key
            );
        }
    }

    #[test]
    fn each_rows_type_and_default_match_the_config() {
        let walked = walked();
        for k in CONFIG_KEYS {
            let Some(value) = walked.get(k.key) else {
                continue;
            };
            if let Some(kind) = json_kind(value) {
                let declared = if k.kind.starts_with("enum:") {
                    "string"
                } else {
                    k.kind
                };
                assert_eq!(declared, kind, "{}: type", k.key);
            }
            // A required key has no default; the walk carries the minimal config's value.
            if k.default != "-" {
                assert_eq!(k.default, render(value), "{}: default", k.key);
            }
        }
    }

    #[test]
    fn the_branding_look_rows_are_the_look_fields() {
        let mut rows: Vec<&str> = CONFIG_KEYS
            .iter()
            .filter(|k| is_look_key(k.key))
            .map(|k| k.key.trim_start_matches("branding."))
            .collect();
        let mut fields: Vec<&str> = crate::branding::LOOK_FIELDS.to_vec();
        rows.sort_unstable();
        fields.sort_unstable();
        assert_eq!(rows, fields);
    }

    #[test]
    fn the_config_path_variables_are_the_table_row() {
        let row = CONFIG_KEYS
            .iter()
            .find(|k| k.key.is_empty() && k.env.starts_with(CONFIG_PATH_VARS[0]))
            .expect("the config path row");
        assert_eq!(row.env, CONFIG_PATH_VARS.join(","));
    }

    /// Every all-caps string literal in the non-test part of a source file.
    fn env_literals(source: &str) -> BTreeSet<String> {
        let code = source.split("#[cfg(test)]").next().unwrap_or(source);
        let mut out = BTreeSet::new();
        for line in code.lines() {
            let line = line.trim_start();
            if line.starts_with("//") {
                continue;
            }
            let mut rest = line;
            while let Some(start) = rest.find('"') {
                let after = &rest[start + 1..];
                let Some(end) = after.find('"') else { break };
                let literal = &after[..end];
                if literal.len() >= 3
                    && literal.starts_with(|c: char| c.is_ascii_uppercase())
                    && literal
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    out.insert(literal.to_string());
                }
                rest = &after[end + 1..];
            }
        }
        out
    }

    #[test]
    fn the_environment_variables_the_code_names_are_the_tables() {
        let sources = [
            include_str!("config.rs"),
            include_str!("sms.rs"),
            include_str!("email.rs"),
            include_str!("branding.rs"),
        ];
        let in_code: BTreeSet<String> = sources.iter().flat_map(|s| env_literals(s)).collect();
        let in_table: BTreeSet<String> = CONFIG_KEYS
            .iter()
            .flat_map(|k| k.env_names())
            .map(str::to_string)
            .collect();
        // Named by a constant, not a literal, in the code.
        let by_constant: BTreeSet<String> = [TURNSTILE_SECRET_ENV, PROTECTION_KEY_ENV]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let unlisted: Vec<&String> = in_code.iter().filter(|e| !in_table.contains(*e)).collect();
        assert!(
            unlisted.is_empty(),
            "the configuration code reads environment variables that have no row in CONFIG_KEYS \
             (crates/common/src/config_keys.rs): {unlisted:?}"
        );
        let unread: Vec<&String> = in_table
            .iter()
            .filter(|e| !in_code.contains(*e) && !by_constant.contains(*e))
            .collect();
        assert!(
            unread.is_empty(),
            "CONFIG_KEYS names environment variables the configuration code no longer reads: {unread:?}"
        );
    }
}
