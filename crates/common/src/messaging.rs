//! Email and SMS providers saved in the console (`/admin/messaging`), on top of `[email]` and
//! `[sms]`.
//!
//! **Precedence.** A provider saved in the console wins for its channel; with none saved the
//! channel runs from `config.toml` and the environment, as before. So a fresh deployment works
//! from its environment, an existing one keeps working, and an operator can change provider or key
//! later without a redeploy. Removing the saved provider falls back to the environment again.
//!
//! **What is saved.** One active provider per channel (the `default` slot; a later per-message
//! routing names other slots), its kind, its non-secret fields ([`EmailSettings`],
//! [`SmsSettings`]) and its secrets (API keys, passwords, auth tokens, webhook signing secrets),
//! which the store seals with `SECRETS_MASTER_KEYS` and the API never returns: only whether each is
//! set and, for keys and tokens, their last four characters.
//!
//! **What it becomes.** [`email_config`] and [`sms_config`] turn a saved provider into the same
//! [`EmailConfig`] and [`SmsConfig`] the environment builds, keeping what the console does not own
//! (the public origin, the API origins, code length and lifetime, the SMS text), so one code path
//! sends either way and `problems` checks both.
//!
//! **What is sent.** [`MESSAGE_KINDS`] lists every message: each goes through the channel's active
//! provider. Email templates name their kind (`EmailTemplate::kind`), which a mail webhook receives
//! and a later template layer overrides subject and body by.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::email::{
    is_loopback_name, is_plain_address, EmailProviderKind, SmtpConfig, SmtpSecurity,
};
use crate::sms::{
    check_endpoint_url, is_e164, MessageCentralConfig, MessageWebhookConfig, SmsProviderKind,
    TwilioConfig, WEBHOOK_SECRET_MIN_BYTES,
};
use crate::{EmailConfig, SmsConfig};

/// The slot every channel's provider is saved under today.
pub const SLOT_DEFAULT: &str = "default";

/// The longest secret accepted.
pub const MAX_SECRET_CHARS: usize = 1024;
/// The longest webhook URL accepted.
pub const MAX_URL_CHARS: usize = 2048;

/// A message channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Email,
    Sms,
}

impl Channel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Sms => "sms",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "email" => Some(Self::Email),
            "sms" => Some(Self::Sms),
            _ => None,
        }
    }
}

/// Where a channel's active provider comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Saved in the console.
    Database,
    /// `config.toml` and the environment.
    Environment,
    /// Neither: the channel is off.
    None,
}

/// How a delivery failed, for the console's status line. Never carries an address or a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// The provider refused this message or the credentials (4xx, a bad number, a bad key).
    Rejected,
    /// The provider could not be reached or failed (network, timeout, 5xx, 429).
    Unavailable,
    /// The provider is not set up well enough to try (missing credentials, a transport that could
    /// not be built).
    Misconfigured,
}

impl FailureClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Unavailable => "unavailable",
            Self::Misconfigured => "misconfigured",
        }
    }
}

/// One failed delivery: the class and a short fixed-form reason (`Resend returned 403
/// (validation_error)`, `SMTP send failed (550)`), never an address, a code or a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryFailure {
    pub class: FailureClass,
    pub detail: String,
}

impl DeliveryFailure {
    pub fn new(class: FailureClass, detail: impl Into<String>) -> Self {
        let mut detail: String = detail.into();
        if detail.chars().count() > 200 {
            detail = detail.chars().take(200).collect();
        }
        Self { class, detail }
    }
}

impl std::fmt::Display for DeliveryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

// ---- the messages ----

/// One kind of message Lullaby sends.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct MessageKind {
    /// Stable id (`EmailTemplate::kind`, the mail webhook's `kind`).
    pub id: &'static str,
    pub channel: Channel,
    pub name: &'static str,
    /// When it is sent.
    pub description: &'static str,
}

const fn kind(
    id: &'static str,
    channel: Channel,
    name: &'static str,
    description: &'static str,
) -> MessageKind {
    MessageKind {
        id,
        channel,
        name,
        description,
    }
}

/// Every message Lullaby sends, by channel. Each goes through the channel's active provider.
pub const MESSAGE_KINDS: &[MessageKind] = &[
    kind(
        "email_code",
        Channel::Email,
        "Email code",
        "A one-time code to sign in, sign up, confirm a sensitive change, recover an account or \
         merge two accounts.",
    ),
    kind(
        "magic_link",
        Channel::Email,
        "Sign-in link",
        "A one-time link that signs in, or creates the account for a new address.",
    ),
    kind(
        "email_verification",
        Channel::Email,
        "Email verification",
        "A link that proves the person owns the address.",
    ),
    kind(
        "password_reset",
        Channel::Email,
        "Password reset",
        "A link to choose a new password, asked for by the person or sent by an administrator.",
    ),
    kind(
        "email_change",
        Channel::Email,
        "Email change",
        "A link to the new address that confirms an email change.",
    ),
    kind(
        "welcome",
        Channel::Email,
        "Welcome",
        "Sent once when an account is created with a password.",
    ),
    kind(
        "user_invitation",
        Channel::Email,
        "Account invitation",
        "An administrator created the account; the link sets its password.",
    ),
    kind(
        "organization_invitation",
        Channel::Email,
        "Organization invitation",
        "An invitation to join an organization.",
    ),
    kind(
        "new_sign_in",
        Channel::Email,
        "New sign-in alert",
        "A sign-in from a device or place the account has not used before.",
    ),
    kind(
        "password_changed",
        Channel::Email,
        "Password changed",
        "The account's password was changed or set.",
    ),
    kind(
        "two_factor_enabled",
        Channel::Email,
        "Two-factor turned on",
        "An authenticator app was added to the account.",
    ),
    kind(
        "two_factor_disabled",
        Channel::Email,
        "Two-factor turned off",
        "The account's authenticator app was removed.",
    ),
    kind(
        "security_notice",
        Channel::Email,
        "Security alert",
        "A security change on an account or an organization: a new passkey, a recovery, a \
         break-glass sign-in, a paused SSO link.",
    ),
    kind(
        "account_deletion_code",
        Channel::Email,
        "Account deletion code",
        "The code that confirms deleting an account.",
    ),
    kind(
        "erasure_notice",
        Channel::Email,
        "Inactive account notice",
        "48 hours before an account unused for a long time is erased.",
    ),
    kind(
        "account_link_code",
        Channel::Email,
        "Account link code",
        "The code that links an account to an organization's single sign-on.",
    ),
    kind(
        "setup_link_invite",
        Channel::Email,
        "SSO setup invitation",
        "A link for an organization's IT contact to set up single sign-on.",
    ),
    kind(
        "setup_link_code",
        Channel::Email,
        "SSO setup code",
        "The code that opens an SSO setup link.",
    ),
    kind(
        "sso_change_requested",
        Channel::Email,
        "SSO change approval",
        "An organization owner is asked to approve a change to single sign-on.",
    ),
    kind(
        "sso_certificate_expiring",
        Channel::Email,
        "SSO certificate expiry",
        "An organization's single sign-on certificate runs out soon, or has.",
    ),
    kind(
        "sms_code",
        Channel::Sms,
        "SMS code",
        "A one-time code to sign in, sign up, verify a phone number, reset a password, recover an \
         account, confirm a sensitive change or delete an account.",
    ),
];

// ---- saved settings ----

/// The non-secret fields of a saved email provider. Only the active provider's fields are kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSettings {
    #[serde(default)]
    pub from_email: String,
    /// Unset or empty: `[branding] product_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_host: Option<String>,
    /// Unset: 587, 465 or 25 by `smtp_security`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_security: Option<SmtpSecurity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
}

/// The non-secret fields of a saved SMS provider. Only the active provider's fields are kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmsSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twilio_account_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twilio_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twilio_messaging_service_sid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_central_customer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_central_country: Option<String>,
}

/// A secret a provider takes.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct SecretSpec {
    pub name: &'static str,
    pub label: &'static str,
    /// Its last four characters may be shown (a key or token, not a password).
    pub shows_last4: bool,
}

const RESEND_API_KEY: SecretSpec = SecretSpec {
    name: "api_key",
    label: "API key",
    shows_last4: true,
};
const SMTP_PASSWORD: SecretSpec = SecretSpec {
    name: "smtp_password",
    label: "SMTP password",
    shows_last4: false,
};
const WEBHOOK_SECRET: SecretSpec = SecretSpec {
    name: "webhook_secret",
    label: "Signing secret",
    shows_last4: true,
};
const TWILIO_AUTH_TOKEN: SecretSpec = SecretSpec {
    name: "twilio_auth_token",
    label: "Auth token",
    shows_last4: true,
};
const MESSAGE_CENTRAL_PASSWORD: SecretSpec = SecretSpec {
    name: "message_central_password",
    label: "Password",
    shows_last4: false,
};

/// The secrets an email provider takes.
pub fn email_secrets(provider: EmailProviderKind) -> &'static [SecretSpec] {
    match provider {
        EmailProviderKind::Resend => &[RESEND_API_KEY],
        EmailProviderKind::Smtp => &[SMTP_PASSWORD],
        EmailProviderKind::Webhook => &[WEBHOOK_SECRET],
        EmailProviderKind::Log => &[],
    }
}

/// The secrets an SMS provider takes.
pub fn sms_secrets(provider: SmsProviderKind) -> &'static [SecretSpec] {
    match provider {
        SmsProviderKind::Twilio => &[TWILIO_AUTH_TOKEN],
        SmsProviderKind::Webhook => &[WEBHOOK_SECRET],
        SmsProviderKind::MessageCentral => &[MESSAGE_CENTRAL_PASSWORD],
        SmsProviderKind::Log => &[],
    }
}

/// What may be shown of a stored secret: its last four characters for a key or a token of at
/// least 12 characters, nothing for a password.
pub fn secret_hint(spec: &SecretSpec, value: &str) -> Option<String> {
    let chars: Vec<char> = value.chars().collect();
    (spec.shows_last4 && chars.len() >= 12).then(|| chars[chars.len() - 4..].iter().collect())
}

/// Saved secrets by name ([`SecretSpec::name`]).
pub type Secrets = BTreeMap<String, String>;

/// One field the console must fix, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldProblem {
    pub field: &'static str,
    pub message: String,
}

fn problem(field: &'static str, message: impl Into<String>) -> FieldProblem {
    FieldProblem {
        field,
        message: message.into(),
    }
}

fn trimmed(v: &Option<String>) -> &str {
    v.as_deref().map(str::trim).unwrap_or_default()
}

/// Keep only the active provider's fields, trimmed; empty optional fields become `None`.
pub fn normalize_email(provider: EmailProviderKind, s: &EmailSettings) -> EmailSettings {
    let opt = |v: &Option<String>| Some(trimmed(v).to_string()).filter(|t| !t.is_empty());
    let mut out = EmailSettings {
        from_email: s.from_email.trim().to_string(),
        from_name: opt(&s.from_name),
        ..EmailSettings::default()
    };
    match provider {
        EmailProviderKind::Smtp => {
            out.smtp_host = opt(&s.smtp_host);
            out.smtp_port = s.smtp_port;
            out.smtp_security = Some(s.smtp_security.unwrap_or_default());
            out.smtp_username = opt(&s.smtp_username);
        }
        EmailProviderKind::Webhook => out.webhook_url = opt(&s.webhook_url),
        EmailProviderKind::Resend | EmailProviderKind::Log => {}
    }
    out
}

/// Keep only the active provider's fields, trimmed; empty fields become `None`.
pub fn normalize_sms(provider: SmsProviderKind, s: &SmsSettings) -> SmsSettings {
    let opt = |v: &Option<String>| Some(trimmed(v).to_string()).filter(|t| !t.is_empty());
    let mut out = SmsSettings::default();
    match provider {
        SmsProviderKind::Twilio => {
            out.twilio_account_sid = opt(&s.twilio_account_sid);
            out.twilio_from = opt(&s.twilio_from);
            out.twilio_messaging_service_sid = opt(&s.twilio_messaging_service_sid);
        }
        SmsProviderKind::Webhook => out.webhook_url = opt(&s.webhook_url),
        SmsProviderKind::MessageCentral => {
            out.message_central_customer_id = opt(&s.message_central_customer_id);
            out.message_central_country = opt(&s.message_central_country);
        }
        SmsProviderKind::Log => {}
    }
    out
}

/// Where a provider sends its secret. A saved secret is kept on a save that leaves this unchanged;
/// a new destination needs the secret typed again, so a saved key never goes to an address it was
/// not given for.
pub fn email_destination(provider: EmailProviderKind, s: &EmailSettings) -> String {
    match provider {
        EmailProviderKind::Smtp => format!(
            "smtp:{}:{}:{}",
            trimmed(&s.smtp_host).to_ascii_lowercase(),
            s.smtp_port.map(|p| p.to_string()).unwrap_or_default(),
            trimmed(&s.smtp_username)
        ),
        EmailProviderKind::Webhook => format!("webhook:{}", trimmed(&s.webhook_url)),
        EmailProviderKind::Resend => "resend".to_string(),
        EmailProviderKind::Log => "log".to_string(),
    }
}

/// [`email_destination`] for SMS.
pub fn sms_destination(provider: SmsProviderKind, s: &SmsSettings) -> String {
    match provider {
        SmsProviderKind::Twilio => format!("twilio:{}", trimmed(&s.twilio_account_sid)),
        SmsProviderKind::Webhook => format!("webhook:{}", trimmed(&s.webhook_url)),
        SmsProviderKind::MessageCentral => format!(
            "message_central:{}",
            trimmed(&s.message_central_customer_id)
        ),
        SmsProviderKind::Log => "log".to_string(),
    }
}

/// A webhook URL saved in the console: `https://` (on production; `http://` to a loopback host
/// elsewhere, for a local stand-in), no credentials, no query or fragment (the signing secret
/// authenticates the request; a token in the URL would be shown in the console).
fn check_webhook_url(raw: &str, production: bool) -> Result<(), String> {
    if raw.chars().count() > MAX_URL_CHARS {
        return Err("is too long".to_string());
    }
    check_endpoint_url(raw)?;
    let url = url::Url::parse(raw.trim()).map_err(|_| "is not a valid URL".to_string())?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err(
            "must not carry a query or fragment: the signing secret authenticates each request"
                .to_string(),
        );
    }
    if production && url.scheme() != "https" {
        return Err("must be an https:// URL on a production deployment".to_string());
    }
    Ok(())
}

fn check_secret(spec: &SecretSpec, secrets: &Secrets, out: &mut Vec<FieldProblem>) {
    match secrets.get(spec.name).map(String::as_str) {
        None | Some("") => out.push(problem(spec.name, format!("{} is required", spec.label))),
        Some(v) if v.chars().count() > MAX_SECRET_CHARS => out.push(problem(
            spec.name,
            format!(
                "{} is longer than {MAX_SECRET_CHARS} characters",
                spec.label
            ),
        )),
        Some(v) if v.chars().any(char::is_control) => out.push(problem(
            spec.name,
            format!("{} contains a control character", spec.label),
        )),
        Some(v)
            if spec.name == WEBHOOK_SECRET.name && v.trim().len() < WEBHOOK_SECRET_MIN_BYTES =>
        {
            out.push(problem(
                spec.name,
                format!("The signing secret is at least {WEBHOOK_SECRET_MIN_BYTES} characters"),
            ))
        }
        Some(_) => {}
    }
}

/// A host name or an IP literal, nothing else.
fn is_host_name(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn log_refused(production: bool, out: &mut Vec<FieldProblem>) {
    if production {
        out.push(problem(
            "provider",
            "The log provider writes messages, codes included, to the server log and is refused \
             on a production deployment",
        ));
    }
}

/// What is wrong with an email provider about to be saved (fields already normalized, secrets
/// merged with the kept ones). Empty: it can be saved.
pub fn check_email(
    provider: EmailProviderKind,
    s: &EmailSettings,
    secrets: &Secrets,
    production: bool,
) -> Vec<FieldProblem> {
    let mut out = Vec::new();
    if s.from_email.chars().count() > 254 || !is_plain_address(&s.from_email) {
        out.push(problem("from_email", "Enter a valid sender address"));
    }
    if let Some(name) = &s.from_name {
        if name.chars().count() > 100
            || name
                .chars()
                .any(|c| c.is_control() || matches!(c, '<' | '>' | '"'))
        {
            out.push(problem(
                "from_name",
                "The sender name is at most 100 characters, without <, > or \"",
            ));
        }
    }
    match provider {
        EmailProviderKind::Log => log_refused(production, &mut out),
        EmailProviderKind::Resend => {
            check_secret(&RESEND_API_KEY, secrets, &mut out);
        }
        EmailProviderKind::Webhook => {
            if let Err(e) = check_webhook_url(trimmed(&s.webhook_url), production) {
                out.push(problem("webhook_url", format!("The URL {e}")));
            }
            check_secret(&WEBHOOK_SECRET, secrets, &mut out);
        }
        EmailProviderKind::Smtp => {
            let host = trimmed(&s.smtp_host);
            if !is_host_name(host) {
                out.push(problem("smtp_host", "Enter the SMTP server's host name"));
            } else if s.smtp_security == Some(SmtpSecurity::None) && !is_loopback_name(host) {
                out.push(problem(
                    "smtp_security",
                    "No encryption is allowed only to a mail catcher on this machine; use \
                     STARTTLS or TLS",
                ));
            }
            if s.smtp_port == Some(0) {
                out.push(problem("smtp_port", "The port is 1 to 65535"));
            }
            let username = trimmed(&s.smtp_username);
            if username.chars().count() > 256 || username.chars().any(char::is_control) {
                out.push(problem(
                    "smtp_username",
                    "The user name is at most 256 characters",
                ));
            }
            if !username.is_empty() {
                check_secret(&SMTP_PASSWORD, secrets, &mut out);
            }
        }
    }
    out
}

fn is_sid(raw: &str, prefix: &str) -> bool {
    raw.strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// What is wrong with an SMS provider about to be saved. Empty: it can be saved.
pub fn check_sms(
    provider: SmsProviderKind,
    s: &SmsSettings,
    secrets: &Secrets,
    production: bool,
) -> Vec<FieldProblem> {
    let mut out = Vec::new();
    match provider {
        SmsProviderKind::Log => log_refused(production, &mut out),
        SmsProviderKind::Twilio => {
            if !is_sid(trimmed(&s.twilio_account_sid), "AC") {
                out.push(problem(
                    "twilio_account_sid",
                    "The account SID is AC followed by 32 hexadecimal characters",
                ));
            }
            let from = trimmed(&s.twilio_from);
            let service = trimmed(&s.twilio_messaging_service_sid);
            match (from.is_empty(), service.is_empty()) {
                (true, true) => out.push(problem(
                    "twilio_from",
                    "Enter a sender number or a messaging service SID",
                )),
                (false, false) => out.push(problem(
                    "twilio_messaging_service_sid",
                    "Enter a sender number or a messaging service SID, not both",
                )),
                (false, true) if !is_e164(from) => out.push(problem(
                    "twilio_from",
                    "The sender number is in E.164 form, such as +14155550100",
                )),
                (true, false) if !is_sid(service, "MG") => out.push(problem(
                    "twilio_messaging_service_sid",
                    "The messaging service SID is MG followed by 32 hexadecimal characters",
                )),
                _ => {}
            }
            check_secret(&TWILIO_AUTH_TOKEN, secrets, &mut out);
        }
        SmsProviderKind::Webhook => {
            if let Err(e) = check_webhook_url(trimmed(&s.webhook_url), production) {
                out.push(problem("webhook_url", format!("The URL {e}")));
            }
            check_secret(&WEBHOOK_SECRET, secrets, &mut out);
        }
        SmsProviderKind::MessageCentral => {
            let id = trimmed(&s.message_central_customer_id);
            if id.is_empty()
                || id.len() > 64
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                out.push(problem(
                    "message_central_customer_id",
                    "Enter the Message Central customer id",
                ));
            }
            let cc = trimmed(&s.message_central_country);
            if cc.is_empty()
                || cc.len() > 3
                || !cc.bytes().all(|b| b.is_ascii_digit())
                || cc.starts_with('0')
            {
                out.push(problem(
                    "message_central_country",
                    "The account's country calling code is 1 to 3 digits, such as 44",
                ));
            }
            check_secret(&MESSAGE_CENTRAL_PASSWORD, secrets, &mut out);
        }
    }
    out
}

fn secret(secrets: &Secrets, spec: &SecretSpec) -> String {
    secrets.get(spec.name).cloned().unwrap_or_default()
}

/// The [`EmailConfig`] a saved provider makes. `base` (`[email]` and the environment) gives what
/// the console does not own: the public origin and Resend's API origin. Nothing else of `base`
/// survives, so an environment key never rides along with a saved provider.
pub fn email_config(
    base: &EmailConfig,
    provider: EmailProviderKind,
    s: &EmailSettings,
    secrets: &Secrets,
) -> EmailConfig {
    let mut c = EmailConfig {
        provider: Some(provider),
        from_email: s.from_email.trim().to_string(),
        from_name: s.from_name.clone(),
        base_url: base.base_url.clone(),
        api_base: base.api_base.clone(),
        ..EmailConfig::default()
    };
    match provider {
        EmailProviderKind::Resend => c.api_key = secret(secrets, &RESEND_API_KEY),
        EmailProviderKind::Smtp => {
            c.smtp = SmtpConfig {
                host: trimmed(&s.smtp_host).to_string(),
                port: s.smtp_port,
                security: s.smtp_security.unwrap_or_default(),
                username: trimmed(&s.smtp_username).to_string(),
                password: secret(secrets, &SMTP_PASSWORD),
            }
        }
        EmailProviderKind::Webhook => {
            c.webhook = MessageWebhookConfig {
                url: trimmed(&s.webhook_url).to_string(),
                secret: secret(secrets, &WEBHOOK_SECRET),
            }
        }
        EmailProviderKind::Log => {}
    }
    c
}

/// The [`SmsConfig`] a saved provider makes: on, with this provider. `base` gives the code length
/// and lifetime, the text of a code message and the providers' API origins.
pub fn sms_config(
    base: &SmsConfig,
    provider: SmsProviderKind,
    s: &SmsSettings,
    secrets: &Secrets,
) -> SmsConfig {
    let mut c = SmsConfig {
        enabled: true,
        provider: Some(provider),
        otp_length: base.otp_length,
        otp_expiry_secs: base.otp_expiry_secs,
        message: base.message.clone(),
        allowed_country_codes: base.allowed_country_codes.clone(),
        blocked_prefixes: base.blocked_prefixes.clone(),
        hourly_ceiling: base.hourly_ceiling,
        country_hourly_limits: base.country_hourly_limits.clone(),
        fail_open_when_cache_down: base.fail_open_when_cache_down,
        twilio: TwilioConfig {
            api_base: base.twilio.api_base.clone(),
            ..TwilioConfig::default()
        },
        webhook: MessageWebhookConfig::default(),
        message_central: MessageCentralConfig {
            api_base: base.message_central.api_base.clone(),
            ..MessageCentralConfig::default()
        },
    };
    match provider {
        SmsProviderKind::Twilio => {
            c.twilio.account_sid = trimmed(&s.twilio_account_sid).to_string();
            c.twilio.from = trimmed(&s.twilio_from).to_string();
            c.twilio.messaging_service_sid = trimmed(&s.twilio_messaging_service_sid).to_string();
            c.twilio.auth_token = secret(secrets, &TWILIO_AUTH_TOKEN);
        }
        SmsProviderKind::Webhook => {
            c.webhook = MessageWebhookConfig {
                url: trimmed(&s.webhook_url).to_string(),
                secret: secret(secrets, &WEBHOOK_SECRET),
            }
        }
        SmsProviderKind::MessageCentral => {
            c.message_central.customer_id = trimmed(&s.message_central_customer_id).to_string();
            c.message_central.account_country = trimmed(&s.message_central_country).to_string();
            c.message_central.password = secret(secrets, &MESSAGE_CENTRAL_PASSWORD);
        }
        SmsProviderKind::Log => {}
    }
    c
}

/// The non-secret fields of the environment's email provider, as the console shows them (the
/// webhook URL without its query).
pub fn email_settings_of(c: &EmailConfig) -> EmailSettings {
    let opt = |v: &str| Some(v.trim().to_string()).filter(|t| !t.is_empty());
    let mut s = EmailSettings {
        from_email: c.from_email.trim().to_string(),
        from_name: c.from_name.as_deref().and_then(opt),
        ..EmailSettings::default()
    };
    match c.effective_provider() {
        Some(EmailProviderKind::Smtp) => {
            s.smtp_host = opt(&c.smtp.host);
            s.smtp_port = Some(c.smtp.effective_port());
            s.smtp_security = Some(c.smtp.security);
            s.smtp_username = opt(&c.smtp.username);
        }
        Some(EmailProviderKind::Webhook) => s.webhook_url = opt(&without_query(&c.webhook.url)),
        _ => {}
    }
    s
}

/// The non-secret fields of the environment's SMS provider, as the console shows them.
pub fn sms_settings_of(c: &SmsConfig) -> SmsSettings {
    let opt = |v: &str| Some(v.trim().to_string()).filter(|t| !t.is_empty());
    let mut s = SmsSettings::default();
    match c.provider.filter(|_| c.enabled) {
        Some(SmsProviderKind::Twilio) => {
            s.twilio_account_sid = opt(&c.twilio.account_sid);
            s.twilio_from = opt(&c.twilio.from);
            s.twilio_messaging_service_sid = opt(&c.twilio.messaging_service_sid);
        }
        Some(SmsProviderKind::Webhook) => s.webhook_url = opt(&without_query(&c.webhook.url)),
        Some(SmsProviderKind::MessageCentral) => {
            s.message_central_customer_id = opt(&c.message_central.customer_id);
            s.message_central_country = opt(&c.message_central.account_country);
        }
        _ => {}
    }
    s
}

/// The environment's secrets for a provider: whether each is set (`true`), never the value.
pub fn email_env_secrets(c: &EmailConfig) -> Vec<(&'static str, bool)> {
    match c.effective_provider() {
        Some(EmailProviderKind::Resend) => vec![(RESEND_API_KEY.name, !c.api_key.is_empty())],
        Some(EmailProviderKind::Smtp) => {
            vec![(SMTP_PASSWORD.name, !c.smtp.password.is_empty())]
        }
        Some(EmailProviderKind::Webhook) => {
            vec![(WEBHOOK_SECRET.name, !c.webhook.secret.is_empty())]
        }
        _ => Vec::new(),
    }
}

/// [`email_env_secrets`] for SMS.
pub fn sms_env_secrets(c: &SmsConfig) -> Vec<(&'static str, bool)> {
    match c.provider.filter(|_| c.enabled) {
        Some(SmsProviderKind::Twilio) => {
            vec![(TWILIO_AUTH_TOKEN.name, !c.twilio.auth_token.is_empty())]
        }
        Some(SmsProviderKind::Webhook) => {
            vec![(WEBHOOK_SECRET.name, !c.webhook.secret.is_empty())]
        }
        Some(SmsProviderKind::MessageCentral) => vec![(
            MESSAGE_CENTRAL_PASSWORD.name,
            !c.message_central.password.is_empty(),
        )],
        _ => Vec::new(),
    }
}

/// A URL without its query and fragment (a token may ride in them). Not a URL: empty.
fn without_query(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(mut url) => {
            url.set_query(None);
            url.set_fragment(None);
            url.to_string()
        }
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &str)]) -> Secrets {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const SID: &str = "AC0123456789abcdef0123456789abcdef";
    const MG: &str = "MG0123456789abcdef0123456789abcdef";

    #[test]
    fn every_kind_is_listed_once_and_every_sent_template_has_a_kind() {
        let mut seen = std::collections::HashSet::new();
        for k in MESSAGE_KINDS {
            assert!(seen.insert(k.id), "{} twice", k.id);
            assert!(!k.description.is_empty());
        }
        use crate::EmailTemplate as T;
        let templates = [
            T::Verification {
                user_name: None,
                verification_url: String::new(),
                expires_in_hours: 1,
            },
            T::PasswordReset {
                user_name: None,
                reset_url: String::new(),
                expires_in_hours: 1,
            },
            T::LoginNotification {
                user_name: None,
                ip_address: String::new(),
                user_agent: String::new(),
                timestamp: String::new(),
                location: None,
            },
            T::PasswordChanged {
                user_name: None,
                timestamp: String::new(),
            },
            T::TwoFactorEnabled {
                user_name: None,
                method: String::new(),
            },
            T::TwoFactorDisabled { user_name: None },
            T::Welcome { user_name: None },
            T::EmailChange {
                old_email: String::new(),
                verify_url: String::new(),
            },
            T::OrganizationInvitation {
                org_name: String::new(),
                inviter_name: String::new(),
                accept_url: String::new(),
                expires_in_hours: 1,
            },
            T::UserInvitation {
                user_name: None,
                set_password_url: String::new(),
                expires_in_days: 1,
            },
            T::EmailOtp {
                user_name: None,
                otp_code: String::new(),
                expires_in_minutes: 1,
            },
            T::AccountLinkCode {
                user_name: None,
                otp_code: String::new(),
                expires_in_minutes: 1,
            },
            T::SetupLinkCode {
                otp_code: String::new(),
                expires_in_minutes: 1,
            },
            T::SetupLinkInvite {
                org_name: String::new(),
                link_url: String::new(),
                expires_on: String::new(),
                allows: Vec::new(),
            },
            T::SecurityNotice {
                user_name: None,
                headline: String::new(),
                detail: String::new(),
            },
            T::SsoChangeRequested {
                user_name: None,
                org_name: String::new(),
                changes: Vec::new(),
            },
            T::SsoCertificateExpiring {
                user_name: None,
                org_name: String::new(),
                expires_on: String::new(),
                days_left: None,
                kind: crate::email::CertificateKind::Idp,
            },
            T::MagicLink {
                user_name: None,
                link: String::new(),
                expires_in_minutes: 1,
            },
            T::MagicLinkSignUp {
                link: String::new(),
                expires_in_minutes: 1,
            },
            T::AccountDeletionCode {
                user_name: None,
                code: String::new(),
                expires_in_minutes: 1,
            },
            T::ErasureNotice {
                user_name: None,
                scheduled_for: String::new(),
                cancel_hint: String::new(),
            },
        ];
        for t in &templates {
            assert!(
                MESSAGE_KINDS
                    .iter()
                    .any(|k| k.id == t.kind() && k.channel == Channel::Email),
                "{} is not listed",
                t.kind()
            );
        }
        assert!(MESSAGE_KINDS.iter().any(|k| k.channel == Channel::Sms));
    }

    #[test]
    fn a_saved_resend_provider_keeps_the_origins_and_nothing_else_of_the_environment() {
        let base = EmailConfig {
            provider: Some(EmailProviderKind::Smtp),
            api_key: "re_from_env".into(),
            base_url: "https://id.example.com".into(),
            api_base: "http://127.0.0.1:9999".into(),
            smtp: SmtpConfig {
                host: "smtp.env.example".into(),
                password: "env-password".into(),
                ..SmtpConfig::default()
            },
            ..EmailConfig::default()
        };
        let s = normalize_email(
            EmailProviderKind::Resend,
            &EmailSettings {
                from_email: " id@example.com ".into(),
                smtp_host: Some("ignored".into()),
                ..EmailSettings::default()
            },
        );
        assert_eq!(s.smtp_host, None, "only the provider's own fields are kept");
        let keys = secrets(&[("api_key", "re_saved_0123456789")]);
        assert!(check_email(EmailProviderKind::Resend, &s, &keys, true).is_empty());
        let c = email_config(&base, EmailProviderKind::Resend, &s, &keys);
        assert_eq!(c.effective_provider(), Some(EmailProviderKind::Resend));
        assert_eq!(c.api_key, "re_saved_0123456789");
        assert_eq!(c.from_email, "id@example.com");
        assert_eq!(c.base_url, "https://id.example.com");
        assert_eq!(c.api_base, "http://127.0.0.1:9999");
        assert!(c.smtp.host.is_empty() && c.smtp.password.is_empty());
        assert!(c.problems(true).is_empty(), "{:?}", c.problems(true));
    }

    #[test]
    fn email_fields_are_checked_by_provider() {
        let none = Secrets::new();
        let bad = EmailSettings {
            from_email: "not an address".into(),
            from_name: Some("Evil <x>".into()),
            ..EmailSettings::default()
        };
        let fields: Vec<_> = check_email(EmailProviderKind::Resend, &bad, &none, false)
            .into_iter()
            .map(|p| p.field)
            .collect();
        assert_eq!(fields, ["from_email", "from_name", "api_key"]);

        let ok_from = |s: EmailSettings| EmailSettings {
            from_email: "id@example.com".into(),
            ..s
        };
        // Log: refused on production only.
        let log = ok_from(EmailSettings::default());
        assert!(check_email(EmailProviderKind::Log, &log, &none, false).is_empty());
        assert_eq!(
            check_email(EmailProviderKind::Log, &log, &none, true)[0].field,
            "provider"
        );
        // Webhook: https (http only to loopback, never on production), no query, a long secret.
        let hook = |url: &str| {
            ok_from(EmailSettings {
                webhook_url: Some(url.into()),
                ..EmailSettings::default()
            })
        };
        let secret = secrets(&[("webhook_secret", &"s".repeat(32))]);
        assert!(check_email(
            EmailProviderKind::Webhook,
            &hook("https://mail.example.com/in"),
            &secret,
            true
        )
        .is_empty());
        assert!(check_email(
            EmailProviderKind::Webhook,
            &hook("http://127.0.0.1:8025/in"),
            &secret,
            false
        )
        .is_empty());
        for (url, production) in [
            ("http://127.0.0.1:8025/in", true),
            ("http://mail.example.com/in", false),
            ("https://mail.example.com/in?token=x", false),
            ("https://user:pw@mail.example.com/in", false),
            ("ftp://mail.example.com", false),
        ] {
            let p = check_email(EmailProviderKind::Webhook, &hook(url), &secret, production);
            assert_eq!(p.len(), 1, "{url}: {p:?}");
            assert_eq!(p[0].field, "webhook_url");
        }
        let short = secrets(&[("webhook_secret", "short")]);
        assert_eq!(
            check_email(
                EmailProviderKind::Webhook,
                &hook("https://m.example.com"),
                &short,
                false
            )[0]
            .field,
            "webhook_secret"
        );
        // SMTP: a host, a port above zero, no plaintext off loopback, a password with a user.
        let smtp = |host: &str, port: Option<u16>, security, user: Option<&str>| {
            normalize_email(
                EmailProviderKind::Smtp,
                &ok_from(EmailSettings {
                    smtp_host: Some(host.into()),
                    smtp_port: port,
                    smtp_security: Some(security),
                    smtp_username: user.map(str::to_string),
                    ..EmailSettings::default()
                }),
            )
        };
        assert!(check_email(
            EmailProviderKind::Smtp,
            &smtp("smtp.example.com", Some(587), SmtpSecurity::Starttls, None),
            &none,
            true
        )
        .is_empty());
        let fields = |s: &EmailSettings, k: &Secrets| -> Vec<&'static str> {
            check_email(EmailProviderKind::Smtp, s, k, false)
                .into_iter()
                .map(|p| p.field)
                .collect()
        };
        assert_eq!(
            fields(&smtp("bad host!", None, SmtpSecurity::Tls, None), &none),
            ["smtp_host"]
        );
        assert_eq!(
            fields(
                &smtp("smtp.example.com", Some(0), SmtpSecurity::Tls, None),
                &none
            ),
            ["smtp_port"]
        );
        assert_eq!(
            fields(
                &smtp("smtp.example.com", None, SmtpSecurity::None, None),
                &none
            ),
            ["smtp_security"]
        );
        assert!(fields(
            &smtp("127.0.0.1", Some(1025), SmtpSecurity::None, None),
            &none
        )
        .is_empty());
        assert_eq!(
            fields(
                &smtp("smtp.example.com", None, SmtpSecurity::Tls, Some("me")),
                &none
            ),
            ["smtp_password"]
        );
        assert!(fields(
            &smtp("smtp.example.com", None, SmtpSecurity::Tls, Some("me")),
            &secrets(&[("smtp_password", "pw with spaces")])
        )
        .is_empty());
    }

    #[test]
    fn sms_fields_are_checked_by_provider() {
        let token = secrets(&[("twilio_auth_token", "0123456789abcdef0123456789abcdef")]);
        let twilio = |from: Option<&str>, service: Option<&str>| SmsSettings {
            twilio_account_sid: Some(SID.into()),
            twilio_from: from.map(str::to_string),
            twilio_messaging_service_sid: service.map(str::to_string),
            ..SmsSettings::default()
        };
        let fields = |s: &SmsSettings, k: &Secrets, p: SmsProviderKind| -> Vec<&'static str> {
            check_sms(p, s, k, true)
                .into_iter()
                .map(|p| p.field)
                .collect()
        };
        assert!(fields(
            &twilio(Some("+14155550100"), None),
            &token,
            SmsProviderKind::Twilio
        )
        .is_empty());
        assert!(fields(&twilio(None, Some(MG)), &token, SmsProviderKind::Twilio).is_empty());
        assert_eq!(
            fields(&twilio(None, None), &token, SmsProviderKind::Twilio),
            ["twilio_from"]
        );
        assert_eq!(
            fields(
                &twilio(Some("+14155550100"), Some(MG)),
                &token,
                SmsProviderKind::Twilio
            ),
            ["twilio_messaging_service_sid"]
        );
        assert_eq!(
            fields(
                &twilio(Some("4155550100"), None),
                &token,
                SmsProviderKind::Twilio
            ),
            ["twilio_from"]
        );
        assert_eq!(
            fields(
                &twilio(Some("+14155550100"), None),
                &Secrets::new(),
                SmsProviderKind::Twilio
            ),
            ["twilio_auth_token"]
        );
        let mut bad_sid = twilio(Some("+14155550100"), None);
        bad_sid.twilio_account_sid = Some("AC123".into());
        assert_eq!(
            fields(&bad_sid, &token, SmsProviderKind::Twilio),
            ["twilio_account_sid"]
        );

        let mc = SmsSettings {
            message_central_customer_id: Some("C-1234".into()),
            message_central_country: Some("044".into()),
            ..SmsSettings::default()
        };
        assert_eq!(
            fields(
                &mc,
                &secrets(&[("message_central_password", "pw")]),
                SmsProviderKind::MessageCentral
            ),
            ["message_central_country"]
        );
        assert_eq!(
            fields(
                &SmsSettings::default(),
                &Secrets::new(),
                SmsProviderKind::Log
            ),
            ["provider"]
        );
        assert!(check_sms(
            SmsProviderKind::Log,
            &SmsSettings::default(),
            &Secrets::new(),
            false
        )
        .is_empty());
    }

    #[test]
    fn a_saved_sms_provider_is_on_and_keeps_the_code_settings() {
        let base = SmsConfig {
            enabled: false,
            otp_length: 8,
            message: "{code} for {product}".into(),
            ..SmsConfig::default()
        };
        let s = normalize_sms(
            SmsProviderKind::Twilio,
            &SmsSettings {
                twilio_account_sid: Some(SID.into()),
                twilio_from: Some(" +14155550100 ".into()),
                webhook_url: Some("https://ignored.example".into()),
                ..SmsSettings::default()
            },
        );
        assert_eq!(s.webhook_url, None);
        let c = sms_config(
            &base,
            SmsProviderKind::Twilio,
            &s,
            &secrets(&[("twilio_auth_token", "tok_0123456789abcdef")]),
        );
        assert!(c.enabled);
        assert_eq!(c.otp_length, 8);
        assert_eq!(c.message, "{code} for {product}");
        assert_eq!(c.twilio.from, "+14155550100");
        assert_eq!(c.twilio.auth_token, "tok_0123456789abcdef");
        assert!(c.problems(true).is_empty(), "{:?}", c.problems(true));
    }

    #[test]
    fn hints_show_the_end_of_a_key_and_nothing_of_a_password() {
        assert_eq!(
            secret_hint(&RESEND_API_KEY, "re_0123456789abcd").as_deref(),
            Some("abcd")
        );
        assert_eq!(secret_hint(&RESEND_API_KEY, "short"), None);
        assert_eq!(secret_hint(&SMTP_PASSWORD, "a-long-password-123"), None);
    }

    #[test]
    fn a_new_destination_changes_the_fingerprint() {
        let a = EmailSettings {
            smtp_host: Some("smtp.a.example".into()),
            ..EmailSettings::default()
        };
        let b = EmailSettings {
            smtp_host: Some("smtp.b.example".into()),
            ..EmailSettings::default()
        };
        assert_ne!(
            email_destination(EmailProviderKind::Smtp, &a),
            email_destination(EmailProviderKind::Smtp, &b)
        );
        assert_eq!(
            email_destination(EmailProviderKind::Resend, &a),
            email_destination(EmailProviderKind::Resend, &b)
        );
        let env = EmailConfig {
            provider: Some(EmailProviderKind::Webhook),
            webhook: MessageWebhookConfig {
                url: "https://hook.example.com/mail?token=secret".into(),
                secret: "x".repeat(32),
            },
            ..EmailConfig::default()
        };
        assert_eq!(
            email_settings_of(&env).webhook_url.as_deref(),
            Some("https://hook.example.com/mail")
        );
        assert_eq!(email_env_secrets(&env), vec![("webhook_secret", true)]);
    }
}
