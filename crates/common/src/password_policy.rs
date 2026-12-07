use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::LazyLock;

/// What to do with a password that appears in a known data breach
/// (Have I Been Pwned range API, k-anonymity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BreachCheckMode {
    /// Reject the password with a validation error.
    #[default]
    Enforce,
    /// Accept the password; the response carries `warnings: ["password_breached"]`.
    Warn,
    /// Do not check (no outbound request).
    Off,
}

impl BreachCheckMode {
    /// Parse `enforce`, `warn` or `off` (case-insensitive, surrounding spaces ignored).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "enforce" => Some(Self::Enforce),
            "warn" => Some(Self::Warn),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

fn default_reject_breached() -> bool {
    true
}

/// Password policy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// Minimum password length
    pub min_length: usize,
    /// Maximum password length
    pub max_length: usize,
    /// Require at least one uppercase letter
    pub require_uppercase: bool,
    /// Require at least one lowercase letter
    pub require_lowercase: bool,
    /// Require at least one digit
    pub require_digit: bool,
    /// Require at least one special character
    pub require_special: bool,
    /// Number of previous passwords to remember (0 = disabled)
    pub password_history_count: usize,
    /// Password expiry in days (0 = never expires)
    pub max_age_days: u32,
    /// Warn user N days before password expires (0 = no warning)
    pub expiry_warning_days: u32,
    /// Check new passwords against known breaches. `false` is the same as mode `off`.
    #[serde(default = "default_reject_breached")]
    pub reject_breached: bool,
    /// `enforce` rejects a breached password, `warn` accepts it and warns, `off` skips the check.
    #[serde(default)]
    pub breach_check_mode: BreachCheckMode,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 8,
            max_length: 128,
            require_uppercase: true,
            require_lowercase: true,
            require_digit: true,
            require_special: false,
            password_history_count: 5,
            max_age_days: 0, // NIST 800-63B recommends no forced rotation
            expiry_warning_days: 14,
            reject_breached: true,
            breach_check_mode: BreachCheckMode::Enforce,
        }
    }
}

impl PasswordPolicy {
    /// Validate a password against the policy. Returns Ok(()) or a list of violations.
    pub fn validate(&self, password: &str) -> Result<(), Vec<String>> {
        let mut violations = Vec::new();

        if password.len() < self.min_length {
            violations.push(format!(
                "Password must be at least {} characters",
                self.min_length
            ));
        }

        if password.len() > self.max_length {
            violations.push(format!(
                "Password must be at most {} characters",
                self.max_length
            ));
        }

        if self.require_uppercase && !password.chars().any(|c| c.is_uppercase()) {
            violations.push("Password must contain at least one uppercase letter".to_string());
        }

        if self.require_lowercase && !password.chars().any(|c| c.is_lowercase()) {
            violations.push("Password must contain at least one lowercase letter".to_string());
        }

        if self.require_digit && !password.chars().any(|c| c.is_ascii_digit()) {
            violations.push("Password must contain at least one digit".to_string());
        }

        if self.require_special
            && !password
                .chars()
                .any(|c| !c.is_alphanumeric() && !c.is_whitespace())
        {
            violations.push("Password must contain at least one special character".to_string());
        }

        // L1 (ASVS 6.2.4): check against the 3,000 most common passwords
        if is_common_password(password) {
            violations.push(
                "This password is too common. Please choose a more unique password.".to_string(),
            );
        }

        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations)
        }
    }

    /// Check if a password has expired based on the last change date
    pub fn is_expired(&self, last_changed: DateTime<Utc>) -> bool {
        if self.max_age_days == 0 {
            return false;
        }
        let age = Utc::now().signed_duration_since(last_changed);
        age.num_days() > self.max_age_days as i64
    }

    /// Check if the password is about to expire (within warning window)
    pub fn is_expiring_soon(&self, last_changed: DateTime<Utc>) -> bool {
        if self.max_age_days == 0 || self.expiry_warning_days == 0 {
            return false;
        }
        let age = Utc::now().signed_duration_since(last_changed);
        let days_remaining = self.max_age_days as i64 - age.num_days();
        days_remaining > 0 && days_remaining <= self.expiry_warning_days as i64
    }
}

/// Tracks password history for a user to prevent reuse
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordHistory {
    pub user_id: uuid::Uuid,
    /// Previous password hashes (most recent first)
    pub previous_hashes: Vec<PasswordHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    pub hash: String,
    pub changed_at: DateTime<Utc>,
}

impl PasswordHistory {
    pub fn new(user_id: uuid::Uuid) -> Self {
        Self {
            user_id,
            previous_hashes: Vec::new(),
        }
    }

    /// Record a password change. Trims history to `max_count` entries.
    pub fn record(&mut self, hash: String, max_count: usize) {
        self.previous_hashes.insert(
            0,
            PasswordHistoryEntry {
                hash,
                changed_at: Utc::now(),
            },
        );
        self.previous_hashes.truncate(max_count);
    }

    /// Get the list of previous hashes for comparison
    pub fn hashes(&self) -> Vec<&str> {
        self.previous_hashes
            .iter()
            .map(|e| e.hash.as_str())
            .collect()
    }
}

/// Entries that were refused before the data file existed; kept so nothing refused becomes allowed.
const BUILT_IN_COMMON_PASSWORDS: &[&str] = &[
    "password",
    "123456",
    "12345678",
    "qwerty",
    "abc123",
    "monkey",
    "1234567",
    "letmein",
    "trustno1",
    "dragon",
    "baseball",
    "iloveyou",
    "master",
    "sunshine",
    "ashley",
    "michael",
    "shadow",
    "123123",
    "654321",
    "superman",
    "qazwsx",
    "password1",
    "password123",
    "welcome",
    "hello",
    "charlie",
    "donald",
    "admin",
    "qwerty123",
    "1q2w3e4r",
    "123456789",
    "1234567890",
    "000000",
    "111111",
    "121212",
    "123321",
    "666666",
    "696969",
    "football",
    "access",
    "flower",
    "hottie",
    "loveme",
    "pepper",
    "robert",
    "starwars",
    "whatever",
    "zaq1zaq1",
    "princess",
    "passw0rd",
    "p@ssw0rd",
    "p@ssword",
    "pass1234",
];

/// The 3,000 most common passwords (SecLists `10k-most-common.txt`, first 3,000 lines), one per line.
/// Provenance and licence: `data/README.md` and `THIRD_PARTY_LICENSES.md`.
const COMMON_PASSWORDS_DATA: &str = include_str!("data/common-passwords.txt");

/// The data file merged with the built-in entries, lowercased, built once at first use.
fn common_passwords() -> &'static HashSet<String> {
    static SET: LazyLock<HashSet<String>> = LazyLock::new(|| {
        COMMON_PASSWORDS_DATA
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .chain(BUILT_IN_COMMON_PASSWORDS.iter().copied())
            .map(str::to_lowercase)
            .collect()
    });
    &SET
}

/// Number of distinct entries in the common-password set.
#[cfg(test)]
fn common_password_count() -> usize {
    common_passwords().len()
}

/// ASVS 6.2.4: is the password in the common-password set? The password is lowercased
/// (`str::to_lowercase`, Unicode-aware) and looked up whole; there is no trimming or other change.
/// A check is one hash lookup; the set is built on first use. The Have I Been Pwned range check is
/// separate and covers more, but it fails open on a timeout, so this list does not depend on it.
fn is_common_password(password: &str) -> bool {
    common_passwords().contains(&password.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_default_policy_accepts_strong_password() {
        let policy = PasswordPolicy::default();
        assert!(policy.validate("MyStr0ngPass").is_ok());
    }

    #[test]
    fn test_rejects_short_password() {
        let policy = PasswordPolicy::default();
        let result = policy.validate("Ab1");
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_no_uppercase() {
        let policy = PasswordPolicy::default();
        let result = policy.validate("mystr0ngpass");
        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_no_digit() {
        let policy = PasswordPolicy::default();
        let result = policy.validate("MyStrongPass");
        assert!(result.is_err());
    }

    #[test]
    fn test_special_char_required() {
        let policy = PasswordPolicy {
            require_special: true,
            ..Default::default()
        };
        assert!(policy.validate("MyStr0ngPass").is_err());
        assert!(policy.validate("MyStr0ng!Pass").is_ok());
    }

    #[test]
    fn test_password_history() {
        let mut history = PasswordHistory::new(uuid::Uuid::new_v4());
        history.record("hash1".to_string(), 3);
        history.record("hash2".to_string(), 3);
        history.record("hash3".to_string(), 3);
        history.record("hash4".to_string(), 3);
        // Only 3 kept
        assert_eq!(history.hashes().len(), 3);
        assert_eq!(history.hashes()[0], "hash4");
    }

    #[test]
    fn breach_fields_default_when_absent_from_stored_json() {
        let old = serde_json::json!({"min_length":8,"max_length":128,"require_uppercase":true,
            "require_lowercase":true,"require_digit":true,"require_special":false,
            "password_history_count":5,"max_age_days":0,"expiry_warning_days":14});
        let p: PasswordPolicy = serde_json::from_value(old).unwrap();
        assert!(p.reject_breached);
        assert_eq!(p.breach_check_mode, BreachCheckMode::Enforce);
    }

    #[test]
    fn breach_mode_parses_and_serializes_lowercase() {
        assert_eq!(
            BreachCheckMode::parse(" Warn "),
            Some(BreachCheckMode::Warn)
        );
        assert_eq!(BreachCheckMode::parse("OFF"), Some(BreachCheckMode::Off));
        assert_eq!(BreachCheckMode::parse("nope"), None);
        assert_eq!(
            serde_json::to_value(BreachCheckMode::Enforce).unwrap(),
            serde_json::json!("enforce")
        );
    }

    // ASVS 6.2.4: the 3,000 most common passwords, from `data/common-passwords.txt`.

    #[test]
    fn refuses_entries_deep_in_the_common_password_list() {
        // Lines 500, 1500 and 2900 of the data file; none is in the built-in list.
        for pw in ["buffalo", "chandler", "focus"] {
            assert!(is_common_password(pw), "{pw} should be common");
        }
        let policy = PasswordPolicy {
            require_uppercase: false,
            require_digit: false,
            ..Default::default()
        };
        // Entries at or above the default minimum length of 8 reach the common check.
        for pw in ["chandler", "mercedes", "thunder1"] {
            if pw.len() >= policy.min_length {
                let r = policy.validate(pw).expect_err(pw);
                assert!(r.iter().any(|v| v.contains("too common")), "{pw}: {r:?}");
            }
        }
    }

    #[test]
    fn common_password_check_ignores_case() {
        for pw in ["Chandler", "CHANDLER", "BuFfAlO"] {
            assert!(is_common_password(pw), "{pw} should be common");
        }
    }

    #[test]
    fn common_password_set_holds_at_least_3000_distinct_entries() {
        assert!(
            common_password_count() >= 3000,
            "{}",
            common_password_count()
        );
    }

    #[test]
    fn strong_random_password_is_not_common() {
        assert!(!is_common_password("k7#Vq9-Lm2xRt4Zp"));
        assert!(PasswordPolicy::default().validate("Xv9kQ2mLp7Rt").is_ok());
    }

    #[test]
    fn every_built_in_common_password_is_still_refused() {
        for pw in BUILT_IN_COMMON_PASSWORDS {
            assert!(is_common_password(pw), "{pw} must stay refused");
            assert!(is_common_password(&pw.to_uppercase()), "{pw} upper");
        }
    }

    // --- Adversarial / edge-case tests ---

    #[test]
    fn rejects_common_passwords() {
        let policy = PasswordPolicy {
            require_uppercase: false,
            require_digit: false,
            ..Default::default()
        };
        let common = [
            "password",
            "123456789",
            "qwerty123",
            "letmein",
            "iloveyou",
            "admin",
            "welcome",
        ];
        for pw in common {
            // Pad to meet min_length if needed
            let padded = if pw.len() < 8 {
                format!("{:0>8}", pw)
            } else {
                pw.to_string()
            };
            let _result = policy.validate(&padded);
            // The original password (not padded) should be caught
            if is_common_password(pw) {
                let r = policy.validate(pw);
                // Either too short or common — must be rejected
                assert!(r.is_err(), "Common password '{}' should be rejected", pw);
            }
        }
    }

    #[test]
    fn rejects_common_password_case_insensitive() {
        let policy = PasswordPolicy {
            require_uppercase: false,
            require_digit: false,
            ..Default::default()
        };
        // "PASSWORD" should match "password" in the common list
        let result = policy.validate("PASSWORD");
        assert!(result.is_err());
        let violations = result.unwrap_err();
        assert!(violations.iter().any(|v| v.contains("too common")));
    }

    #[test]
    fn rejects_max_length_exceeded() {
        let policy = PasswordPolicy::default();
        let long_pw = format!("Aa1{}", "x".repeat(200));
        let result = policy.validate(&long_pw);
        assert!(result.is_err());
        let violations = result.unwrap_err();
        assert!(violations.iter().any(|v| v.contains("at most")));
    }

    #[test]
    fn accepts_exactly_max_length() {
        let policy = PasswordPolicy::default();
        // 128 chars with uppercase, lowercase, digit
        let pw = format!("Aa1{}", "x".repeat(125));
        assert!(policy.validate(&pw).is_ok());
    }

    #[test]
    fn accepts_exactly_min_length() {
        let policy = PasswordPolicy::default();
        assert!(policy.validate("Abcdef1x").is_ok()); // exactly 8 chars
    }

    #[test]
    fn rejects_one_below_min_length() {
        let policy = PasswordPolicy::default();
        assert!(policy.validate("Abcde1x").is_err()); // 7 chars
    }

    #[test]
    fn empty_password_rejected() {
        let policy = PasswordPolicy::default();
        let result = policy.validate("");
        assert!(result.is_err());
    }

    #[test]
    fn whitespace_only_rejected() {
        let policy = PasswordPolicy::default();
        let result = policy.validate("        "); // 8 spaces
        assert!(result.is_err()); // no uppercase, no digit
    }

    #[test]
    fn unicode_password_accepted() {
        let policy = PasswordPolicy {
            require_uppercase: false,
            require_special: false,
            ..Default::default()
        };
        // Unicode chars count toward length
        assert!(policy.validate("пароль1x").is_ok()); // 8 chars with digit + lowercase
    }

    #[test]
    fn multiple_violations_reported() {
        let policy = PasswordPolicy {
            require_special: true,
            ..Default::default()
        };
        let result = policy.validate("ab"); // short, no upper, no digit, no special
        assert!(result.is_err());
        let violations = result.unwrap_err();
        assert!(
            violations.len() >= 3,
            "Expected multiple violations, got: {:?}",
            violations
        );
    }

    #[test]
    fn password_expiry_zero_never_expires() {
        let policy = PasswordPolicy {
            max_age_days: 0,
            ..Default::default()
        };
        let old_date = Utc::now() - chrono::Duration::days(9999);
        assert!(!policy.is_expired(old_date));
        assert!(!policy.is_expiring_soon(old_date));
    }

    #[test]
    fn password_expiry_triggers_correctly() {
        let policy = PasswordPolicy {
            max_age_days: 90,
            expiry_warning_days: 14,
            ..Default::default()
        };
        let fresh = Utc::now() - chrono::Duration::days(10);
        assert!(!policy.is_expired(fresh));
        assert!(!policy.is_expiring_soon(fresh));

        let old = Utc::now() - chrono::Duration::days(91);
        assert!(policy.is_expired(old));

        let warning_zone = Utc::now() - chrono::Duration::days(80);
        assert!(!policy.is_expired(warning_zone));
        assert!(policy.is_expiring_soon(warning_zone));
    }

    // --- Property-based tests ---

    proptest! {
        /// Any password meeting all requirements must pass validation.
        #[test]
        fn valid_passwords_accepted(
            upper in "[A-Z]{1,3}",
            lower in "[a-z]{1,3}",
            digit in "[0-9]{1,3}",
            filler in "[a-z]{2,10}",
        ) {
            let password = format!("{}{}{}{}", upper, lower, digit, filler);
            if password.len() >= 8 && password.len() <= 128 && !is_common_password(&password) {
                let policy = PasswordPolicy::default();
                prop_assert!(policy.validate(&password).is_ok(),
                    "Password '{}' should be accepted", password);
            }
        }

        /// Passwords shorter than min_length must always be rejected.
        #[test]
        fn short_passwords_rejected(password in "[a-zA-Z0-9]{1,7}") {
            let policy = PasswordPolicy::default();
            prop_assert!(policy.validate(&password).is_err());
        }

        /// Passwords longer than max_length must always be rejected.
        #[test]
        fn long_passwords_rejected(extra in ".{1,50}") {
            let policy = PasswordPolicy::default();
            let password = format!("Aa1{}{}", "x".repeat(128), extra);
            prop_assert!(policy.validate(&password).is_err());
        }

        /// All-lowercase passwords must be rejected (missing uppercase).
        #[test]
        fn no_uppercase_rejected(password in "[a-z0-9]{8,32}") {
            let policy = PasswordPolicy::default();
            if !is_common_password(&password) {
                prop_assert!(policy.validate(&password).is_err());
            }
        }

        /// All-uppercase passwords must be rejected (missing lowercase).
        #[test]
        fn no_lowercase_rejected(password in "[A-Z0-9]{8,32}") {
            let policy = PasswordPolicy::default();
            if !is_common_password(&password) {
                prop_assert!(policy.validate(&password).is_err());
            }
        }

        /// Passwords with no digits must be rejected.
        #[test]
        fn no_digit_rejected(password in "[a-zA-Z]{8,32}") {
            let policy = PasswordPolicy::default();
            prop_assert!(policy.validate(&password).is_err());
        }
    }
}
