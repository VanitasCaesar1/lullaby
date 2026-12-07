use lullaby_common::{Error, Result};
use totp_rs::{Algorithm, Builder, Secret, Totp};

/// Length of one TOTP time step, in seconds.
const PERIOD_SECS: u64 = 30;

/// TOTP 2FA Service (Google Authenticator compatible)
pub struct TotpService;

impl TotpService {
    /// Generate a new TOTP secret for a user
    pub fn generate_secret() -> Result<String> {
        Ok(Secret::generate().to_base32())
    }

    /// Generate a QR code URL for authenticator apps
    pub fn generate_qr_uri(secret: &str, email: &str, issuer: &str) -> Result<String> {
        let totp = Self::create_totp(secret, email, issuer)?;
        totp.to_url()
            .map_err(|e| Error::Validation(format!("Failed to build otpauth URL: {}", e)))
    }

    /// Verify a TOTP code
    pub fn verify(secret: &str, code: &str, email: &str, issuer: &str) -> Result<bool> {
        let totp = Self::create_totp(secret, email, issuer)?;
        Ok(totp.check_current(code).is_some())
    }

    /// The time step (Unix time / 30) whose code is `code`, among the steps `verify` accepts:
    /// the current one and one either side. `None` when it matches none.
    ///
    /// totp-rs checks codes but does not stop a code being used twice; RFC 6238 section 5.2
    /// leaves that to the verifier. Callers store the returned step and accept only later ones
    /// (as django-otp does with `last_t`). The comparison is totp-rs's own constant-time `check`.
    pub fn matching_step(
        secret: &str,
        code: &str,
        email: &str,
        issuer: &str,
    ) -> Result<Option<u64>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Internal(format!("Clock before 1970: {}", e)))?
            .as_secs();
        Self::matching_step_at(secret, code, email, issuer, now)
    }

    /// [`TotpService::matching_step`] at Unix time `now`.
    pub fn matching_step_at(
        secret: &str,
        code: &str,
        email: &str,
        issuer: &str,
        now: u64,
    ) -> Result<Option<u64>> {
        // Skew 0, so each `check` tests exactly one step.
        let totp = Self::build(secret, email, issuer, 0)?;
        let current = now / PERIOD_SECS;
        Ok([current.saturating_sub(1), current, current + 1]
            .into_iter()
            .find(|step| totp.check(code, step * PERIOD_SECS).is_some()))
    }

    /// Generate current TOTP code (for testing)
    pub fn generate_current(secret: &str, email: &str, issuer: &str) -> Result<String> {
        let totp = Self::create_totp(secret, email, issuer)?;
        Ok(totp.generate_current().to_string())
    }

    fn create_totp(secret: &str, email: &str, issuer: &str) -> Result<Totp> {
        // Skew 1: one period before and after the current one.
        Self::build(secret, email, issuer, 1)
    }

    fn build(secret: &str, email: &str, issuer: &str, skew: u8) -> Result<Totp> {
        let secret = Secret::try_from_base32(secret)
            .map_err(|e| Error::Validation(format!("Invalid secret: {}", e)))?;

        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(u16::from(skew))
            .with_step_duration(PERIOD_SECS)
            .with_secret(secret)
            .with_issuer(Some(issuer))
            .with_account_name(email)
            .build()
            .map_err(|e| Error::Validation(format!("Failed to create TOTP: {}", e)))
    }
}

/// Generate backup codes (one-time use recovery codes)
pub fn generate_backup_codes(count: usize) -> Vec<String> {
    use rand::rngs::OsRng;
    use rand::Rng;

    (0..count)
        .map(|_| {
            // Generate 8-character alphanumeric codes in format XXXX-XXXX
            let part1: String = (0..4)
                .map(|_| {
                    let idx = OsRng.gen_range(0..36);
                    if idx < 10 {
                        (b'0' + idx) as char
                    } else {
                        (b'A' + idx - 10) as char
                    }
                })
                .collect();
            let part2: String = (0..4)
                .map(|_| {
                    let idx = OsRng.gen_range(0..36);
                    if idx < 10 {
                        (b'0' + idx) as char
                    } else {
                        (b'A' + idx - 10) as char
                    }
                })
                .collect();
            format!("{}-{}", part1, part2)
        })
        .collect()
}

/// Longest backup code (in bytes) we will check; bounds the work one request can cost.
const MAX_BACKUP_CODE_BYTES: usize = 64;

/// The text a backup code is hashed from: upper case, dashes removed.
fn normalize_backup_code(code: &str) -> String {
    code.to_uppercase().replace('-', "")
}

/// The pre-salt storage format: unsalted SHA-256 hex of the normalised code (64 hex digits).
///
/// Kept only to recognise rows written before backup codes were salted, and for tests that need
/// such a row. New codes are never written this way; see [`hash_backup_codes`].
pub fn legacy_hash_backup_code(code: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(normalize_backup_code(code).as_bytes());
    hex_encode(&hasher.finalize())
}

fn is_legacy_backup_hash(stored: &str) -> bool {
    stored.len() == 64 && stored.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Hash one code set for storage: Argon2id (m=19,456 KiB, t=2, p=1, the OWASP minimum, as for
/// passwords) with ONE random salt shared by every code of the set. Each entry is a PHC string
/// (`$argon2id$...$salt$hash`), so the format says what it is and carries its own salt and cost.
/// One salt per set, not per code, means a sign-in attempt costs one Argon2 run however many
/// codes are left. CPU-intensive; async callers use [`hash_backup_codes_async`].
pub fn hash_backup_codes(codes: &[String]) -> Result<Vec<String>> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    let hasher = crate::password::hasher()?;
    let salt = SaltString::generate(&mut OsRng);
    codes
        .iter()
        .map(|code| {
            hasher
                .hash_password(normalize_backup_code(code).as_bytes(), &salt)
                .map(|h| h.to_string())
                .map_err(|e| Error::Internal(format!("Failed to hash backup code: {}", e)))
        })
        .collect()
}

/// [`hash_backup_codes`] on the blocking pool, behind the global Argon2 semaphore.
pub async fn hash_backup_codes_async(codes: Vec<String>) -> Result<Vec<String>> {
    crate::password::run_hashing(move || hash_backup_codes(&codes)).await?
}

/// Verify a backup code against stored hashes, returning the index of the match.
///
/// A set is written with one salt, so the entered code is hashed ONCE, with the salt and cost of
/// the first Argon2 entry, and compared with every stored entry; entries in the legacy unsalted
/// format are compared by SHA-256 (cheap). Comparisons are constant-time and run over all entries
/// so the index that matched does not leak. CPU-intensive; async callers use
/// [`verify_backup_code_async`].
pub fn verify_backup_code(code: &str, hashed_codes: &[String]) -> Option<usize> {
    verify_backup_code_with(code, hashed_codes, derive_argon2)
}

/// Hash `normalized` with the salt and cost written in `stored` (a PHC string).
fn derive_argon2(normalized: &str, stored: &str) -> Option<String> {
    use argon2::password_hash::PasswordHasher;
    use argon2::Argon2;
    let parsed = crate::password::parse_stored(stored).ok()?;
    let salt = parsed.salt?;
    Argon2::default()
        .hash_password_customized(
            normalized.as_bytes(),
            Some(parsed.algorithm),
            parsed.version,
            argon2::Params::try_from(&parsed).ok()?,
            salt,
        )
        .ok()
        .map(|h| h.to_string())
}

/// [`verify_backup_code`] with the Argon2 step injected so a test can count its runs.
fn verify_backup_code_with(
    code: &str,
    hashed_codes: &[String],
    derive: impl FnOnce(&str, &str) -> Option<String>,
) -> Option<usize> {
    use subtle::ConstantTimeEq;
    if code.len() > MAX_BACKUP_CODE_BYTES {
        return None;
    }
    let legacy = legacy_hash_backup_code(code);
    let argon = hashed_codes
        .iter()
        .find(|h| !is_legacy_backup_hash(h))
        .and_then(|template| derive(&normalize_backup_code(code), template));

    let mut found_index: Option<usize> = None;
    for (i, h) in hashed_codes.iter().enumerate() {
        let candidate = if is_legacy_backup_hash(h) {
            Some(legacy.as_str())
        } else {
            argon.as_deref()
        };
        if let Some(candidate) = candidate {
            if candidate.len() == h.len() && bool::from(candidate.as_bytes().ct_eq(h.as_bytes())) {
                found_index = Some(i);
            }
        }
    }
    found_index
}

/// [`verify_backup_code`] on the blocking pool, behind the global Argon2 semaphore.
pub async fn verify_backup_code_async(
    code: &str,
    hashed_codes: &[String],
) -> Result<Option<usize>> {
    if code.len() > MAX_BACKUP_CODE_BYTES {
        return Ok(None);
    }
    let (code, hashed) = (code.to_string(), hashed_codes.to_vec());
    crate::password::run_hashing(move || verify_backup_code(&code, &hashed)).await
}

fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_totp_flow() {
        let secret = TotpService::generate_secret().unwrap();
        let uri = TotpService::generate_qr_uri(&secret, "test@example.com", "Lullaby").unwrap();
        assert!(uri.starts_with("otpauth://totp/"));

        // Generate and verify current code
        let code = TotpService::generate_current(&secret, "test@example.com", "Lullaby").unwrap();
        assert!(TotpService::verify(&secret, &code, "test@example.com", "Lullaby").unwrap());
    }

    #[test]
    fn known_answers_pin_codes_secrets_and_url() {
        // RFC 6238 Appendix B secret "12345678901234567890", SHA-1, 6 digits.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let totp = TotpService::build(secret, "a@example.com", "Lullaby", 0).unwrap();
        assert_eq!(totp.generate(59).to_string(), "287082");
        assert_eq!(totp.generate(1_111_111_109).to_string(), "081804");
        assert_eq!(
            TotpService::generate_qr_uri(secret, "a@example.com", "Lullaby").unwrap(),
            "otpauth://totp/Lullaby:a%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Lullaby"
        );
        // Generated secrets: 160 bits, unpadded upper-case base32 (32 characters).
        let generated = TotpService::generate_secret().unwrap();
        assert_eq!(generated.len(), 32);
        assert!(generated
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7')));
    }

    #[test]
    fn matching_step_names_the_step_of_the_code() {
        let secret = TotpService::generate_secret().unwrap();
        let step = 58_000_000_u64;
        let code = TotpService::build(&secret, "a@example.com", "Lullaby", 0)
            .unwrap()
            .generate(step * PERIOD_SECS)
            .to_string();
        let at = |now: u64| {
            TotpService::matching_step_at(&secret, &code, "a@example.com", "Lullaby", now).unwrap()
        };
        // Accepted in its own step and one step either side, always naming its own step.
        assert_eq!(at(step * PERIOD_SECS + 5), Some(step));
        assert_eq!(at((step + 1) * PERIOD_SECS), Some(step));
        assert_eq!(at((step - 1) * PERIOD_SECS + 29), Some(step));
        // Two steps away it is refused, as `verify` refuses it.
        assert_eq!(at((step + 2) * PERIOD_SECS), None);
        assert_eq!(at((step - 2) * PERIOD_SECS), None);
    }

    #[test]
    fn test_backup_codes() {
        let codes = generate_backup_codes(10);
        assert_eq!(codes.len(), 10);

        let hashed = hash_backup_codes(&codes).unwrap();

        // Verify first code
        let idx = verify_backup_code(&codes[0], &hashed);
        assert_eq!(idx, Some(0));

        // Invalid code
        let idx = verify_backup_code("XXXX-XXXX", &hashed);
        assert_eq!(idx, None);
    }

    const PHC_PREFIX: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

    /// The salt of a PHC entry (the fourth `$` field).
    fn salt_of(entry: &str) -> &str {
        entry.split('$').nth(4).unwrap()
    }

    #[test]
    fn new_hashes_are_salted_per_set() {
        let codes = vec!["ABCD-1234".to_string(), "WXYZ-9876".to_string()];
        let a = hash_backup_codes(&codes).unwrap();
        let b = hash_backup_codes(&codes).unwrap();
        for entry in a.iter().chain(&b) {
            assert!(entry.starts_with(PHC_PREFIX), "{entry}");
        }
        // One salt for the whole set, a fresh one for the next set, so the same codes of two
        // users never store the same hash.
        assert_eq!(salt_of(&a[0]), salt_of(&a[1]));
        assert_ne!(salt_of(&a[0]), salt_of(&b[0]));
        assert_ne!(a[0], b[0]);
        // Not the legacy unsalted SHA-256.
        assert_ne!(a[0], legacy_hash_backup_code(&codes[0]));
        assert!(!is_legacy_backup_hash(&a[0]));
        // The legacy hash is 64 hex digits of an unsalted SHA-256.
        assert!(is_legacy_backup_hash(&legacy_hash_backup_code(&codes[0])));
    }

    #[test]
    fn salted_codes_verify_and_wrong_codes_fail() {
        let codes = generate_backup_codes(3);
        let hashed = hash_backup_codes(&codes).unwrap();
        for (i, code) in codes.iter().enumerate() {
            assert_eq!(verify_backup_code(code, &hashed), Some(i));
        }
        assert_eq!(
            verify_backup_code(&codes[1].to_lowercase(), &hashed),
            Some(1)
        );
        assert_eq!(verify_backup_code("QQQQ-QQQQ", &hashed), None);
        assert_eq!(verify_backup_code(&"A".repeat(100), &hashed), None);
    }

    #[test]
    fn legacy_unsalted_rows_still_verify() {
        let hashed = vec![
            legacy_hash_backup_code("AAAA-1111"),
            legacy_hash_backup_code("BBBB-2222"),
        ];
        assert_eq!(verify_backup_code("BBBB-2222", &hashed), Some(1));
        assert_eq!(verify_backup_code("CCCC-3333", &hashed), None);
    }

    #[test]
    fn verifying_runs_argon2_once_however_many_codes_are_left() {
        let codes = generate_backup_codes(10);
        let hashed = hash_backup_codes(&codes).unwrap();
        for stored in [&hashed[..], &hashed[..1]] {
            for code in [codes[0].as_str(), "QQQQ-QQQQ"] {
                let mut runs = 0;
                verify_backup_code_with(code, stored, |normalized, template| {
                    runs += 1;
                    derive_argon2(normalized, template)
                });
                assert_eq!(runs, 1, "{} codes left", stored.len());
            }
        }
        // A legacy-only set costs no Argon2 run.
        let legacy = vec![legacy_hash_backup_code("AAAA-1111")];
        let mut runs = 0;
        verify_backup_code_with("AAAA-1111", &legacy, |_, _| {
            runs += 1;
            None
        });
        assert_eq!(runs, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn async_variants_agree() {
        let codes = generate_backup_codes(2);
        let hashed = hash_backup_codes_async(codes.clone()).await.unwrap();
        assert_eq!(
            verify_backup_code_async(&codes[1], &hashed).await.unwrap(),
            Some(1)
        );
        assert_eq!(
            verify_backup_code_async("QQQQ-QQQQ", &hashed)
                .await
                .unwrap(),
            None
        );
    }

    // --- Property-based tests ---

    proptest! {
        /// Random strings should never pass as valid TOTP codes.
        #[test]
        fn random_string_never_passes_totp(code in "[a-zA-Z0-9]{1,20}") {
            let secret = TotpService::generate_secret().unwrap();
            let result = TotpService::verify(&secret, &code, "test@example.com", "Lullaby");
            // Either returns Ok(false) or Err — never Ok(true) for random input
            // (astronomically unlikely to match the current 6-digit window)
            if let Ok(true) = result {
                // If it somehow matched, it must be exactly 6 digits
                prop_assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()));
            }
        }

        /// The legacy (pre-salt) hash is deterministic. New hashes are salted and are not: see
        /// `new_hashes_are_salted_per_set`.
        #[test]
        fn legacy_backup_code_hash_deterministic(code in "[A-Z0-9]{4}-[A-Z0-9]{4}") {
            let h1 = legacy_hash_backup_code(&code);
            let h2 = legacy_hash_backup_code(&code);
            prop_assert_eq!(h1, h2);
        }

        /// Backup code verification is case-insensitive and dash-insensitive (checked on the
        /// legacy format, which is cheap; the normalisation is shared with the Argon2 format).
        #[test]
        fn backup_code_case_insensitive(code in "[A-Z0-9]{4}-[A-Z0-9]{4}") {
            let hashed = vec![legacy_hash_backup_code(&code)];
            // Lowercase version should also verify
            let lower = code.to_lowercase();
            prop_assert!(verify_backup_code(&lower, &hashed).is_some());
            // Without dash should also verify
            let no_dash = code.replace('-', "");
            prop_assert!(verify_backup_code(&no_dash, &hashed).is_some());
        }

        /// Wrong backup codes must never verify against any stored hash.
        #[test]
        fn wrong_backup_code_rejected(
            real in "[A-Z0-9]{4}-[A-Z0-9]{4}",
            fake in "[A-Z0-9]{4}-[A-Z0-9]{4}",
        ) {
            prop_assume!(real.to_uppercase().replace('-', "") != fake.to_uppercase().replace('-', ""));
            let hashed = vec![legacy_hash_backup_code(&real)];
            prop_assert!(verify_backup_code(&fake, &hashed).is_none());
        }

        /// Generated backup codes are all unique.
        #[test]
        fn backup_codes_unique(count in 5usize..20) {
            let codes = generate_backup_codes(count);
            let mut seen = std::collections::HashSet::new();
            for code in &codes {
                prop_assert!(seen.insert(code.clone()), "Duplicate backup code: {}", code);
            }
        }

        /// Backup codes match the expected format XXXX-XXXX.
        #[test]
        fn backup_code_format(_seed in 0u64..1000) {
            let codes = generate_backup_codes(1);
            let code = &codes[0];
            prop_assert_eq!(code.len(), 9); // 4 + 1 + 4
            prop_assert_eq!(&code[4..5], "-");
            prop_assert!(code[..4].chars().all(|c| c.is_ascii_alphanumeric()));
            prop_assert!(code[5..].chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }
}
