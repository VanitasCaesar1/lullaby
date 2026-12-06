//! Abuse protection: the thresholds and the one pure decision (`site/content/docs/operations/protection.mdx`).
//!
//! No crypto, no I/O, no clock: counters come in as numbers and a [`Decision`] comes out, so the
//! rules a security reviewer cares about (a correct credential is never refused; a code verify
//! never reads a level; a caller that cannot show a widget is never challenged) are unit tests.
//! The thresholds are first guesses with no traffic behind them; change them here, in one
//! place, and every trip is written to the audit log so the false-positive rate can be measured.

/// The span every per-IP, per-account, per-device and identify signal counts over (S1, S2, S3, S4,
/// S6): the last hour. The distinct signals count it exactly; the plain counters keep one-hour
/// windows and read them through [`sliding`].
pub const WINDOW_SECS: u64 = 3600;
/// Members a distinct set may hold; past it a flood adds nothing, so a key cannot grow unbounded.
pub const SET_CAP: u64 = 50;

/// S1 soft: distinct accounts failing from one IP key, with more failures than successes.
pub const S1_SOFT_DISTINCT: u64 = 5;
/// S1 hard: distinct accounts, and failures at least [`HARD_RATIO`] times the successes.
pub const S1_HARD_DISTINCT: u64 = 15;
/// S3 soft: as S1, per device key.
pub const S3_SOFT_DISTINCT: u64 = 4;
/// S3 hard.
pub const S3_HARD_DISTINCT: u64 = 10;
/// A crowd behind one NAT is mostly successes: hard needs failures to be at least this many times
/// the successes. 40 staff with a few typos is not stuffing; a spray is 99 % failures.
pub const HARD_RATIO: u64 = 9;
/// S2 soft: distinct IP keys failing against one account. S2 has no hard level.
pub const S2_SOFT_DISTINCT: u64 = 4;
/// S4 soft: wrong OTP codes for one account. S4 has no hard level.
pub const S4_SOFT_FAILURES: u64 = 10;
/// S6 soft: distinct identifiers asked about from one IP key. S6 has no hard level.
pub const S6_SOFT_DISTINCT: u64 = 30;

/// S5 bucket length.
pub const S5_BUCKET_SECS: u64 = 300;
/// S5 never alerts below this many events in a bucket.
pub const S5_FLOOR: u64 = 100;
/// S5 and S7 alert above this multiple of the median of the previous buckets.
pub const SPIKE_MULTIPLE: u64 = 5;
/// S7 (SMS budget) never alerts below this many sends in an hour.
pub const SMS_ALERT_FLOOR: u64 = 500;
/// S7 hard ceiling per hour: the default of `[sms] hourly_ceiling` (Q6: a first guess; operators
/// replace it with about three times the real hourly peak). Past it a send is refused.
pub const SMS_HARD_CEILING: u64 = 2000;

/// How long a tripped request waits before the credential is checked.
pub const DELAY_MS: u64 = 1500;
/// Requests that may wait at once; past it the delay is skipped, never the request refused.
pub const MAX_DELAYED: usize = 256;

/// How strongly a signal says "this is an attack".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Level {
    #[default]
    None,
    Soft,
    Hard,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Soft => "soft",
            Level::Hard => "hard",
        }
    }
}

/// The signals that read or can trip a request (S5 and S7 only alert operators).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    IpSpread,
    AccountSpread,
    DeviceSpread,
    OtpGuessing,
    IdentifySpread,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::IpSpread => "s1_ip_spread",
            Signal::AccountSpread => "s2_account_spread",
            Signal::DeviceSpread => "s3_device_spread",
            Signal::OtpGuessing => "s4_otp_guessing",
            Signal::IdentifySpread => "s6_identify_spread",
        }
    }
}

/// What kind of route is asking (the table "Which routes read and which only record").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// `/login`, `/login/phone`, `/login/ldap`: reads S1 and S3.
    Password,
    /// `/login/mfa`, `/login/mfa/passkey/finish`: reads S3, as a delay only.
    SecondFactor,
    /// OTP, magic-link, reset and recovery verifies: reads nothing, never delayed or refused.
    CodeVerify,
    /// Message sends (`/otp/send`, reset and recovery sends, ...): reads S4.
    MessageSend,
    /// `/identify`, `/recovery/initiate`: reads S6.
    RiskGatedStart,
    /// `/login/passkey/start`, `/register`: reads nothing.
    Other,
}

impl Surface {
    /// The name written to the audit log.
    pub fn as_str(self) -> &'static str {
        match self {
            Surface::Password => "password",
            Surface::SecondFactor => "second_factor",
            Surface::CodeVerify => "code_verify",
            Surface::MessageSend => "message_send",
            Surface::RiskGatedStart => "risk_gated_start",
            Surface::Other => "other",
        }
    }
}

/// The level of each signal read for one request. `None` for a signal that was not read or that
/// has no key (an unattributed address builds no IP key, a client with no fingerprint no device).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Levels {
    pub ip: Level,
    pub account: Level,
    pub device: Level,
    pub otp: Level,
    pub identify: Level,
}

/// What the caller can do about a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// The provider is on, its key is set and the caller is not a native exempt client, so it can
    /// show the widget. Everyone else can only be delayed.
    pub widget_capable: bool,
}

/// What a request gets, decided before the credential is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    /// Wait [`DELAY_MS`], then proceed as normal.
    Delay,
    /// Ask for a captcha token (only ever for a widget-capable caller on a start route).
    Challenge,
    /// Wait, check the credential; a correct one proceeds, a failing one is answered 429.
    RefuseIfFailing,
}

impl Decision {
    /// Whether the request waits before the credential check.
    pub fn delays(self) -> bool {
        matches!(self, Decision::Delay | Decision::RefuseIfFailing)
    }

    /// Whether the request is refused with 429. Only a *failing* credential at the hard level
    /// is; a correct one never is.
    pub fn refuses(self, credential_correct: bool) -> bool {
        self == Decision::RefuseIfFailing && !credential_correct
    }
}

/// S1 or S3: distinct accounts failing from one key, against the failures and successes counted
/// for it. Hard needs the ratio; soft needs more failures than successes.
pub fn spread_level(
    distinct: u64,
    failures: u64,
    successes: u64,
    soft_at: u64,
    hard_at: u64,
) -> Level {
    if distinct >= hard_at && u128::from(failures) >= u128::from(HARD_RATIO) * u128::from(successes)
    {
        Level::Hard
    } else if distinct >= soft_at && failures > successes {
        Level::Soft
    } else {
        Level::None
    }
}

/// S1 level for an IP key.
pub fn ip_level(distinct: u64, failures: u64, successes: u64) -> Level {
    spread_level(
        distinct,
        failures,
        successes,
        S1_SOFT_DISTINCT,
        S1_HARD_DISTINCT,
    )
}

/// S3 level for a device key.
pub fn device_level(distinct: u64, failures: u64, successes: u64) -> Level {
    spread_level(
        distinct,
        failures,
        successes,
        S3_SOFT_DISTINCT,
        S3_HARD_DISTINCT,
    )
}

/// S2 level: distinct IP keys failing against one account. Never hard.
pub fn account_level(distinct_ips: u64) -> Level {
    soft_at(distinct_ips, S2_SOFT_DISTINCT)
}

/// S4 level: wrong OTP codes for one account. Never hard.
pub fn otp_level(wrong_codes: u64) -> Level {
    soft_at(wrong_codes, S4_SOFT_FAILURES)
}

/// S6 level: distinct identifiers asked about from one IP key. Never hard.
pub fn identify_level(distinct_identifiers: u64) -> Level {
    soft_at(distinct_identifiers, S6_SOFT_DISTINCT)
}

/// A plain counter over the last hour, from its current window (`current`, `elapsed_secs` into it)
/// and the one before (`previous`): the previous window counts in proportion to how much of it is
/// still inside the last hour, rounded up, so the top of the hour never loses a count. Never below
/// `current`. `elapsed_secs` past the window counts as its end.
pub fn sliding(current: u64, previous: u64, elapsed_secs: u64) -> u64 {
    let left = u128::from(WINDOW_SECS - elapsed_secs.min(WINDOW_SECS));
    let window = u128::from(WINDOW_SECS);
    let carried = (u128::from(previous) * left).div_ceil(window);
    current.saturating_add(u64::try_from(carried).unwrap_or(u64::MAX))
}

/// The median of `buckets` (the mean of the middle pair for an even count); 0 for none.
pub fn median(buckets: &[u64]) -> u64 {
    if buckets.is_empty() {
        return 0;
    }
    let mut sorted = buckets.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        // Halve before adding so two huge buckets cannot overflow.
        sorted[mid - 1] / 2 + sorted[mid] / 2 + (sorted[mid - 1] % 2 + sorted[mid] % 2) / 2
    }
}

/// The count above which S5 (events per 5-minute bucket) raises the operator alert: the larger of
/// [`S5_FLOOR`] and [`SPIKE_MULTIPLE`] times the median of the previous hour's buckets.
pub fn spike_threshold(previous_buckets: &[u64]) -> u64 {
    S5_FLOOR.max(SPIKE_MULTIPLE.saturating_mul(median(previous_buckets)))
}

/// The count above which S7 (SMS sends per hour) raises the operator alert: the larger of
/// [`SMS_ALERT_FLOOR`] and [`SPIKE_MULTIPLE`] times the median of the previous day's hourly buckets.
pub fn sms_alert_threshold(previous_hourly_buckets: &[u64]) -> u64 {
    SMS_ALERT_FLOOR.max(SPIKE_MULTIPLE.saturating_mul(median(previous_hourly_buckets)))
}

fn soft_at(count: u64, soft_at: u64) -> Level {
    if count >= soft_at {
        Level::Soft
    } else {
        Level::None
    }
}

/// A soft level on a start route: the widget for a caller that can show one, a delay for anyone
/// else (a native exempt client, a provider that is off). Never a refusal.
fn challenge_or_delay(level: Level, caller: Caller) -> Decision {
    match level {
        Level::None => Decision::Allow,
        Level::Soft | Level::Hard if caller.widget_capable => Decision::Challenge,
        Level::Soft | Level::Hard => Decision::Delay,
    }
}

/// Decide what a request gets from the levels read for it ("What a level does").
pub fn decide(surface: Surface, levels: Levels, caller: Caller) -> Decision {
    match surface {
        Surface::Password => match levels.ip.max(levels.device) {
            Level::None => Decision::Allow,
            Level::Soft => Decision::Delay,
            Level::Hard => Decision::RefuseIfFailing,
        },
        // S3 only, and only a delay: the second factor is proven by a code the caller holds.
        Surface::SecondFactor => match levels.device {
            Level::None => Decision::Allow,
            Level::Soft | Level::Hard => Decision::Delay,
        },
        Surface::MessageSend => challenge_or_delay(levels.otp, caller),
        Surface::RiskGatedStart => challenge_or_delay(levels.identify, caller),
        // A verify has no token field to carry a captcha and a correct code must never wait on
        // a signal; S2 has no effect on the request at all.
        Surface::CodeVerify | Surface::Other => Decision::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDGET: Caller = Caller {
        widget_capable: true,
    };
    const NO_WIDGET: Caller = Caller {
        widget_capable: false,
    };

    #[test]
    fn sliding_counts_the_previous_window_by_what_is_left_of_it() {
        // At the top of the hour the previous window is all inside the last hour.
        assert_eq!(sliding(0, 4, 0), 4);
        assert_eq!(sliding(2, 2, 1), 4);
        // Half way through, half of it, rounded up.
        assert_eq!(sliding(1, 10, WINDOW_SECS / 2), 6);
        assert_eq!(sliding(0, 3, WINDOW_SECS / 2), 2);
        // Any part of an event left counts as one until the window ends.
        assert_eq!(sliding(0, 1, WINDOW_SECS - 1), 1);
        assert_eq!(sliding(5, 0, 1800), 5);
        // At (or past) the end of the window, only the current one.
        assert_eq!(sliding(3, 9, WINDOW_SECS), 3);
        assert_eq!(sliding(3, 9, 10 * WINDOW_SECS), 3);
        // No overflow.
        assert_eq!(sliding(u64::MAX, u64::MAX, 0), u64::MAX);
        assert_eq!(sliding(0, u64::MAX, 0), u64::MAX);
    }

    fn only(f: impl FnOnce(&mut Levels)) -> Levels {
        let mut l = Levels::default();
        f(&mut l);
        l
    }

    #[test]
    fn s1_level_table() {
        // Below five distinct accounts: nothing, however bad the ratio.
        assert_eq!(ip_level(4, 400, 0), Level::None);
        // Five distinct and more failures than successes: soft.
        assert_eq!(ip_level(5, 6, 5), Level::Soft);
        assert_eq!(ip_level(14, 100, 0), Level::Soft);
        // Five distinct but successes keep up: nothing.
        assert_eq!(ip_level(5, 5, 5), Level::None);
        assert_eq!(ip_level(5, 3, 40), Level::None);
        // Fifteen distinct and failures at nine times the successes: hard.
        assert_eq!(ip_level(15, 9, 1), Level::Hard);
        assert_eq!(ip_level(15, 100, 0), Level::Hard);
        assert_eq!(ip_level(50, 90, 10), Level::Hard);
    }

    #[test]
    fn hard_needs_the_ratio_not_only_the_spread() {
        // 15 distinct accounts from an office NAT, mostly successes: never hard, not even soft.
        assert_eq!(ip_level(15, 8, 400), Level::None);
        // Failures lead but not nine to one: soft, not hard.
        assert_eq!(ip_level(15, 8, 1), Level::Soft);
        assert_eq!(ip_level(15, 80, 10), Level::Soft);
        // Exactly nine to one is hard.
        assert_eq!(ip_level(15, 90, 10), Level::Hard);
        assert_eq!(ip_level(15, 89, 10), Level::Soft);
        // Huge counts do not overflow the ratio.
        assert_eq!(ip_level(15, u64::MAX, u64::MAX), Level::None);
        assert_eq!(ip_level(15, u64::MAX, 1), Level::Hard);
    }

    #[test]
    fn s3_level_table() {
        assert_eq!(device_level(3, 50, 0), Level::None);
        assert_eq!(device_level(4, 5, 4), Level::Soft);
        assert_eq!(device_level(9, 100, 0), Level::Soft);
        assert_eq!(device_level(10, 90, 10), Level::Hard);
        assert_eq!(device_level(10, 89, 10), Level::Soft);
        assert_eq!(device_level(10, 5, 50), Level::None);
    }

    #[test]
    fn s2_s4_s6_have_no_hard_level() {
        assert_eq!(account_level(3), Level::None);
        assert_eq!(account_level(4), Level::Soft);
        assert_eq!(account_level(u64::MAX), Level::Soft);
        assert_eq!(otp_level(9), Level::None);
        assert_eq!(otp_level(10), Level::Soft);
        assert_eq!(otp_level(u64::MAX), Level::Soft);
        assert_eq!(identify_level(29), Level::None);
        assert_eq!(identify_level(30), Level::Soft);
        assert_eq!(identify_level(u64::MAX), Level::Soft);
    }

    #[test]
    fn median_and_spike_thresholds() {
        assert_eq!(median(&[]), 0);
        assert_eq!(median(&[7]), 7);
        assert_eq!(median(&[9, 1, 5]), 5);
        assert_eq!(median(&[4, 2, 8, 6]), 5);
        // The floor wins when traffic is quiet; five times the median when it is not.
        assert_eq!(spike_threshold(&[]), 100);
        assert_eq!(spike_threshold(&[3, 4, 5]), 100);
        assert_eq!(spike_threshold(&[40, 50, 60]), 250);
        assert_eq!(sms_alert_threshold(&[]), 500);
        assert_eq!(sms_alert_threshold(&[10; 24]), 500);
        assert_eq!(sms_alert_threshold(&[200; 24]), 1000);
        assert_eq!(spike_threshold(&[u64::MAX; 3]), u64::MAX);
    }

    #[test]
    fn password_surface_follows_the_worse_of_s1_and_s3() {
        let d = |ip, device| {
            decide(
                Surface::Password,
                Levels {
                    ip,
                    device,
                    ..Levels::default()
                },
                WIDGET,
            )
        };
        assert_eq!(d(Level::None, Level::None), Decision::Allow);
        assert_eq!(d(Level::Soft, Level::None), Decision::Delay);
        assert_eq!(d(Level::None, Level::Soft), Decision::Delay);
        assert_eq!(d(Level::Hard, Level::None), Decision::RefuseIfFailing);
        assert_eq!(d(Level::None, Level::Hard), Decision::RefuseIfFailing);
        assert_eq!(d(Level::Soft, Level::Hard), Decision::RefuseIfFailing);
    }

    #[test]
    fn a_correct_credential_is_never_refused() {
        for surface in [
            Surface::Password,
            Surface::SecondFactor,
            Surface::CodeVerify,
            Surface::MessageSend,
            Surface::RiskGatedStart,
            Surface::Other,
        ] {
            for level in [Level::None, Level::Soft, Level::Hard] {
                for caller in [WIDGET, NO_WIDGET] {
                    let all = Levels {
                        ip: level,
                        account: level,
                        device: level,
                        otp: level,
                        identify: level,
                    };
                    let decision = decide(surface, all, caller);
                    assert!(
                        !decision.refuses(true),
                        "{surface:?} {level:?} refused a correct credential"
                    );
                }
            }
        }
        // And a failing one is refused only at hard on the password surface.
        assert!(Decision::RefuseIfFailing.refuses(false));
        assert!(!Decision::Delay.refuses(false));
        assert!(!Decision::Allow.refuses(false));
        assert!(!Decision::Challenge.refuses(false));
    }

    #[test]
    fn only_the_password_surface_at_hard_can_refuse_at_all() {
        for surface in [
            Surface::SecondFactor,
            Surface::CodeVerify,
            Surface::MessageSend,
            Surface::RiskGatedStart,
            Surface::Other,
        ] {
            let worst = Levels {
                ip: Level::Hard,
                account: Level::Hard,
                device: Level::Hard,
                otp: Level::Hard,
                identify: Level::Hard,
            };
            for caller in [WIDGET, NO_WIDGET] {
                assert_ne!(
                    decide(surface, worst, caller),
                    Decision::RefuseIfFailing,
                    "{surface:?}"
                );
            }
        }
    }

    #[test]
    fn s2_s4_and_s5_never_refuse_a_password_request() {
        let l = only(|l| {
            l.account = Level::Hard;
            l.otp = Level::Hard;
        });
        assert_eq!(decide(Surface::Password, l, WIDGET), Decision::Allow);
        assert_eq!(decide(Surface::SecondFactor, l, WIDGET), Decision::Allow);
        assert_eq!(decide(Surface::CodeVerify, l, WIDGET), Decision::Allow);
    }

    #[test]
    fn second_factor_is_a_delay_only_from_s3() {
        let ip_only = only(|l| l.ip = Level::Hard);
        assert_eq!(
            decide(Surface::SecondFactor, ip_only, WIDGET),
            Decision::Allow
        );
        for level in [Level::Soft, Level::Hard] {
            let dev = only(|l| l.device = level);
            assert_eq!(decide(Surface::SecondFactor, dev, WIDGET), Decision::Delay);
        }
    }

    #[test]
    fn code_verify_reads_no_level_at_all() {
        let worst = Levels {
            ip: Level::Hard,
            account: Level::Hard,
            device: Level::Hard,
            otp: Level::Hard,
            identify: Level::Hard,
        };
        assert_eq!(decide(Surface::CodeVerify, worst, WIDGET), Decision::Allow);
        assert_eq!(decide(Surface::Other, worst, WIDGET), Decision::Allow);
    }

    #[test]
    fn s4_soft_challenges_a_widget_caller_and_delays_anyone_else() {
        let l = only(|l| l.otp = Level::Soft);
        assert_eq!(decide(Surface::MessageSend, l, WIDGET), Decision::Challenge);
        assert_eq!(decide(Surface::MessageSend, l, NO_WIDGET), Decision::Delay);
        // S4 reads only sends: another signal does not touch a send.
        let ip = only(|l| l.ip = Level::Hard);
        assert_eq!(decide(Surface::MessageSend, ip, WIDGET), Decision::Allow);
    }

    #[test]
    fn s6_soft_challenges_a_widget_caller_delays_anyone_else_and_never_429s() {
        let l = only(|l| l.identify = Level::Soft);
        assert_eq!(
            decide(Surface::RiskGatedStart, l, WIDGET),
            Decision::Challenge
        );
        assert_eq!(
            decide(Surface::RiskGatedStart, l, NO_WIDGET),
            Decision::Delay
        );
        let hard = only(|l| l.identify = Level::Hard);
        let d = decide(Surface::RiskGatedStart, hard, WIDGET);
        assert!(!d.refuses(false) && !d.refuses(true));
        let none = Levels::default();
        assert_eq!(
            decide(Surface::RiskGatedStart, none, WIDGET),
            Decision::Allow
        );
    }

    #[test]
    fn a_caller_that_cannot_show_a_widget_is_never_challenged() {
        for surface in [
            Surface::Password,
            Surface::SecondFactor,
            Surface::CodeVerify,
            Surface::MessageSend,
            Surface::RiskGatedStart,
            Surface::Other,
        ] {
            for level in [Level::None, Level::Soft, Level::Hard] {
                let all = Levels {
                    ip: level,
                    account: level,
                    device: level,
                    otp: level,
                    identify: level,
                };
                assert_ne!(
                    decide(surface, all, NO_WIDGET),
                    Decision::Challenge,
                    "{surface:?} {level:?}"
                );
            }
        }
    }

    #[test]
    fn a_challenge_only_ever_comes_from_the_two_start_surfaces() {
        for surface in [
            Surface::Password,
            Surface::SecondFactor,
            Surface::CodeVerify,
        ] {
            let all = Levels {
                ip: Level::Hard,
                account: Level::Hard,
                device: Level::Hard,
                otp: Level::Hard,
                identify: Level::Hard,
            };
            assert_ne!(decide(surface, all, WIDGET), Decision::Challenge);
        }
    }

    #[test]
    fn delaying_decisions_say_so() {
        assert!(Decision::Delay.delays());
        assert!(Decision::RefuseIfFailing.delays());
        assert!(!Decision::Allow.delays());
        assert!(!Decision::Challenge.delays());
    }

    #[test]
    fn names_are_stable_audit_strings() {
        assert_eq!(Level::Soft.as_str(), "soft");
        assert_eq!(Signal::IpSpread.as_str(), "s1_ip_spread");
        assert_eq!(Signal::IdentifySpread.as_str(), "s6_identify_spread");
    }
}
