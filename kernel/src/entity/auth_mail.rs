//! 認証メール (E4 auth-mailer) の型・定数・純粋関数。
//!
//! 時刻の判定は呼び出し側が lock の後に DB から読んだ値を渡す。ここは副作用を持たない。
//! 契約の正本は `docs/auth-mail.md`。

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// 認証コードの寿命 (permit 作成から)。環境変数にはしない (Kratos の lifespan と揃える)。
pub const AUTH_MAIL_CODE_TTL: Duration = Duration::seconds(600);
/// 期限のこの時間前を過ぎたら新しい SMTP 試行を始めない (m)。
pub const AUTH_MAIL_START_MARGIN: Duration = Duration::seconds(10);
/// 同じ宛先への許可の最短間隔 (ちょうど 60 秒は許可)。
pub const PERMIT_INTERVAL: Duration = Duration::seconds(60);
/// 時間上限の窓。
pub const PERMIT_HOURLY_WINDOW: Duration = Duration::hours(1);
/// 窓の中で許可できる件数。
pub const PERMIT_HOURLY_LIMIT: usize = 15;
/// 1 通あたりの最大試行回数。
pub const AUTH_MAIL_MAX_ATTEMPTS: i16 = 5;
/// lease の長さ。
pub const AUTH_MAIL_LEASE: Duration = Duration::seconds(30);
/// permit と outbox の保持期間。
pub const AUTH_MAIL_RETENTION: Duration = Duration::hours(24);
/// 受け口・permit の応答期限 (要求受信から)。
pub const AUTH_MAIL_REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
/// 掃除の 1 transaction あたりの上限件数。
pub const AUTH_MAIL_CLEANUP_BATCH: i64 = 1_000;

/// 登録の送信を 1 つの送信元が窓の中で通せる件数。
pub const REGISTRATION_SOURCE_LIMIT: i64 = 20;
/// 送信元の件数を数える窓。
pub const REGISTRATION_SOURCE_WINDOW: Duration = Duration::hours(1);

/// 認証メールの用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMailPurpose {
    Login,
    Reauth,
    Registration,
    EmailChange,
}

impl AuthMailPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Reauth => "reauth",
            Self::Registration => "registration",
            Self::EmailChange => "email_change",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "login" => Some(Self::Login),
            "reauth" => Some(Self::Reauth),
            "registration" => Some(Self::Registration),
            "email_change" => Some(Self::EmailChange),
            _ => None,
        }
    }

    /// courier の template 名と request_url から導く。`registration_code_valid` は registration、
    /// `login_code_valid` は query に `refresh` がちょうど 1 つあって値が `true` なら reauth、
    /// それ以外は login。他の template は `None`。
    pub fn from_courier(template_type: &str, request_url: Option<&str>) -> Option<Self> {
        match template_type {
            "registration_code_valid" => Some(Self::Registration),
            "login_code_valid" => {
                let refresh = request_url
                    .and_then(|raw| url::Url::parse(raw).ok())
                    .map(|url| {
                        let values: Vec<String> = url
                            .query_pairs()
                            .filter(|(key, _)| key == "refresh")
                            .map(|(_, value)| value.into_owned())
                            .collect();
                        values.len() == 1 && values[0] == "true"
                    })
                    .unwrap_or(false);
                Some(if refresh { Self::Reauth } else { Self::Login })
            }
            _ => None,
        }
    }
}

/// permit の識別子 (小文字 hex 32 文字)。生成は application (CSPRNG)。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PermitId(String);

impl PermitId {
    pub fn parse(value: &str) -> Option<Self> {
        (value.len() == 32
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// permit_id はログに出さないので、Debug は値を伏せる。
impl std::fmt::Debug for PermitId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PermitId(..)")
    }
}

/// コードは ASCII 数字 6 桁 (先頭の 0 を含む)。
pub fn is_six_digit_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// n 回目の試行が失敗した後の待ち時間 (n = 1〜4 に対して 5・15・45・135 秒)。
pub fn auth_mail_backoff(attempts: i16) -> Duration {
    match attempts {
        1 => Duration::seconds(5),
        2 => Duration::seconds(15),
        3 => Duration::seconds(45),
        _ => Duration::seconds(135),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendLimit {
    Interval,
    Hourly,
}

impl SendLimit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interval => "interval",
            Self::Hourly => "hourly",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermitDecision {
    Allowed,
    /// 不許可。`release` は解除される時刻 (丸めない)。
    Limited {
        limit: SendLimit,
        release: OffsetDateTime,
    },
}

/// 許可の判定 (純粋関数)。`newest_first` は `created_at > now − 1h` の許可を新しい順に最大
/// `PERMIT_HOURLY_LIMIT` 件。4 用途をまたいで数える。
/// - interval: `now < 最新 + 60 秒` (ちょうど 60 秒は許可)
/// - hourly: 件数が 15 (窓の端 `now − 1h` ちょうどの件は呼び出し側が数えない)
///
/// 両方に当たれば hourly を優先し、解除時刻は遅い方。
pub fn evaluate_permit(newest_first: &[OffsetDateTime], now: OffsetDateTime) -> PermitDecision {
    let interval_release = newest_first
        .first()
        .map(|newest| *newest + PERMIT_INTERVAL)
        .filter(|release| now < *release);
    let hourly_release = (newest_first.len() >= PERMIT_HOURLY_LIMIT)
        .then(|| newest_first[PERMIT_HOURLY_LIMIT - 1] + PERMIT_HOURLY_WINDOW);
    match (interval_release, hourly_release) {
        (None, None) => PermitDecision::Allowed,
        (Some(release), None) => PermitDecision::Limited {
            limit: SendLimit::Interval,
            release,
        },
        (None, Some(release)) => PermitDecision::Limited {
            limit: SendLimit::Hourly,
            release,
        },
        (Some(interval), Some(hourly)) => PermitDecision::Limited {
            limit: SendLimit::Hourly,
            release: interval.max(hourly),
        },
    }
}

/// 秒への切り上げ (最小 1)。分への切り上げは A と M の表示が行う。
pub fn retry_after_secs(release: OffsetDateTime, now: OffsetDateTime) -> i64 {
    let remaining = release - now;
    let mut secs = remaining.whole_seconds();
    if remaining.subsec_nanoseconds() > 0 {
        secs += 1;
    }
    secs.max(1)
}

/// 解除時刻を UTC の RFC 3339 にする (DB の精度まで小数秒を付け、丸めない)。
pub fn format_retry_at(release: OffsetDateTime) -> String {
    release
        .to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxStatus {
    Pending,
    Sending,
    RetryWait,
    Sent,
    Abandoned,
    Suppressed,
    Captured,
    Consumed,
}

impl OutboxStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Sending => "sending",
            Self::RetryWait => "retry_wait",
            Self::Sent => "sent",
            Self::Abandoned => "abandoned",
            Self::Suppressed => "suppressed",
            Self::Captured => "captured",
            Self::Consumed => "consumed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "pending" => Self::Pending,
            "sending" => Self::Sending,
            "retry_wait" => Self::RetryWait,
            "sent" => Self::Sent,
            "abandoned" => Self::Abandoned,
            "suppressed" => Self::Suppressed,
            "captured" => Self::Captured,
            "consumed" => Self::Consumed,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuppressReason {
    UnknownTemplate,
    NoPermitMissing,
    NoPermitUnknown,
    NoPermitMismatch,
    Expired,
}

impl SuppressReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownTemplate => "unknown_template",
            Self::NoPermitMissing => "no_permit_missing",
            Self::NoPermitUnknown => "no_permit_unknown",
            Self::NoPermitMismatch => "no_permit_mismatch",
            Self::Expired => "expired",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbandonReason {
    Expired,
    Attempts,
    Permanent,
}

impl AbandonReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expired => "expired",
            Self::Attempts => "attempts",
            Self::Permanent => "permanent",
        }
    }
}

/// lease を取る行を lock した後の判断 (純粋関数)。`now` は行 lock の後の DB 時刻。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseDecision {
    /// 試行しない。
    Abandon(AbandonReason),
    /// `attempts + 1` 回目を始める。
    Lease { attempt: i16 },
}

pub fn decide_lease(
    status: OutboxStatus,
    attempts: i16,
    code_expires_at: OffsetDateTime,
    now: OffsetDateTime,
) -> LeaseDecision {
    // 結果不明の前の試行が 5 回目だった sending は、これ以上試行しない。
    if status == OutboxStatus::Sending && attempts >= AUTH_MAIL_MAX_ATTEMPTS {
        return LeaseDecision::Abandon(AbandonReason::Attempts);
    }
    if now >= code_expires_at - AUTH_MAIL_START_MARGIN {
        return LeaseDecision::Abandon(AbandonReason::Expired);
    }
    LeaseDecision::Lease {
        attempt: attempts + 1,
    }
}

/// lease を取った試行の `next_attempt_at` (失った lease の取り直しの時刻)。
pub fn lease_next_attempt_at(attempt: i16, lease_until: OffsetDateTime) -> OffsetDateTime {
    if attempt < AUTH_MAIL_MAX_ATTEMPTS {
        lease_until + auth_mail_backoff(attempt)
    } else {
        lease_until
    }
}

/// worker が SMTP 開始を許される残り時間 (`exp − m − T_s`)。0 以下なら始めない。
pub fn start_window(code_expires_at: OffsetDateTime, now: OffsetDateTime) -> Duration {
    code_expires_at - AUTH_MAIL_START_MARGIN - now
}

/// permit を使える時間内か (作成から `AUTH_MAIL_CODE_TTL` ちょうど以後は使えない)。
pub fn permit_is_live(created_at: OffsetDateTime, now: OffsetDateTime) -> bool {
    now < created_at + AUTH_MAIL_CODE_TTL
}

/// captured のコードを返してよいか (期限ちょうど以後は返さない)。
pub fn captured_is_available(now: OffsetDateTime, code_expires_at: OffsetDateTime) -> bool {
    now < code_expires_at
}

/// 利用者がコードを入力する画面の `host[:port]` (C-52 の警告文に入れる値)。値はログに出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthMailSiteHost(String);

impl AuthMailSiteHost {
    /// ASCII の小文字にそろえて検証する。scheme・path・userinfo・空白・非 ASCII は不正。
    /// DNS の label (`[a-z0-9-]`、先頭と末尾は `-` 以外) を `.` でつないだものか `localhost`。
    /// 後ろに `:1`〜`:65535` を付けてもよい。253 文字以内。
    pub fn parse(raw: &str) -> Option<Self> {
        let value = raw.to_ascii_lowercase();
        let (host, port) = match value.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (value.as_str(), None),
        };
        if let Some(port) = port {
            if port.is_empty()
                || port.len() > 5
                || !port.bytes().all(|b| b.is_ascii_digit())
                || !port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
            {
                return None;
            }
        }
        if host.is_empty() || host.len() > 253 || !host.is_ascii() {
            return None;
        }
        if host != "localhost" && !host.contains('.') {
            return None;
        }
        let labels_ok = host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
        labels_ok.then_some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AuthMailSiteHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthMailSiteHost(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn base() -> OffsetDateTime {
        time::Date::from_calendar_date(2026, time::Month::December, 24)
            .unwrap()
            .with_hms(12, 0, 0)
            .unwrap()
            .assume_utc()
    }

    fn t(seconds: i64) -> OffsetDateTime {
        base() + Duration::seconds(seconds)
    }

    #[test]
    fn auth_mail_interval_boundary() {
        let now = t(0);
        assert_eq!(
            evaluate_permit(&[now - Duration::seconds(59)], now),
            PermitDecision::Limited {
                limit: SendLimit::Interval,
                release: now + Duration::seconds(1)
            }
        );
        assert_eq!(
            evaluate_permit(&[now - Duration::seconds(60)], now),
            PermitDecision::Allowed
        );
        assert_eq!(
            evaluate_permit(&[now - Duration::seconds(61)], now),
            PermitDecision::Allowed
        );
        assert_eq!(evaluate_permit(&[], now), PermitDecision::Allowed);
    }

    fn spaced(count: usize, newest_age: i64, step: i64) -> Vec<OffsetDateTime> {
        (0..count)
            .map(|i| t(0) - Duration::seconds(newest_age + step * i as i64))
            .collect()
    }

    #[test]
    fn auth_mail_hourly_boundary() {
        let now = t(0);
        assert_eq!(
            evaluate_permit(&spaced(14, 100, 100), now),
            PermitDecision::Allowed
        );
        let fifteen = spaced(15, 100, 100);
        assert_eq!(
            evaluate_permit(&fifteen, now),
            PermitDecision::Limited {
                limit: SendLimit::Hourly,
                release: fifteen[14] + Duration::hours(1)
            }
        );
    }

    #[test]
    fn auth_mail_both_limits_pick_hourly_and_the_later_release() {
        let now = t(0);
        // 最新が 10 秒前 (interval の解除は +50 秒)、15 件目が 3599 秒前 (hourly の解除は +1 秒)。
        let mut list = spaced(14, 10, 10);
        list.push(now - Duration::seconds(3599));
        assert_eq!(
            evaluate_permit(&list, now),
            PermitDecision::Limited {
                limit: SendLimit::Hourly,
                release: now + Duration::seconds(50)
            }
        );
    }

    #[test]
    fn auth_mail_permit_lives_up_to_but_not_including_ten_minutes() {
        let created = t(0);
        assert!(permit_is_live(
            created,
            created + Duration::milliseconds(599_999)
        ));
        assert!(!permit_is_live(created, created + Duration::seconds(600)));
    }

    #[test]
    fn auth_mail_release_is_not_rounded() {
        let release = base() + Duration::milliseconds(200);
        let newest = release - PERMIT_INTERVAL;
        for (offset_us, allowed) in [(-1i64, false), (0, true), (1, true)] {
            let now = release + Duration::microseconds(offset_us);
            let decision = evaluate_permit(&[newest], now);
            assert_eq!(decision == PermitDecision::Allowed, allowed, "{offset_us}");
            if !allowed {
                assert_eq!(
                    decision,
                    PermitDecision::Limited {
                        limit: SendLimit::Interval,
                        release
                    }
                );
                assert_eq!(retry_after_secs(release, now), 1);
            }
        }
        assert_eq!(format_retry_at(release), "2026-12-24T12:00:00.2Z");
    }

    #[test]
    fn auth_mail_retry_after_secs_rounds_up_and_is_at_least_one() {
        let now = t(0);
        assert_eq!(retry_after_secs(now + Duration::milliseconds(200), now), 1);
        assert_eq!(
            retry_after_secs(now + Duration::milliseconds(59_100), now),
            60
        );
        assert_eq!(retry_after_secs(now + Duration::seconds(30), now), 30);
        assert_eq!(retry_after_secs(now, now), 1);
    }

    #[test]
    fn auth_mail_purpose_from_courier() {
        let login = Some(AuthMailPurpose::Login);
        let reauth = Some(AuthMailPurpose::Reauth);
        assert_eq!(
            AuthMailPurpose::from_courier("registration_code_valid", None),
            Some(AuthMailPurpose::Registration)
        );
        assert_eq!(
            AuthMailPurpose::from_courier(
                "login_code_valid",
                Some("https://x.example/self-service/login?refresh=true")
            ),
            reauth
        );
        for url in [
            None,
            Some("https://x.example/self-service/login"),
            Some("https://x.example/self-service/login?refresh=TRUE"),
            Some("https://x.example/self-service/login?refresh=1"),
            Some("https://x.example/self-service/login?refresh=true&refresh=true"),
            Some("https://x.example/self-service/login#refresh=true"),
            Some("not a url"),
        ] {
            assert_eq!(
                AuthMailPurpose::from_courier("login_code_valid", url),
                login,
                "{url:?}"
            );
        }
        assert_eq!(AuthMailPurpose::from_courier("other", None), None);
    }

    #[test]
    fn auth_mail_lease_decision_matrix() {
        let exp = t(600);
        // 通常
        assert_eq!(
            decide_lease(OutboxStatus::Pending, 0, exp, t(0)),
            LeaseDecision::Lease { attempt: 1 }
        );
        // exp − m ちょうどは始めない
        assert_eq!(
            decide_lease(
                OutboxStatus::RetryWait,
                2,
                exp,
                exp - AUTH_MAIL_START_MARGIN
            ),
            LeaseDecision::Abandon(AbandonReason::Expired)
        );
        assert_eq!(
            decide_lease(
                OutboxStatus::RetryWait,
                2,
                exp,
                exp - AUTH_MAIL_START_MARGIN - Duration::microseconds(1)
            ),
            LeaseDecision::Lease { attempt: 3 }
        );
        // 失った lease の取り直し
        assert_eq!(
            decide_lease(OutboxStatus::Sending, 5, exp, t(0)),
            LeaseDecision::Abandon(AbandonReason::Attempts)
        );
        assert_eq!(
            decide_lease(OutboxStatus::Sending, 4, exp, exp),
            LeaseDecision::Abandon(AbandonReason::Expired)
        );
        assert_eq!(
            decide_lease(OutboxStatus::Sending, 4, exp, t(0)),
            LeaseDecision::Lease { attempt: 5 }
        );
        assert_eq!(auth_mail_backoff(1), Duration::seconds(5));
        assert_eq!(auth_mail_backoff(4), Duration::seconds(135));
        assert_eq!(
            lease_next_attempt_at(5, t(30)),
            t(30),
            "no backoff after the last attempt"
        );
        assert_eq!(lease_next_attempt_at(1, t(30)), t(35));
    }

    #[test]
    fn auth_mail_captured_expiry_is_exclusive() {
        let exp = t(600);
        assert!(captured_is_available(exp - Duration::microseconds(1), exp));
        assert!(!captured_is_available(exp, exp));
        assert!(!captured_is_available(exp + Duration::milliseconds(1), exp));
    }

    #[test]
    fn auth_mail_code_is_six_ascii_digits() {
        assert!(is_six_digit_code("012345"));
        for bad in ["12345", "1234567", "12345a", "０１２３４５", "", "12 345"] {
            assert!(!is_six_digit_code(bad), "{bad}");
        }
    }

    #[test]
    fn auth_mail_site_host_rules() {
        for ok in [
            "emumet.example",
            "X.Example",
            "localhost",
            "localhost:3000",
            "a-b.example:65535",
            "xn--r8jz45g.example",
        ] {
            assert!(AuthMailSiteHost::parse(ok).is_some(), "{ok}");
        }
        assert_eq!(
            AuthMailSiteHost::parse("X.Example:8080").unwrap().as_str(),
            "x.example:8080"
        );
        for bad in [
            "",
            "https://x.example",
            "x.example/y",
            "user@x.example",
            "x.example:0",
            "x.example:65536",
            "x.example:",
            "x.example:80a",
            "x y.example",
            " x.example",
            "x.example ",
            "x.example\n",
            "日本.example",
            "-x.example",
            "x-.example",
            "x..example",
            ".example",
            "single",
            "x.example?a=b",
            "[::1]:3000",
        ] {
            assert!(AuthMailSiteHost::parse(bad).is_none(), "{bad}");
        }
        let long = format!("{}.example", "a".repeat(250));
        assert!(AuthMailSiteHost::parse(&long).is_none());
    }

    #[test]
    fn auth_mail_permit_id_shape() {
        assert!(PermitId::parse("0123456789abcdef0123456789abcdef").is_some());
        for bad in [
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdeg",
            "",
        ] {
            assert!(PermitId::parse(bad).is_none());
        }
    }
}
