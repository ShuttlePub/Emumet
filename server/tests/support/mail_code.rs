//! Takes a six-digit code out of the mail a test received. Shared (through `#[path]`) by the real
//! Kratos fixtures of the server, the post-relay suite and the AP suites.
//!
//! Selection rule: only the decoded `text/plain` part counts; the code is the single distinct run of
//! exactly six digits in it. Normally exactly one new mail for the recipient and subject must exist;
//! duplicates are tolerated only where the caller proved that there was a single issue.

#![allow(dead_code)] // Each including test binary uses a different part.

use base64::Engine;
use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;

/// One received mail.
#[derive(Debug, Clone)]
pub struct Mail {
    pub id: String,
    pub recipients: Vec<String>,
    pub subject: String,
    /// The decoded `text/plain` part; `None` unless there is exactly one that can be decoded.
    pub text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeError {
    /// `code-not-received`
    NotReceived,
    /// `code-ambiguous`
    Ambiguous,
}

/// The only distinct run of exactly six ASCII digits.
pub fn code_in(text: &str) -> Result<String, CodeError> {
    let codes: HashSet<&str> = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|run| run.len() == 6)
        .collect();
    match (codes.len(), codes.into_iter().next()) {
        (1, Some(code)) => Ok(code.to_string()),
        _ => Err(CodeError::Ambiguous),
    }
}

/// Whether `text` shows the six-digit `code` by itself, for leak scans. An occurrence inside a
/// longer word or number, or as the fraction of a clock time (`HH:MM:SS.ffffff`), is a chance match.
pub fn shows_code(text: &str, code: &str) -> bool {
    // A colour sequence ends in a letter and would join the code to it.
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            chars.by_ref().find(char::is_ascii_alphabetic);
        } else {
            plain.push(c);
        }
    }
    plain.match_indices(code).any(|(at, found)| {
        let before = &plain.as_bytes()[..at];
        let after = &plain.as_bytes()[at + found.len()..];
        let joined = before.last().is_some_and(u8::is_ascii_alphanumeric)
            || after.first().is_some_and(u8::is_ascii_alphanumeric);
        !joined && !ends_a_clock(before)
    })
}

fn ends_a_clock(before: &[u8]) -> bool {
    let shape = b"00:00:00.";
    before.len() >= shape.len()
        && before[before.len() - shape.len()..]
            .iter()
            .zip(shape)
            .all(|(byte, want)| match want {
                b'0' => byte.is_ascii_digit(),
                _ => byte == want,
            })
}

fn mail_code(mail: &Mail) -> Result<String, CodeError> {
    code_in(mail.text.as_deref().ok_or(CodeError::Ambiguous)?)
}

/// Mails for `recipient` with one of `subjects` that are not in `known`.
pub fn new_mails<'a>(
    mails: &'a [Mail],
    recipient: &str,
    subjects: &[&str],
    known: &HashSet<String>,
) -> Vec<&'a Mail> {
    mails
        .iter()
        .filter(|mail| !known.contains(&mail.id))
        .filter(|mail| {
            mail.recipients
                .iter()
                .any(|to| to.eq_ignore_ascii_case(recipient))
        })
        .filter(|mail| subjects.contains(&mail.subject.as_str()))
        .collect()
}

/// The normal case: none yet, or exactly one new mail.
pub fn single_code(new: &[&Mail]) -> Result<Option<String>, CodeError> {
    match new {
        [] => Ok(None),
        [mail] => mail_code(mail).map(Some),
        _ => Err(CodeError::Ambiguous),
    }
}

/// Redelivery of one issue: every new mail must carry the same subject and the same code. The caller
/// has to establish that there was only one issue; equal codes alone do not show that.
pub fn duplicated_code(new: &[&Mail]) -> Result<Option<String>, CodeError> {
    let Some(first) = new.first() else {
        return Ok(None);
    };
    let code = mail_code(first)?;
    for mail in &new[1..] {
        if mail.subject != first.subject || mail_code(mail)? != code {
            return Err(CodeError::Ambiguous);
        }
    }
    Ok(Some(code))
}

/// Polls `list` until the one new mail arrives.
pub async fn wait_code<F, Fut>(
    mut list: F,
    recipient: &str,
    subjects: &[&str],
    known: &HashSet<String>,
    limit: Duration,
) -> Result<String, CodeError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Vec<Mail>>,
{
    let until = tokio::time::Instant::now() + limit;
    loop {
        let mails = list().await;
        if let Some(code) = single_code(&new_mails(&mails, recipient, subjects, known))? {
            return Ok(code);
        }
        if tokio::time::Instant::now() >= until {
            return Err(CodeError::NotReceived);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The messages a mailpit instance holds. `text` is mailpit's decoded plain-text body.
pub async fn mailpit_messages(base: &str) -> Vec<Mail> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("mailpit client");
    let list: serde_json::Value = client
        .get(format!("{base}/api/v1/messages?limit=500"))
        .send()
        .await
        .expect("mailpit list")
        .error_for_status()
        .expect("mailpit list")
        .json()
        .await
        .expect("mailpit list");
    let mut mails = Vec::new();
    for summary in list["messages"].as_array().expect("mailpit messages") {
        let id = summary["ID"].as_str().expect("mailpit id").to_string();
        let detail: serde_json::Value = client
            .get(format!("{base}/api/v1/message/{id}"))
            .send()
            .await
            .expect("mailpit message")
            .error_for_status()
            .expect("mailpit message")
            .json()
            .await
            .expect("mailpit message");
        mails.push(Mail {
            recipients: summary["To"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|to| to["Address"].as_str())
                .map(str::to_string)
                .collect(),
            subject: summary["Subject"].as_str().unwrap_or_default().to_string(),
            text: detail["Text"].as_str().map(str::to_string),
            id,
        });
    }
    mails
}

/// A raw RFC 5322 message as an SMTP server received it (dot-unstuffed, lines ending in `\n`).
pub fn parse_message(id: String, recipients: Vec<String>, raw: &str) -> Mail {
    let raw = raw.replace("\r\n", "\n");
    let (headers, body) = split_entity(&raw);
    let mut texts = Vec::new();
    collect_plain(&headers, body, &mut texts);
    let text = match texts.as_slice() {
        [only] => only.clone(),
        _ => None,
    };
    Mail {
        id,
        recipients,
        subject: decode_words(&header(&headers, "subject").unwrap_or_default()),
        text,
    }
}

/// Unfolded `(lower-case name, value)` headers and the body.
fn split_entity(entity: &str) -> (Vec<(String, String)>, &str) {
    let (head, body) = match entity.split_once("\n\n") {
        Some(parts) => parts,
        None => (entity, ""),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    (headers, body)
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn parameter(value: &str, name: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|part| {
        let (key, value) = part.split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().trim_matches('"').to_string())
    })
}

/// Pushes one entry per `text/plain` part; `None` for a part that cannot be decoded.
fn collect_plain(headers: &[(String, String)], body: &str, out: &mut Vec<Option<String>>) {
    let content_type = header(headers, "content-type").unwrap_or_else(|| "text/plain".into());
    let media = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media.starts_with("multipart/") {
        let Some(boundary) = parameter(&content_type, "boundary") else {
            return;
        };
        let delimiter = format!("--{boundary}");
        let mut part: Option<String> = None;
        for line in body.lines() {
            let trimmed = line.trim_end();
            let closing = trimmed == format!("{delimiter}--");
            if trimmed == delimiter || closing {
                if let Some(entity) = part.take() {
                    let (headers, body) = split_entity(&entity);
                    collect_plain(&headers, body, out);
                }
                if closing {
                    break;
                }
                part = Some(String::new());
            } else if let Some(entity) = part.as_mut() {
                entity.push_str(line);
                entity.push('\n');
            }
        }
    } else if media == "text/plain" {
        let charset = parameter(&content_type, "charset").unwrap_or_else(|| "us-ascii".into());
        let encoding =
            header(headers, "content-transfer-encoding").unwrap_or_else(|| "7bit".into());
        out.push(decode_body(body, &encoding, &charset));
    }
}

fn decode_body(body: &str, encoding: &str, charset: &str) -> Option<String> {
    let bytes = match encoding.to_ascii_lowercase().as_str() {
        "7bit" | "8bit" => body.as_bytes().to_vec(),
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(body.split_whitespace().collect::<String>())
            .ok()?,
        "quoted-printable" => quoted_printable(body)?,
        _ => return None,
    };
    match charset.to_ascii_lowercase().as_str() {
        "utf-8" | "us-ascii" => String::from_utf8(bytes).ok(),
        _ => None,
    }
}

fn quoted_printable(body: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for line in body.split_inclusive('\n') {
        let (content, newline) = match line.strip_suffix('\n') {
            Some(content) => (content, true),
            None => (line, false),
        };
        let content = content.trim_end();
        let (content, soft) = match content.strip_suffix('=') {
            Some(content) => (content, true),
            None => (content, false),
        };
        let bytes = content.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'=' {
                let hex = content.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        if newline && !soft {
            out.push(b'\n');
        }
    }
    Some(out)
}

/// RFC 2047 encoded words (`=?utf-8?b?..?=`, `=?utf-8?q?..?=`); anything else is kept as it is.
fn decode_words(value: &str) -> String {
    let mut out = String::new();
    let mut bytes = Vec::new();
    for word in value.split_ascii_whitespace() {
        let decoded = word
            .strip_prefix("=?")
            .and_then(|w| w.strip_suffix("?="))
            .and_then(|w| {
                let mut parts = w.splitn(3, '?');
                let charset = parts.next()?;
                if !charset.eq_ignore_ascii_case("utf-8") {
                    return None;
                }
                match (parts.next()?, parts.next()?) {
                    ("b" | "B", data) => {
                        base64::engine::general_purpose::STANDARD.decode(data).ok()
                    }
                    ("q" | "Q", data) => quoted_printable(&data.replace('_', " ")),
                    _ => None,
                }
            });
        match decoded {
            // Adjacent encoded words are one text; a character may be split between them.
            Some(decoded) => bytes.extend(decoded),
            None => {
                out.push_str(&String::from_utf8_lossy(&bytes));
                bytes.clear();
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(word);
            }
        }
    }
    out.push_str(&String::from_utf8_lossy(&bytes));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SUBJECT: &str = "ログインコード";

    fn mail(id: &str, to: &str, code: &str) -> Mail {
        Mail {
            id: id.to_string(),
            recipients: vec![to.to_string()],
            subject: SUBJECT.to_string(),
            text: Some(format!("{code}\n\n10 分有効\n")),
        }
    }

    fn select(mails: &[Mail], known: &[&str]) -> Result<Option<String>, CodeError> {
        let known = known.iter().map(|id| id.to_string()).collect();
        single_code(&new_mails(mails, "a@example.test", &[SUBJECT], &known))
    }

    #[test]
    fn another_recipient_and_an_earlier_mail_are_not_selected() {
        let mails = [
            mail("old", "a@example.test", "111111"),
            mail("other", "b@example.test", "222222"),
            mail("new", "A@example.test", "333333"),
        ];
        assert_eq!(select(&mails, &["old"]), Ok(Some("333333".to_string())));
        assert_eq!(select(&mails, &["old", "new"]), Ok(None));
    }

    #[test]
    fn two_new_mails_are_ambiguous() {
        let mails = [
            mail("1", "a@example.test", "111111"),
            mail("2", "a@example.test", "111111"),
        ];
        assert_eq!(select(&mails, &[]), Err(CodeError::Ambiguous));
    }

    #[test]
    fn duplicates_of_one_issue_need_one_code() {
        let same = [
            mail("1", "a@example.test", "111111"),
            mail("2", "a@example.test", "111111"),
        ];
        assert_eq!(
            duplicated_code(&same.iter().collect::<Vec<_>>()),
            Ok(Some("111111".to_string()))
        );
        let differing = [
            mail("1", "a@example.test", "111111"),
            mail("2", "a@example.test", "222222"),
        ];
        assert_eq!(
            duplicated_code(&differing.iter().collect::<Vec<_>>()),
            Err(CodeError::Ambiguous)
        );
    }

    #[test]
    fn a_code_is_exactly_six_digits_and_unique() {
        assert_eq!(
            code_in("code 012345, again 012345"),
            Ok("012345".to_string())
        );
        for text in ["1234567", "12345", "111111 222222", ""] {
            assert_eq!(code_in(text), Err(CodeError::Ambiguous), "{text}");
        }
    }

    #[test]
    fn a_leak_scan_counts_a_code_only_by_itself() {
        for shown in [
            "code=123456",
            "\u{1b}[3mcode\u{1b}[0m\u{1b}[2m=\u{1b}[0m123456 done",
            "\"123456\"",
            "(t,123456)",
        ] {
            assert!(shows_code(shown, "123456"), "{shown:?}");
        }
        for chance in [
            "2026-12-28T06:21:07.123456Z",
            "2026-12-28 06:21:07.123456+00",
            "id=1234567",
            "a123456",
            "123456ms",
        ] {
            assert!(!shows_code(chance, "123456"), "{chance:?}");
        }
    }

    /// The shape of E4's mail: `multipart/alternative`, quoted-printable text and base64 HTML.
    #[test]
    fn the_code_comes_from_the_plain_text_part_only() {
        let html = base64::engine::general_purpose::STANDARD.encode("<p>999999</p>");
        let raw = format!(
            "Subject: =?utf-8?b?{subject}?=\nContent-Type: multipart/alternative;\n boundary=\"b1\"\n\n\
             --b1\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\n\
             4321=\n09\n=E6=9C=89=E5=8A=B9\n\
             --b1\nContent-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64\n\n{html}\n\
             --b1--\n",
            subject = base64::engine::general_purpose::STANDARD.encode(SUBJECT),
        );
        let mail = parse_message("1".into(), vec!["a@example.test".into()], &raw);
        assert_eq!(mail.subject, SUBJECT);
        assert_eq!(mail.text.as_deref(), Some("432109\n有効\n"));
        assert_eq!(select(&[mail], &[]), Ok(Some("432109".to_string())));

        let html_only = format!(
            "Subject: x\nContent-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: base64\n\n{html}\n"
        );
        let mail = parse_message("2".into(), Vec::new(), &html_only);
        assert_eq!(mail.text, None);
    }

    #[tokio::test]
    async fn mailpit_messages_are_selected_and_waited_for() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "messages": [
                    {"ID": "old", "To": [{"Address": "a@example.test"}], "Subject": SUBJECT},
                    {"ID": "new", "To": [{"Address": "a@example.test"}], "Subject": SUBJECT},
                ]
            })))
            .mount(&server)
            .await;
        for (id, code) in [("old", "111111"), ("new", "222222")] {
            Mock::given(method("GET"))
                .and(path(format!("/api/v1/message/{id}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({ "Text": format!("{code}\n") })),
                )
                .mount(&server)
                .await;
        }
        let base = server.uri();
        let known = HashSet::from(["old".to_string()]);
        let code = wait_code(
            || mailpit_messages(&base),
            "a@example.test",
            &[SUBJECT],
            &known,
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(code, Ok("222222".to_string()));
        let all = HashSet::from(["old".to_string(), "new".to_string()]);
        let none = wait_code(
            || mailpit_messages(&base),
            "a@example.test",
            &[SUBJECT],
            &all,
            Duration::from_millis(200),
        )
        .await;
        assert_eq!(none, Err(CodeError::NotReceived));
    }
}
