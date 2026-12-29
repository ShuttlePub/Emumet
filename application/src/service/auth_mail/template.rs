//! 認証メールの件名と本文。4 用途のコードのメール (承認モックの C-52) と、登録済みのアドレスへの
//! 案内 (C-68)。C-68 はコードを持たず、リンクはログイン画面を開くだけでトークンを持たない。
//!
//! コードのメールの本文は 4 用途で共通の 3 つの要素をこの順で並べる: コード、「Emumet (host) 以外の画面には入力しない
//! でください」、「10 分有効 · 心当たりがなければ無視してください」。用途で変えるのは件名だけ。
//! 新しい文言・リンク・画像は入れない。

use kernel::interfaces::repository::RenderedMail;
use kernel::prelude::entity::AuthMailPurpose;

pub fn subject(purpose: AuthMailPurpose) -> &'static str {
    match purpose {
        AuthMailPurpose::Registration => "新規登録の確認コード",
        AuthMailPurpose::Reauth => "本人確認のコード",
        AuthMailPurpose::Login => "ログインコード",
        AuthMailPurpose::EmailChange => "メールアドレス変更の確認コード",
    }
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

pub fn render_registration_exists(site_host: &str) -> RenderedMail {
    let scheme = if site_host == "localhost" || site_host.starts_with("localhost:") {
        "http"
    } else {
        "https"
    };
    let link = format!("{scheme}://{site_host}/login");
    let notice = "このアドレスはすでに登録されています。";
    let action = "ログインはこちら";
    let reason = "新規登録の操作があったため送信 · 心当たりがなければ無視してください";
    let text = format!("{notice}\n\n{action}: {link}\n\n{reason}\n");
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"ja\">\n<body>\n\
         <p>{notice}</p>\n\
         <p><a href=\"{link}\">{action}</a></p>\n\
         <p>{reason}</p>\n\
         </body>\n</html>\n",
        link = escape_html(&link),
    );
    RenderedMail {
        subject: "このアドレスは登録済みです".to_string(),
        text,
        html,
    }
}

pub fn render(purpose: AuthMailPurpose, code: &str, site_host: &str) -> RenderedMail {
    let warning = format!("Emumet ({site_host}) 以外の画面には入力しないでください");
    let validity = "10 分有効 · 心当たりがなければ無視してください";
    let text = format!("{code}\n\n{warning}\n\n{validity}\n");
    let html = format!(
        "<!DOCTYPE html>\n<html lang=\"ja\">\n<body>\n\
         <p style=\"font-size:28px;font-weight:bold;letter-spacing:4px\">{code}</p>\n\
         <p>{warning}</p>\n\
         <p>{validity}</p>\n\
         </body>\n</html>\n",
        code = escape_html(code),
        warning = escape_html(&warning),
        validity = escape_html(validity),
    );
    RenderedMail {
        subject: subject(purpose).to_string(),
        text,
        html,
    }
}
