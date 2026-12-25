//! 4 用途の認証メールの件名と本文 (承認モックの C-52)。
//!
//! 本文は 4 用途で共通の 3 つの要素をこの順で並べる: コード、「Emumet (host) 以外の画面には入力しない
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
