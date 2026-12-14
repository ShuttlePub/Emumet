//! `application/problem+json` responses with a machine readable `code` (RFC 9457 style).
//!
//! Shared by the link consent API and by every API that follows its contract (flow B, U5).
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Map, Value};

pub const PROBLEM_JSON: &str = "application/problem+json";

pub struct Problem {
    status: StatusCode,
    code: &'static str,
    members: Map<String, Value>,
}

impl Problem {
    pub fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            members: Map::new(),
        }
    }

    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.members.insert(name.to_owned(), value.into());
        self
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let mut body = Map::new();
        body.insert("type".into(), json!("about:blank"));
        body.insert(
            "title".into(),
            json!(self.status.canonical_reason().unwrap_or("error")),
        );
        body.insert("status".into(), json!(self.status.as_u16()));
        body.insert("code".into(), json!(self.code));
        for (name, value) in self.members {
            body.entry(name).or_insert(value);
        }
        (
            self.status,
            [(header::CONTENT_TYPE, PROBLEM_JSON)],
            serde_json::to_vec(&Value::Object(body)).unwrap_or_default(),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn a_problem_carries_its_code_and_members() {
        let response = Problem::new(StatusCode::CONFLICT, "collection_moved")
            .with("profile_name", "Alice")
            .with("code", "ignored")
            .into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(response.headers()[header::CONTENT_TYPE], PROBLEM_JSON);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "collection_moved");
        assert_eq!(body["profile_name"], "Alice");
        assert_eq!(body["status"], 409);
    }
}
