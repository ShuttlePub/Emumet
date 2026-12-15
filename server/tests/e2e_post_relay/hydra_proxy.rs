//! A fault-injecting proxy between an Emumet under test and the REAL Hydra admin API. Only the
//! consent accept (`PUT .../requests/consent/accept`) is faulted; everything else is forwarded.
use super::stack::HYDRA_ADMIN;
use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{Request, Response, StatusCode};
use axum::Router;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// Forward unchanged.
    Pass,
    /// Answer 503 without ever reaching Hydra (the accept is lost before Hydra).
    FailBefore,
    /// Hydra accepts, the answer is thrown away (502): the response is lost.
    DropResponse,
    /// Hydra accepts, the answer arrives only after the delay (a late answer).
    Delay(Duration),
    /// Hydra accepts, the answer is held until `release()` (a response in flight).
    HoldResponse,
}

pub struct HydraProxy {
    pub url: String,
    mode: Mutex<Fault>,
    /// Accept PUTs that reached the proxy / that were forwarded to Hydra.
    pub accepts_seen: AtomicUsize,
    pub accepts_forwarded: AtomicUsize,
    held: tokio::sync::Notify,
    /// Revocation DELETEs (`sessions/consent`) that reached the proxy; with `hold_next_revocation()` the
    /// next one waits (BEFORE it is forwarded to Hydra) until `release_revocation()`.
    pub revocations_seen: AtomicUsize,
    hold_revocation: AtomicBool,
    revocation_reached: tokio::sync::Notify,
    revocation_release: tokio::sync::Notify,
}

impl HydraProxy {
    pub async fn start() -> Arc<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let proxy = Arc::new(Self {
            url,
            mode: Mutex::new(Fault::Pass),
            accepts_seen: AtomicUsize::new(0),
            accepts_forwarded: AtomicUsize::new(0),
            held: tokio::sync::Notify::new(),
            revocations_seen: AtomicUsize::new(0),
            hold_revocation: AtomicBool::new(false),
            revocation_reached: tokio::sync::Notify::new(),
            revocation_release: tokio::sync::Notify::new(),
        });
        let app = Router::new().fallback(handle).with_state(proxy.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        proxy
    }

    pub fn set(&self, fault: Fault) {
        *self.mode.lock().unwrap() = fault;
    }

    /// Lets the held answer of `Fault::HoldResponse` go (a permit is kept if none waits yet).
    pub fn release(&self) {
        self.held.notify_one();
    }

    pub fn hold_next_revocation(&self) {
        self.hold_revocation.store(true, Ordering::SeqCst);
    }

    /// Resolves when a held revocation request is at the proxy (not yet at Hydra).
    pub async fn revocation_reached(&self) {
        self.revocation_reached.notified().await;
    }

    pub fn release_revocation(&self) {
        self.revocation_release.notify_one();
    }

    pub fn seen(&self) -> usize {
        self.accepts_seen.load(Ordering::SeqCst)
    }

    pub fn forwarded(&self) -> usize {
        self.accepts_forwarded.load(Ordering::SeqCst)
    }
}

async fn forward(request: Request<Body>) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, 1 << 20).await.unwrap_or_default();
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let mut builder = reqwest::Client::new().request(
        reqwest::Method::from_bytes(parts.method.as_str().as_bytes()).unwrap(),
        format!("{HYDRA_ADMIN}{path}"),
    );
    if let Some(content_type) = parts.headers.get("content-type") {
        builder = builder.header("content-type", content_type.as_bytes());
    }
    match builder.body(bytes).send().await {
        Ok(response) => {
            let status =
                StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let body = response.bytes().await.unwrap_or_default();
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        }
        Err(_) => Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::empty())
            .unwrap(),
    }
}

async fn handle(State(proxy): State<Arc<HydraProxy>>, request: Request<Body>) -> Response<Body> {
    if request.method() == axum::http::Method::DELETE
        && request.uri().path().ends_with("/sessions/consent")
    {
        proxy.revocations_seen.fetch_add(1, Ordering::SeqCst);
        if proxy.hold_revocation.swap(false, Ordering::SeqCst) {
            proxy.revocation_reached.notify_one();
            proxy.revocation_release.notified().await;
        }
        return forward(request).await;
    }
    let is_accept = request.method() == axum::http::Method::PUT
        && request.uri().path().ends_with("/requests/consent/accept");
    if !is_accept {
        return forward(request).await;
    }
    proxy.accepts_seen.fetch_add(1, Ordering::SeqCst);
    let fault = *proxy.mode.lock().unwrap();
    match fault {
        Fault::Pass => {
            proxy.accepts_forwarded.fetch_add(1, Ordering::SeqCst);
            forward(request).await
        }
        Fault::FailBefore => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::empty())
            .unwrap(),
        Fault::DropResponse => {
            proxy.accepts_forwarded.fetch_add(1, Ordering::SeqCst);
            let _ = forward(request).await;
            Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap()
        }
        Fault::HoldResponse => {
            proxy.accepts_forwarded.fetch_add(1, Ordering::SeqCst);
            let response = forward(request).await;
            proxy.held.notified().await;
            response
        }
        Fault::Delay(delay) => {
            proxy.accepts_forwarded.fetch_add(1, Ordering::SeqCst);
            let response = forward(request).await;
            tokio::time::sleep(delay).await;
            response
        }
    }
}
