//! 認証メールの配信 (E4 auth-mailer) の内部 listener と worker。
//! listener は公開 router・OpenAPI に載せない。契約の正本は `docs/auth-mail.md`。

mod config;
mod courier;
mod permit;
mod registration_notices;
mod registration_sources;
#[cfg(test)]
mod registration_tests;
pub(crate) mod settings_hook;
#[cfg(test)]
mod settings_hook_tests;
#[cfg(test)]
mod tests;
pub(crate) mod worker;

use application::service::auth_mail::registration::{NoticeOutcome, RegistrationMailUseCase};
use application::service::auth_mail::{AuthMailUseCase, CourierMessage, PermitOutcome};
use application::service::auth_settings::{
    JudgeSettingsChangeUseCase, RecordFirstRegistrationUseCase, SettingsChangeVerdict,
    SettingsMethod, SettingsSubmission,
};
use axum::{
    extract::Request,
    http::{header::AUTHORIZATION, StatusCode},
    routing::post,
    Router,
};
pub use config::AuthMailConfig;
use kernel::interfaces::auth_settings::FirstRegistrationMethod;
use kernel::interfaces::repository::{
    constant_time_eq, AuthMailTransport, DependOnAuthMailTransport,
};
use kernel::prelude::entity::{AuthMailPurpose, NormalizedEmail, AUTH_MAIL_REQUEST_DEADLINE};
use settings_hook::{settings_hook_router, HookedSubmission, SettingsHookService};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, time::Instant};

/// 受け口と permit が使う use case。テストでは fake に差し替える。
pub(crate) trait AuthMailService: Clone + Send + Sync + 'static {
    fn issue_permit(
        &self,
        purpose: AuthMailPurpose,
        recipient: NormalizedEmail,
        remaining: Duration,
    ) -> impl Future<Output = Result<PermitOutcome, ()>> + Send;

    fn receive(
        &self,
        message: CourierMessage,
        remaining: Duration,
    ) -> impl Future<Output = Result<(), ()>> + Send;
}

/// E5 が足す登録の 2 経路が使う use case。
pub(crate) trait RegistrationMailService: Clone + Send + Sync + 'static {
    fn pass_source(
        &self,
        source_hash: String,
        remaining: Duration,
    ) -> impl Future<Output = Result<bool, ()>> + Send;

    fn notify(
        &self,
        permit_id: String,
        recipient: NormalizedEmail,
        remaining: Duration,
    ) -> impl Future<Output = Result<NoticeOutcome, ()>> + Send;
}

#[derive(Clone)]
pub(crate) struct AuthMailApi(pub(crate) Arc<crate::handler::AppModule>);

impl RegistrationMailService for AuthMailApi {
    async fn pass_source(&self, source_hash: String, remaining: Duration) -> Result<bool, ()> {
        self.0
            .pass_registration_source(&source_hash, remaining)
            .await
            .map_err(|_| ())
    }

    async fn notify(
        &self,
        permit_id: String,
        recipient: NormalizedEmail,
        remaining: Duration,
    ) -> Result<NoticeOutcome, ()> {
        self.0
            .notify_registered(&permit_id, &recipient, remaining)
            .await
            .map_err(|_| ())
    }
}

impl AuthMailService for AuthMailApi {
    async fn issue_permit(
        &self,
        purpose: AuthMailPurpose,
        recipient: NormalizedEmail,
        remaining: Duration,
    ) -> Result<PermitOutcome, ()> {
        self.0
            .issue_auth_mail_permit(purpose, &recipient, remaining)
            .await
            .map_err(|_| ())
    }

    async fn receive(&self, message: CourierMessage, remaining: Duration) -> Result<(), ()> {
        self.0
            .receive_auth_mail_courier_message(message, remaining)
            .await
            .map_err(|_| ())
    }
}

impl HookedSubmission {
    fn as_submission(&self) -> SettingsSubmission<'_> {
        SettingsSubmission {
            identity_id: &self.identity_id,
            session_cookie: &self.session_cookie,
            flow_id: &self.flow_id,
        }
    }
}

impl SettingsHookService for AuthMailApi {
    async fn judge(&self, submission: HookedSubmission) -> SettingsChangeVerdict {
        self.0
            .judge_settings_change(submission.as_submission(), submission.method)
            .await
    }

    async fn persisted(&self, submission: HookedSubmission) {
        let method = match submission.method {
            SettingsMethod::Passkey => FirstRegistrationMethod::Passkey,
            SettingsMethod::Totp => FirstRegistrationMethod::Totp,
            // Recovery codes have no first registration, and no hook after persisting.
            SettingsMethod::LookupSecret => return,
        };
        self.0
            .record_persisted(submission.as_submission(), method)
            .await
    }
}

pub(crate) struct EndpointConfig {
    pub secret: String,
    pub peers: Vec<IpAddr>,
}

#[derive(Clone)]
pub(crate) struct AuthMailState<S> {
    pub courier: Arc<EndpointConfig>,
    pub permit: Arc<EndpointConfig>,
    pub service: S,
}

pub(crate) fn router<S: AuthMailService>(config: AuthMailConfig, service: S) -> Router {
    Router::new()
        .route("/courier/messages", post(courier::handle::<S>))
        .route("/auth-mail/permits", post(permit::handle::<S>))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .with_state(AuthMailState {
            courier: Arc::new(EndpointConfig {
                secret: config.courier_secret,
                peers: config.courier_peers,
            }),
            permit: Arc::new(EndpointConfig {
                secret: config.permit_secret,
                peers: config.permit_peers,
            }),
            service,
        })
}

#[derive(Clone)]
pub(crate) struct RegistrationMailState<S> {
    pub endpoint: Arc<EndpointConfig>,
    pub service: S,
}

/// E5 が同じ listener に足す経路。`endpoint` は permit と同じ設定。
/// fallback は [`router`] が持つので、ここには置かない。
pub(crate) fn registration_router<S: RegistrationMailService>(
    endpoint: EndpointConfig,
    service: S,
) -> Router {
    Router::new()
        .route(
            "/auth-mail/registration-sources",
            post(registration_sources::handle::<S>),
        )
        .route(
            "/auth-mail/registration-notices",
            post(registration_notices::handle::<S>),
        )
        .with_state(RegistrationMailState {
            endpoint: Arc::new(endpoint),
            service,
        })
}

/// 内部 listener が受けるすべての経路。
fn listener_app(config: AuthMailConfig, api: AuthMailApi) -> Router {
    let registration = registration_router(
        EndpointConfig {
            secret: config.permit_secret.clone(),
            peers: config.permit_peers.clone(),
        },
        api.clone(),
    );
    let settings_hook = config.settings_hook_secret.clone().map(|secret| {
        settings_hook_router(
            EndpointConfig {
                secret,
                peers: config.settings_hook_peers.clone(),
            },
            api.clone(),
        )
    });
    let app = router(config, api).merge(registration);
    match settings_hook {
        Some(settings_hook) => app.merge(settings_hook),
        None => app,
    }
}

/// 受信した時点の単調時計。5 秒の期限はここから数える。
pub(crate) fn deadline_from(received: Instant) -> Instant {
    received + AUTH_MAIL_REQUEST_DEADLINE
}

/// 接続元・認証 (Bearer がちょうど 1 つ) を確かめる。403 (接続元)・401 (認証)。
pub(crate) fn authorize(
    endpoint: &EndpointConfig,
    peer: SocketAddr,
    request: &Request,
) -> Result<(), StatusCode> {
    if !endpoint.peers.contains(&peer.ip()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut credentials = request.headers().get_all(AUTHORIZATION).iter();
    let supplied = credentials
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    if credentials.next().is_some() || !constant_time_eq(supplied, &endpoint.secret) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

pub struct AuthMailShutdown {
    tx: watch::Sender<bool>,
}

impl AuthMailShutdown {
    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }
}

/// worker と掃除は、listener の有無によらず起動する。listener は secret の設定で決まり、
/// 設定が不足・不正なら起動せず error を記録する (他の機能は止めない)。
pub fn spawn(module: Arc<crate::handler::AppModule>) -> AuthMailShutdown {
    let (tx, rx) = watch::channel(false);
    if !module.auth_mail_transport().usable() {
        tracing::error!(
            "auth mail transport is not usable (SMTP session, From and AUTH_MAIL_SITE_HOST are required); sending is suspended"
        );
    }
    tokio::spawn(worker::run(module.clone(), rx.clone()));
    tokio::spawn(serve(module, rx));
    AuthMailShutdown { tx }
}

async fn serve(module: Arc<crate::handler::AppModule>, mut stop: watch::Receiver<bool>) {
    let config = match AuthMailConfig::from_env() {
        Ok(Some(config)) => config,
        Ok(None) => {
            tracing::info!("auth mail listener is not configured; it is not started");
            return;
        }
        Err(message) => {
            tracing::error!(message, "auth mail listener could not start");
            return;
        }
    };
    let listener = match TcpListener::bind(config.listen).await {
        Ok(listener) => listener,
        Err(_) => {
            tracing::error!("auth mail listener could not bind");
            return;
        }
    };
    let app = listener_app(config, AuthMailApi(module));
    let result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*stop.borrow() {
            if stop.changed().await.is_err() {
                break;
            }
        }
    })
    .await;
    if result.is_err() {
        tracing::error!("auth mail listener stopped unexpectedly");
    }
}
