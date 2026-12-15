//! HTTP conversion of the link management API (flow B). Errors are `application/problem+json` with
//! a machine readable `code`. The organization header is neither needed nor used: the caller's role
//! comes from the Profile and the membership, inside the transaction.
use crate::api::profile_link::ProfileLinkApi;
use crate::auth::{AuthClaims, OidcAuthInfo};
use crate::handler::AppModule;
use crate::problem::Problem;
use crate::schema::profile_link::{
    PatchProfileLinkBody, ProfileLinkListResponse, ProfileLinkResponse,
};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json, Router};
use kernel::interfaces::link_management::ManageDenied;
use kernel::KernelError;

fn denied(reason: ManageDenied) -> Response {
    match reason {
        ManageDenied::NotFound => Problem::new(StatusCode::NOT_FOUND, "not_found"),
        ManageDenied::NotPermitted => Problem::new(StatusCode::FORBIDDEN, "not_permitted"),
        ManageDenied::AlreadyUnlinked => {
            Problem::new(StatusCode::CONFLICT, "link_already_unlinked")
        }
        ManageDenied::PrivateNotRequested => {
            Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "private_not_requested")
        }
    }
    .into_response()
}

/// A failed bounded DB operation (timeout, a concurrency conflict that outlived the retries) is
/// retryable: 503 with `Retry-After`, never a success. Anything else is a server error.
fn failed(e: error_stack::Report<KernelError>) -> Response {
    match e.current_context() {
        KernelError::Timeout | KernelError::Concurrency => {
            tracing::warn!("link management temporarily unavailable: {e:?}");
            let mut response =
                Problem::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
                    .into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
            response
        }
        _ => {
            tracing::error!("link management failed: {e:?}");
            Problem::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error").into_response()
        }
    }
}

#[utoipa::path(get,path="/api/v1/profiles/{profile_nanoid}/links",params(("profile_nanoid"=String,Path)),
    responses((status=200,description="The Profile's links with the viewer's permission, the collection holder and each link's permissions and consent snapshot",body=ProfileLinkListResponse),(status=401,description="Unauthenticated"),(status=403,description="Not the owner of a personal Profile / not an active member of the organization (problem code not_permitted)"),(status=404,description="Profile absent (problem code not_found)"),(status=503,description="Retryable failure (problem code temporarily_unavailable)")),security(("bearer_auth"=[])),tag="ProfileLinks")]
pub(crate) async fn list_profile_links(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<ProfileLinkApi>,
    Path(profile): Path<String>,
) -> Response {
    match api.list(OidcAuthInfo::from(claims), &profile).await {
        Ok(Ok(view)) => Json(ProfileLinkListResponse::from(view)).into_response(),
        Ok(Err(reason)) => denied(reason),
        Err(e) => failed(e),
    }
}

#[utoipa::path(patch,path="/api/v1/profiles/{profile_nanoid}/links/{link_id}",params(("profile_nanoid"=String,Path),("link_id"=String,Path)),request_body=PatchProfileLinkBody,
    responses((status=200,description="The link after the change; the same value changes and writes nothing",body=ProfileLinkResponse),(status=400,description="Malformed body or unknown field (problem code invalid_request)"),(status=401,description="Unauthenticated"),(status=403,description="Not the owner / a Member / not a member (problem code not_permitted)"),(status=404,description="Profile or link absent (problem code not_found)"),(status=409,description="The link is stopped or already unlinked (problem code link_already_unlinked)"),(status=422,description="Turning the private setting on although it was not requested or the link cannot receive (problem code private_not_requested)"),(status=503,description="Retryable failure (problem code temporarily_unavailable)")),security(("bearer_auth"=[])),tag="ProfileLinks")]
pub(crate) async fn patch_profile_link(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<ProfileLinkApi>,
    Path((profile, id)): Path<(String, String)>,
    body: Result<Json<PatchProfileLinkBody>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Problem::new(StatusCode::BAD_REQUEST, "invalid_request").into_response();
    };
    match api
        .set_private(
            OidcAuthInfo::from(claims),
            &profile,
            &id,
            body.receive_private,
        )
        .await
    {
        Ok(Ok(item)) => Json(ProfileLinkResponse::from(item)).into_response(),
        Ok(Err(reason)) => denied(reason),
        Err(e) => failed(e),
    }
}

#[utoipa::path(delete,path="/api/v1/profiles/{profile_nanoid}/links/{link_id}",params(("profile_nanoid"=String,Path),("link_id"=String,Path)),
    responses((status=204,description="Unlinked by this request"),(status=401,description="Unauthenticated"),(status=403,description="Not the owner / a Member / not a member (problem code not_permitted)"),(status=404,description="Profile or link absent (problem code not_found)"),(status=409,description="Already unlinked or stopped (problem code link_already_unlinked): nothing was written"),(status=503,description="Retryable failure (problem code temporarily_unavailable); never a 204")),security(("bearer_auth"=[])),tag="ProfileLinks")]
pub(crate) async fn unlink_profile_link(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<ProfileLinkApi>,
    Path((profile, id)): Path<(String, String)>,
) -> Response {
    match api.unlink(OidcAuthInfo::from(claims), &profile, &id).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(reason)) => denied(reason),
        Err(e) => failed(e),
    }
}
#[cfg(test)]
#[path = "profile_link_management_tests.rs"]
mod management_tests;
#[cfg(test)]
#[path = "profile_link_tests.rs"]
mod tests;

pub trait ProfileLinkRouter {
    fn route_profile_links(self) -> Self;
}
impl ProfileLinkRouter for Router<AppModule> {
    fn route_profile_links(self) -> Self {
        self.route("/profiles/{profile_nanoid}/links", get(list_profile_links))
            .route(
                "/profiles/{profile_nanoid}/links/{link_id}",
                delete(unlink_profile_link).patch(patch_profile_link),
            )
    }
}
