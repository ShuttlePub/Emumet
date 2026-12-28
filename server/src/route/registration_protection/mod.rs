mod admin;

pub(crate) use admin::{
    __path_list_registration_protections, __path_verify_registration_protection,
    list_registration_protections, verify_registration_protection,
};

use crate::handler::AppModule;
use axum::routing::{get, post};
use axum::Router;

pub trait AdminRegistrationProtectionRouter {
    fn route_admin_registration_protection(self) -> Self;
}

impl AdminRegistrationProtectionRouter for Router<AppModule> {
    fn route_admin_registration_protection(self) -> Self {
        self.route(
            "/registration-gate/protections",
            get(list_registration_protections),
        )
        .route(
            "/registration-gate/protections/{protection}/verify",
            post(verify_registration_protection),
        )
    }
}

#[cfg(test)]
mod tests;
