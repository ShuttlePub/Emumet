use application::key_ops::pool::KeyOpsPools;
use application::key_ops::runtime::{DependOnKeyRuntime, KeyRuntime};
use driver::crypto::{
    Argon2Encryptor, FilePasswordProvider, PasswordRing, RsaPreparedSignerFactory, RsaRawGenerator,
    RsaSigner, RsaVerifier,
};
use driver::database::{PostgresAssuranceRecords, PostgresDatabase, PostgresSecurityFreeze};
use driver::http_signing::{HttpSignatureVerifierImpl, HttpSignerImpl};
use driver::hydra::HydraAdminClient;
use driver::keto::KetoClient;
use driver::kratos::KratosSessionClient;
use driver::kratos_admin::KratosAdminClient;
use driver::link_consent_seal::HmacLinkConsentSealer;
use driver::profile_delivery::{HttpProfileDeliverySender, HttpRemoteActorResolver};
#[cfg(test)]
use driver::registration_protection::SmtpSettings;
use driver::registration_protection::{HttpTurnstileVerifier, SmtpEmailTransport};
use driver::storage::{NoopProfileMediaCopyGateway, S3ImageStorage};
use driver::webhook::{AeadWebhookSecretCipher, HttpWebhookSender};
use kernel::interfaces::auth_assurance::{
    DependOnAssuranceRecords, DependOnAssuranceSessionReader, DependOnIdentityCredentialReader,
    DependOnReauthWindow, DependOnRegisteredIdentifierLookup, ReauthWindow,
};
use kernel::interfaces::auth_settings::{
    DependOnIdentityAdminJudge, DependOnPasskeyCredentialReader, DependOnSecondStepRemover,
    DependOnSecurityFreeze, DependOnTotpRegistrationReader, IdentityAdminJudge,
};
use kernel::interfaces::config::{
    DependOnHydraAuthorizeEndpoint, DependOnPublicBaseUrl, HydraAuthorizeEndpoint, PublicBaseUrl,
};
use kernel::interfaces::crypto::{
    DependOnKeyEncryptor, DependOnPasswordProvider, DependOnPreparedSignerFactory,
    DependOnRawKeyGenerator, DependOnSignatureVerifier, DependOnSigner,
};
use kernel::interfaces::http_signing::{DependOnHttpSignatureVerifier, DependOnHttpSigner};
use kernel::interfaces::link_consent::DependOnLinkConsentSealer;
use kernel::interfaces::link_management::DependOnLinkGrantRevoker;
use kernel::interfaces::login_consent::{
    DependOnIdentitySessionVerifier, DependOnOAuth2FlowGateway,
};
use kernel::interfaces::permission::{DependOnPermissionChecker, DependOnPermissionWriter};
use kernel::interfaces::repository::{
    DependOnEmailTransport, DependOnProfileDeliverySender, DependOnRegistrationProtectionPolicy,
    DependOnRemoteActorResolver, DependOnTurnstileVerifier, DependOnWebhookSecretCipher,
    DependOnWebhookSender,
};
use kernel::prelude::entity::ReadinessPolicy;
use kernel::KernelError;
use std::sync::Arc;

/// Single wiring root for the HTTP server (ADR 0006 decision 7).
///
/// Database delegation goes through `kernel::impl_database_delegation!`;
/// non-database infrastructure is wired by the small handwritten impls below.
/// No use-case logic lives here.
#[derive(Clone)]
pub struct AppModule {
    pgpool: PostgresDatabase,
    post_relay_inbox_database: PostgresDatabase,
    home_origin_policy: driver::home_origin::HomeOriginAllowlist,
    password_provider: FilePasswordProvider,
    link_consent_sealer: HmacLinkConsentSealer<FilePasswordProvider>,
    raw_key_generator: RsaRawGenerator,
    key_encryptor: Argon2Encryptor,
    signer: RsaSigner,
    prepared_signer_factory: RsaPreparedSignerFactory,
    verifier: RsaVerifier,
    http_signer: HttpSignerImpl,
    http_signature_verifier: HttpSignatureVerifierImpl,
    public_base_url: PublicBaseUrl,
    hydra_authorize_endpoint: HydraAuthorizeEndpoint,
    post_relay_inbox_enabled: bool,
    hydra_admin_client: HydraAdminClient,
    kratos_session_client: KratosSessionClient,
    kratos_admin_client: KratosAdminClient,
    assurance_records: PostgresAssuranceRecords,
    security_freeze: PostgresSecurityFreeze,
    reauth_window: ReauthWindow,
    token_issuer_url: String,
    /// Replaces the judgement of [`IdentityAdminJudge`] in a test.
    #[cfg(test)]
    identity_admin_override: Option<Arc<std::sync::atomic::AtomicBool>>,
    keto_client: KetoClient,
    image_storage: S3ImageStorage,
    profile_media_copy_gateway: NoopProfileMediaCopyGateway,
    webhook_sender: HttpWebhookSender,
    webhook_secret_cipher: AeadWebhookSecretCipher,
    turnstile_verifier: HttpTurnstileVerifier,
    email_transport: SmtpEmailTransport,
    readiness_policy: ReadinessPolicy,
    profile_delivery_sender: HttpProfileDeliverySender,
    remote_actor_resolver: HttpRemoteActorResolver,
    enforcement_probe: driver::registration_enforcement_probe::HttpKratosEnforcementProbe,
    /// The key engine of this process: start id, master key password ring, slot pools and the
    /// unlocked-key cache (shared by every clone and by the post-relay module).
    key_runtime: Arc<KeyRuntime>,
}

/// Production: https only, internal destinations refused. A `test-mode` build run by the AP E2E
/// (`AP_TEST_ALLOWED_FETCH_HOSTS` set) reaches the mock peers and the nip.io instances on loopback;
/// that construction does not exist in a normal build and cannot be selected there.
fn profile_delivery_sender() -> HttpProfileDeliverySender {
    #[cfg(feature = "test-mode")]
    if dotenvy::var("AP_TEST_ALLOWED_FETCH_HOSTS").is_ok() {
        return HttpProfileDeliverySender::allowing_insecure_loopback();
    }
    HttpProfileDeliverySender::new()
}

fn remote_actor_resolver() -> HttpRemoteActorResolver {
    #[cfg(feature = "test-mode")]
    if dotenvy::var("AP_TEST_ALLOWED_FETCH_HOSTS").is_ok() {
        return HttpRemoteActorResolver::allowing_insecure_loopback();
    }
    HttpRemoteActorResolver::new()
}

fn positive_secs_from_env(key: &str) -> Option<i64> {
    dotenvy::var(key)
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|value| *value > 0)
}

/// 鮮度の値だけ環境変数で上書きできる (既定値と根拠は docs/registration-protection-readiness.md)。
fn readiness_policy_from_env() -> ReadinessPolicy {
    let mut readiness = ReadinessPolicy::default();
    if let Some(secs) = positive_secs_from_env("REGISTRATION_PROTECTION_SUCCESS_TTL_SECS") {
        readiness.success_ttl = time::Duration::seconds(secs);
    }
    if let Some(secs) = positive_secs_from_env("REGISTRATION_PROTECTION_PROBE_MAX_AGE_SECS") {
        readiness.probe_max_age = time::Duration::seconds(secs);
    }
    readiness
}

/// `AUTH_REAUTH_WINDOW_SECS` shortens how long an identity counts as recently verified (test
/// stacks only). It can never lengthen it.
fn reauth_window_from_env() -> ReauthWindow {
    let Ok(value) = dotenvy::var("AUTH_REAUTH_WINDOW_SECS") else {
        return ReauthWindow::default();
    };
    value
        .trim()
        .parse()
        .ok()
        .and_then(ReauthWindow::from_secs)
        .unwrap_or_else(|| {
            tracing::warn!("AUTH_REAUTH_WINDOW_SECS is not within 1..=900, using 900");
            ReauthWindow::default()
        })
}

/// The public authorization endpoint a link consent can be continued at (D121): `HYDRA_ISSUER_URL`,
/// read with the same default as the JWT validation (`server/src/auth.rs`).
fn hydra_authorize_endpoint_from_env() -> HydraAuthorizeEndpoint {
    HydraAuthorizeEndpoint::from_issuer_url(
        &dotenvy::var("HYDRA_ISSUER_URL").unwrap_or_else(|_| "http://localhost:4444".to_string()),
    )
}

fn inbox_enabled(base: &str) -> error_stack::Result<bool, KernelError> {
    match dotenvy::var("POST_RELAY_INBOX_ENABLED").as_deref() {
        Err(_) | Ok("false") => Ok(false),
        Ok("true") if application::inbox_reading::valid_sender_origin(base) => Ok(true),
        _ => Err(error_stack::Report::new(KernelError::Validation).attach_printable("POST_RELAY_INBOX_ENABLED requires true/false and a normalized HTTPS PUBLIC_BASE_URL origin")),
    }
}
impl AppModule {
    pub(crate) fn post_relay_module(&self) -> crate::post_relay_worker::PostRelayModule {
        crate::post_relay_worker::PostRelayModule {
            db: self.pgpool.clone(),
            encryptor: self.key_encryptor.clone(),
            key_runtime: self.key_runtime.clone(),
            origin: self.public_base_url.clone(),
            transport: self.post_relay_transport(),
        }
    }
    fn post_relay_transport(&self) -> driver::post_relay_delivery::HttpPostRelayTransport {
        let transport = driver::post_relay_delivery::HttpPostRelayTransport::new(
            self.home_origin_policy.clone(),
        );
        // Process-level B1 outage tests use real HTTP peers. This constructor and its environment
        // switch are absent from normal builds; production retains strict HTTPS/SSRF enforcement.
        #[cfg(feature = "test-mode")]
        if let Ok(raw) = std::env::var("EMUMET_TEST_RELAY_ORIGINS") {
            if let Ok(origins) = serde_json::from_str::<Vec<String>>(&raw) {
                return transport.with_test_origins(origins);
            }
        }
        transport
    }
    pub(crate) fn inbox_module(&self) -> Self {
        let mut module = self.clone();
        module.pgpool = self.post_relay_inbox_database.clone();
        module
    }
    #[cfg(test)]
    pub(crate) fn with_inbox_database(mut self, database: PostgresDatabase) -> Self {
        self.post_relay_inbox_database = database;
        self
    }
    pub(crate) fn post_relay_inbox_enabled(&self) -> bool {
        self.post_relay_inbox_enabled
    }
    #[cfg(test)]
    pub(crate) fn with_post_relay_inbox(mut self, enabled: bool) -> Self {
        self.post_relay_inbox_enabled = enabled;
        self
    }
    #[cfg(test)]
    pub(crate) fn with_hydra_issuer_url(mut self, issuer_url: &str) -> Self {
        self.hydra_authorize_endpoint = HydraAuthorizeEndpoint::from_issuer_url(issuer_url);
        self
    }
    #[cfg(test)]
    pub(crate) fn with_public_base_url(mut self, base: &str) -> Self {
        self.public_base_url = PublicBaseUrl::new(base.to_string());
        self
    }
    pub async fn new() -> error_stack::Result<Self, KernelError> {
        let hydra_admin_url =
            dotenvy::var("HYDRA_ADMIN_URL").unwrap_or_else(|_| "http://localhost:4445".to_string());
        let kratos_public_url = dotenvy::var("KRATOS_PUBLIC_URL")
            .unwrap_or_else(|_| "http://localhost:4433".to_string());
        let kratos_admin_url = dotenvy::var("KRATOS_ADMIN_URL")
            .unwrap_or_else(|_| "http://localhost:4434/".to_string());
        let keto_read_url =
            dotenvy::var("KETO_READ_URL").unwrap_or_else(|_| "http://localhost:4466".to_string());
        let keto_write_url =
            dotenvy::var("KETO_WRITE_URL").unwrap_or_else(|_| "http://localhost:4467".to_string());
        let public_base_url =
            dotenvy::var("PUBLIC_BASE_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());

        let pgpool = PostgresDatabase::new().await?;
        // The capacity of the key engine is decided right after the migration (which
        // `PostgresDatabase::new` has applied) and before the master key versions are initialised.
        let key_runtime = KeyRuntime::new(
            Arc::new(PasswordRing::from_default_files()),
            KeyOpsPools::at_startup(),
        );
        let image_storage = S3ImageStorage::from_env().await?;
        let readiness_policy = readiness_policy_from_env();

        Ok(Self {
            home_origin_policy: driver::home_origin::HomeOriginAllowlist::from_env()?,
            post_relay_inbox_database: pgpool.inbox_intake_pool(),
            assurance_records: PostgresAssuranceRecords::new(pgpool.clone()),
            security_freeze: PostgresSecurityFreeze::new(pgpool.clone()),
            pgpool,
            password_provider: FilePasswordProvider::new(),
            link_consent_sealer: HmacLinkConsentSealer::new(FilePasswordProvider::new())
                .with_next(FilePasswordProvider::new().next_slot()),
            raw_key_generator: RsaRawGenerator,
            key_encryptor: Argon2Encryptor::default(),
            signer: RsaSigner,
            prepared_signer_factory: RsaPreparedSignerFactory,
            verifier: RsaVerifier,
            http_signer: HttpSignerImpl,
            http_signature_verifier: HttpSignatureVerifierImpl::new()?,
            post_relay_inbox_enabled: inbox_enabled(&public_base_url)?,
            public_base_url: PublicBaseUrl::new(public_base_url),
            hydra_authorize_endpoint: hydra_authorize_endpoint_from_env(),
            hydra_admin_client: HydraAdminClient::new(hydra_admin_url),
            kratos_session_client: KratosSessionClient::new(kratos_public_url),
            kratos_admin_client: KratosAdminClient::new(kratos_admin_url),
            reauth_window: reauth_window_from_env(),
            token_issuer_url: crate::auth::issuer_url_from_env(),
            #[cfg(test)]
            identity_admin_override: None,
            keto_client: KetoClient::new(keto_read_url, keto_write_url),
            image_storage,
            profile_media_copy_gateway: NoopProfileMediaCopyGateway,
            webhook_sender: HttpWebhookSender::from_env(),
            webhook_secret_cipher: AeadWebhookSecretCipher::from_env(),
            turnstile_verifier: HttpTurnstileVerifier::from_env(),
            email_transport: SmtpEmailTransport::from_env(),
            readiness_policy,
            profile_delivery_sender: profile_delivery_sender(),
            remote_actor_resolver: remote_actor_resolver(),
            enforcement_probe:
                driver::registration_enforcement_probe::HttpKratosEnforcementProbe::from_env(),
            key_runtime,
        })
    }

    #[cfg(test)]
    pub(crate) async fn new_for_test_urls(
        hydra_admin_url: String,
        kratos_public_url: String,
        keto_read_url: String,
        keto_write_url: String,
    ) -> error_stack::Result<Self, KernelError> {
        let pgpool = PostgresDatabase::new().await?;
        Self::new_for_test_database(
            pgpool,
            hydra_admin_url,
            kratos_public_url,
            keto_read_url,
            keto_write_url,
        )
        .await
    }

    /// Same test wiring on an explicit database (the P2 social graph tables are not part of the
    /// production migrations, so their tests run on an isolated database that has the fixture).
    #[cfg(test)]
    pub(crate) async fn new_for_test_database(
        pgpool: PostgresDatabase,
        hydra_admin_url: String,
        kratos_public_url: String,
        keto_read_url: String,
        keto_write_url: String,
    ) -> error_stack::Result<Self, KernelError> {
        let module = Self::new_for_test_database_without_engine(
            pgpool,
            hydra_admin_url,
            kratos_public_url,
            keto_read_url,
            keto_write_url,
        )
        .await?;
        module.start_key_engine_if_migrated().await;
        Ok(module)
    }

    /// The same wiring without starting the key engine, for a test that points the module at its
    /// own master key password with [`Self::with_password_provider`] (which starts it): starting it
    /// first on the default password files would register a version of another password.
    #[cfg(test)]
    pub(crate) async fn new_for_test_database_without_engine(
        pgpool: PostgresDatabase,
        hydra_admin_url: String,
        kratos_public_url: String,
        keto_read_url: String,
        keto_write_url: String,
    ) -> error_stack::Result<Self, KernelError> {
        let image_storage = S3ImageStorage::from_env().await?;
        let public_base_url =
            dotenvy::var("PUBLIC_BASE_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());
        let module = Self {
            home_origin_policy: driver::home_origin::HomeOriginAllowlist::from_env()?,
            post_relay_inbox_database: pgpool.inbox_intake_pool(),
            assurance_records: PostgresAssuranceRecords::new(pgpool.clone()),
            security_freeze: PostgresSecurityFreeze::new(pgpool.clone()),
            pgpool,
            password_provider: FilePasswordProvider::new(),
            link_consent_sealer: HmacLinkConsentSealer::new(FilePasswordProvider::new())
                .with_next(FilePasswordProvider::new().next_slot()),
            raw_key_generator: RsaRawGenerator,
            key_encryptor: Argon2Encryptor::default(),
            signer: RsaSigner,
            prepared_signer_factory: RsaPreparedSignerFactory,
            verifier: RsaVerifier,
            http_signer: HttpSignerImpl,
            http_signature_verifier: HttpSignatureVerifierImpl::new()?,
            post_relay_inbox_enabled: inbox_enabled(&public_base_url)?,
            public_base_url: PublicBaseUrl::new(public_base_url),
            hydra_authorize_endpoint: hydra_authorize_endpoint_from_env(),
            hydra_admin_client: HydraAdminClient::new(hydra_admin_url),
            // A fake Kratos serves the public and the admin API from one address.
            kratos_admin_client: KratosAdminClient::new(kratos_public_url.clone()),
            kratos_session_client: KratosSessionClient::new(kratos_public_url),
            reauth_window: ReauthWindow::default(),
            token_issuer_url: crate::auth::issuer_url_from_env(),
            identity_admin_override: None,
            keto_client: KetoClient::new(keto_read_url, keto_write_url),
            image_storage,
            profile_media_copy_gateway: NoopProfileMediaCopyGateway,
            webhook_sender: HttpWebhookSender::disabled(),
            webhook_secret_cipher: AeadWebhookSecretCipher::not_configured(),
            turnstile_verifier: HttpTurnstileVerifier::new(
                driver::registration_protection::turnstile::TurnstileSettings::from_source(
                    &driver::registration_protection::EnvSource::new(),
                ),
            ),
            email_transport: SmtpEmailTransport::new(SmtpSettings::from_source(
                &driver::registration_protection::EnvSource::new(),
            )),
            readiness_policy: ReadinessPolicy::default(),
            profile_delivery_sender: HttpProfileDeliverySender::new(),
            remote_actor_resolver: HttpRemoteActorResolver::new(),
            enforcement_probe:
                driver::registration_enforcement_probe::HttpKratosEnforcementProbe::new(vec![
                    driver::registration_enforcement_probe::ProbeTargetSettings {
                        public_url: "http://localhost:65535/".to_string(),
                        admin_url: "http://localhost:65535/".to_string(),
                    },
                ]),
            key_runtime: KeyRuntime::new(
                Arc::new(PasswordRing::from_default_files()),
                KeyOpsPools::new(2),
            ),
        };
        Ok(module)
    }

    /// Starts the key engine (initialises the master key versions when the database has none,
    /// then observes) on a database that already has the key tables. A test database that is
    /// created before those migrations (the cutover rehearsals) is left alone until it is migrated
    /// and [`Self::restart_key_engine`] is called; a missing password file is reported and skipped
    /// so that a test that never signs does not need one.
    #[cfg(test)]
    async fn start_key_engine_if_migrated(&self) {
        use kernel::interfaces::database::DatabaseConnection;
        let migrated: bool = match self.pgpool.connection().await {
            Ok(mut connection) => {
                sqlx::query_scalar("SELECT to_regclass('master_key_state') IS NOT NULL")
                    .fetch_one(&mut *connection)
                    .await
                    .unwrap_or(false)
            }
            Err(_) => false,
        };
        if !migrated {
            return;
        }
        if let Err(report) = application::key_ops::observer::start_key_engine(self).await {
            eprintln!("the key engine did not start in this test module: {report:?}");
        }
    }

    /// Starts the key engine after the test has migrated its database.
    #[cfg(test)]
    pub(crate) async fn restart_key_engine(&self) -> error_stack::Result<(), KernelError> {
        application::key_ops::observer::start_key_engine(self).await
    }

    #[cfg(test)]
    pub(crate) fn with_registration_fixture(
        mut self,
        source: &driver::registration_protection::EnvSource,
        siteverify: &str,
    ) -> Self {
        self.turnstile_verifier = HttpTurnstileVerifier::new(
            driver::registration_protection::turnstile::TurnstileSettings::from_source(source),
        )
        .with_test_base_url(siteverify);
        self.email_transport =
            SmtpEmailTransport::new(SmtpSettings::from_source_allowing_plaintext(source));
        self.enforcement_probe =
            driver::registration_enforcement_probe::HttpKratosEnforcementProbe::new(vec![
                driver::registration_enforcement_probe::ProbeTargetSettings {
                    public_url: "http://127.0.0.1:19433/".into(),
                    admin_url: "http://127.0.0.1:19434/".into(),
                },
            ]);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_enforcement_probe(
        mut self,
        probe: driver::registration_enforcement_probe::HttpKratosEnforcementProbe,
    ) -> Self {
        self.enforcement_probe = probe;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_webhook_sender(mut self, webhook_sender: HttpWebhookSender) -> Self {
        self.webhook_sender = webhook_sender;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_webhook_secret_cipher(
        mut self,
        webhook_secret_cipher: AeadWebhookSecretCipher,
    ) -> Self {
        self.webhook_secret_cipher = webhook_secret_cipher;
        self
    }

    /// Test wiring: point the module at another (isolated) database, e.g. a per-test database with all production migrations.
    #[cfg(test)]
    pub(crate) fn with_database(mut self, database: PostgresDatabase) -> Self {
        self.post_relay_inbox_database = database.inbox_intake_pool();
        self.pgpool = database;
        self
    }

    /// Test wiring: outbound Profile delivery / actor resolution that may reach loopback fake peers.
    #[cfg(test)]
    pub(crate) fn with_loopback_profile_delivery(mut self) -> Self {
        self.profile_delivery_sender = HttpProfileDeliverySender::allowing_insecure_loopback();
        self.remote_actor_resolver = HttpRemoteActorResolver::allowing_insecure_loopback();
        self
    }

    /// Points the module at another master key password file and starts the key engine on it
    /// (initialises the master key versions of the database when it has none, then observes).
    #[cfg(test)]
    pub(crate) async fn with_password_provider(
        mut self,
        password_provider: FilePasswordProvider,
    ) -> Self {
        self.link_consent_sealer = HmacLinkConsentSealer::new(password_provider.clone())
            .with_next(password_provider.next_slot());
        let (secrets, fallback) = password_provider.paths();
        self.key_runtime = KeyRuntime::new(
            Arc::new(PasswordRing::with_paths(secrets, fallback)),
            KeyOpsPools::new(2),
        );
        self.password_provider = password_provider;
        self.start_key_engine_if_migrated().await;
        self
    }

    #[cfg(test)]
    pub(crate) async fn new_for_oauth2_test(
        hydra_admin_url: String,
        kratos_public_url: String,
    ) -> error_stack::Result<Self, KernelError> {
        let keto_read_url =
            dotenvy::var("KETO_READ_URL").unwrap_or_else(|_| "http://localhost:4466".to_string());
        let keto_write_url =
            dotenvy::var("KETO_WRITE_URL").unwrap_or_else(|_| "http://localhost:4467".to_string());
        Self::new_for_test_urls(
            hydra_admin_url,
            kratos_public_url,
            keto_read_url,
            keto_write_url,
        )
        .await
    }
}

kernel::impl_database_delegation!(AppModule, pgpool, PostgresDatabase);

impl DependOnPasswordProvider for AppModule {
    type PasswordProvider = FilePasswordProvider;
    fn password_provider(&self) -> &Self::PasswordProvider {
        &self.password_provider
    }
}

impl DependOnRawKeyGenerator for AppModule {
    type RawKeyGenerator = RsaRawGenerator;
    fn raw_key_generator(&self) -> &Self::RawKeyGenerator {
        &self.raw_key_generator
    }
}

impl DependOnKeyEncryptor for AppModule {
    type KeyEncryptor = Argon2Encryptor;
    fn key_encryptor(&self) -> &Self::KeyEncryptor {
        &self.key_encryptor
    }
}

impl DependOnSigner for AppModule {
    type Signer = RsaSigner;
    fn signer(&self) -> &Self::Signer {
        &self.signer
    }
}

impl DependOnPreparedSignerFactory for AppModule {
    type PreparedSignerFactory = RsaPreparedSignerFactory;
    fn prepared_signer_factory(&self) -> &Self::PreparedSignerFactory {
        &self.prepared_signer_factory
    }
}

impl DependOnSignatureVerifier for AppModule {
    type SignatureVerifier = RsaVerifier;
    fn signature_verifier(&self) -> &Self::SignatureVerifier {
        &self.verifier
    }
}

impl DependOnOAuth2FlowGateway for AppModule {
    type OAuth2FlowGateway = HydraAdminClient;
    fn oauth2_flow_gateway(&self) -> &Self::OAuth2FlowGateway {
        &self.hydra_admin_client
    }
}

impl DependOnIdentitySessionVerifier for AppModule {
    type IdentitySessionVerifier = KratosSessionClient;
    fn identity_session_verifier(&self) -> &Self::IdentitySessionVerifier {
        &self.kratos_session_client
    }
}

impl DependOnAssuranceSessionReader for AppModule {
    type AssuranceSessionReader = KratosSessionClient;
    fn assurance_session_reader(&self) -> &Self::AssuranceSessionReader {
        &self.kratos_session_client
    }
}

impl DependOnIdentityCredentialReader for AppModule {
    type IdentityCredentialReader = KratosAdminClient;
    fn identity_credential_reader(&self) -> &Self::IdentityCredentialReader {
        &self.kratos_admin_client
    }
}

impl DependOnRegisteredIdentifierLookup for AppModule {
    type RegisteredIdentifierLookup = KratosAdminClient;
    fn registered_identifier_lookup(&self) -> &Self::RegisteredIdentifierLookup {
        &self.kratos_admin_client
    }
}

impl DependOnSecurityFreeze for AppModule {
    type SecurityFreeze = PostgresSecurityFreeze;
    fn security_freeze(&self) -> &Self::SecurityFreeze {
        &self.security_freeze
    }
}

impl DependOnAssuranceRecords for AppModule {
    type AssuranceRecords = PostgresAssuranceRecords;
    fn assurance_records(&self) -> &Self::AssuranceRecords {
        &self.assurance_records
    }
}

impl DependOnPasskeyCredentialReader for AppModule {
    type PasskeyCredentialReader = KratosAdminClient;
    fn passkey_credential_reader(&self) -> &Self::PasskeyCredentialReader {
        &self.kratos_admin_client
    }
}

impl DependOnTotpRegistrationReader for AppModule {
    type TotpRegistrationReader = KratosAdminClient;
    fn totp_registration_reader(&self) -> &Self::TotpRegistrationReader {
        &self.kratos_admin_client
    }
}

impl DependOnSecondStepRemover for AppModule {
    type SecondStepRemover = KratosAdminClient;
    fn second_step_remover(&self) -> &Self::SecondStepRemover {
        &self.kratos_admin_client
    }
}

impl IdentityAdminJudge for AppModule {
    async fn is_admin(&self, identity_id: &str) -> error_stack::Result<bool, KernelError> {
        #[cfg(test)]
        if let Some(admin) = &self.identity_admin_override {
            return Ok(admin.load(std::sync::atomic::Ordering::SeqCst));
        }
        application::service::auth_settings::identity_is_admin(
            self,
            &self.token_issuer_url,
            identity_id,
        )
        .await
    }
}

impl DependOnIdentityAdminJudge for AppModule {
    type IdentityAdminJudge = Self;
    fn identity_admin_judge(&self) -> &Self::IdentityAdminJudge {
        self
    }
}

impl DependOnReauthWindow for AppModule {
    fn reauth_window(&self) -> ReauthWindow {
        self.reauth_window
    }
}

impl DependOnPermissionChecker for AppModule {
    type PermissionChecker = KetoClient;
    fn permission_checker(&self) -> &Self::PermissionChecker {
        &self.keto_client
    }
}

impl DependOnPermissionWriter for AppModule {
    type PermissionWriter = KetoClient;
    fn permission_writer(&self) -> &Self::PermissionWriter {
        &self.keto_client
    }
}

impl DependOnHttpSigner for AppModule {
    type HttpSigner = HttpSignerImpl;
    fn http_signer(&self) -> &Self::HttpSigner {
        &self.http_signer
    }
}

impl DependOnHttpSignatureVerifier for AppModule {
    type HttpSignatureVerifier = HttpSignatureVerifierImpl;
    fn http_signature_verifier(&self) -> &Self::HttpSignatureVerifier {
        &self.http_signature_verifier
    }
}

impl DependOnPublicBaseUrl for AppModule {
    fn public_base_url(&self) -> &PublicBaseUrl {
        &self.public_base_url
    }
}

impl DependOnHydraAuthorizeEndpoint for AppModule {
    fn hydra_authorize_endpoint(&self) -> &HydraAuthorizeEndpoint {
        &self.hydra_authorize_endpoint
    }
}

impl kernel::interfaces::storage::DependOnImageStorage for AppModule {
    type ImageStorage = S3ImageStorage;

    fn image_storage(&self) -> &Self::ImageStorage {
        &self.image_storage
    }
}

impl kernel::interfaces::storage::DependOnProfileMediaCopyGateway for AppModule {
    type ProfileMediaCopyGateway = NoopProfileMediaCopyGateway;

    fn profile_media_copy_gateway(&self) -> &Self::ProfileMediaCopyGateway {
        &self.profile_media_copy_gateway
    }
}

impl DependOnWebhookSender for AppModule {
    type WebhookSender = HttpWebhookSender;

    fn webhook_sender(&self) -> &Self::WebhookSender {
        &self.webhook_sender
    }
}

impl DependOnWebhookSecretCipher for AppModule {
    type WebhookSecretCipher = AeadWebhookSecretCipher;

    fn webhook_secret_cipher(&self) -> &Self::WebhookSecretCipher {
        &self.webhook_secret_cipher
    }
}

impl DependOnTurnstileVerifier for AppModule {
    type TurnstileVerifier = HttpTurnstileVerifier;

    fn turnstile_verifier(&self) -> &Self::TurnstileVerifier {
        &self.turnstile_verifier
    }
}

impl DependOnEmailTransport for AppModule {
    type EmailTransport = SmtpEmailTransport;

    fn email_transport(&self) -> &Self::EmailTransport {
        &self.email_transport
    }
}

impl kernel::interfaces::repository::DependOnAuthMailTransport for AppModule {
    type AuthMailTransport = SmtpEmailTransport;

    fn auth_mail_transport(&self) -> &Self::AuthMailTransport {
        &self.email_transport
    }
}

impl DependOnRegistrationProtectionPolicy for AppModule {
    fn readiness_policy(&self) -> ReadinessPolicy {
        self.readiness_policy
    }
}

impl DependOnProfileDeliverySender for AppModule {
    type ProfileDeliverySender = HttpProfileDeliverySender;

    fn profile_delivery_sender(&self) -> &Self::ProfileDeliverySender {
        &self.profile_delivery_sender
    }
}

impl DependOnRemoteActorResolver for AppModule {
    type RemoteActorResolver = HttpRemoteActorResolver;

    fn remote_actor_resolver(&self) -> &Self::RemoteActorResolver {
        &self.remote_actor_resolver
    }
}

impl kernel::interfaces::repository::DependOnRegistrationEnforcementProbeClient for AppModule {
    type RegistrationEnforcementProbeClient =
        driver::registration_enforcement_probe::HttpKratosEnforcementProbe;
    fn registration_enforcement_probe_client(&self) -> &Self::RegistrationEnforcementProbeClient {
        &self.enforcement_probe
    }
}

impl DependOnKeyRuntime for AppModule {
    fn key_runtime(&self) -> &Arc<KeyRuntime> {
        &self.key_runtime
    }
}

impl kernel::interfaces::home_link::DependOnHomeOriginPolicy for AppModule {
    type HomeOriginPolicy = driver::home_origin::HomeOriginAllowlist;
    fn home_origin_policy(&self) -> &Self::HomeOriginPolicy {
        &self.home_origin_policy
    }
}

#[cfg(test)]
impl AppModule {
    pub(crate) fn with_home_origin_policy(
        mut self,
        policy: driver::home_origin::HomeOriginAllowlist,
    ) -> Self {
        self.home_origin_policy = policy;
        self
    }
}

impl DependOnLinkGrantRevoker for AppModule {
    type LinkGrantRevoker = HydraAdminClient;
    fn link_grant_revoker(&self) -> &Self::LinkGrantRevoker {
        &self.hydra_admin_client
    }
}

impl DependOnLinkConsentSealer for AppModule {
    type LinkConsentSealer = HmacLinkConsentSealer<FilePasswordProvider>;
    fn link_consent_sealer(&self) -> &Self::LinkConsentSealer {
        &self.link_consent_sealer
    }
}

#[cfg(test)]
impl AppModule {
    pub(crate) fn with_oauth2_endpoints(
        mut self,
        hydra_admin_url: String,
        kratos_public_url: String,
    ) -> Self {
        self.hydra_admin_client = HydraAdminClient::new(hydra_admin_url);
        self.kratos_admin_client = KratosAdminClient::new(kratos_public_url.clone());
        self.kratos_session_client = KratosSessionClient::new(kratos_public_url);
        self
    }

    /// The issuer whose access token holders [`IdentityAdminJudge`] looks for.
    pub(crate) fn with_token_issuer(mut self, issuer_url: &str) -> Self {
        self.token_issuer_url = issuer_url.to_string();
        self
    }

    pub(crate) fn with_reauth_window(mut self, window: ReauthWindow) -> Self {
        self.reauth_window = window;
        self
    }

    pub(crate) fn with_identity_admin_judge(
        mut self,
        admin: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.identity_admin_override = Some(admin);
        self
    }

    /// For a real Kratos, whose admin API has its own address.
    pub(crate) fn with_kratos_admin_url(mut self, kratos_admin_url: String) -> Self {
        self.kratos_admin_client = KratosAdminClient::new(kratos_admin_url);
        self
    }
}

#[cfg(test)]
mod key_runtime_tests {
    use super::*;

    /// PL-d: one key runtime per process. The module, its clones and the post-relay module share
    /// the same slot pools and the same signing-key cache.
    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn the_module_and_the_post_relay_module_share_one_key_runtime() {
        let module = AppModule::new_for_test_urls(
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
        )
        .await
        .expect("AppModule init (is DATABASE_URL set?)");
        let relay = module.post_relay_module();
        let clone = module.clone();

        assert!(Arc::ptr_eq(module.key_runtime(), &relay.key_runtime));
        assert!(Arc::ptr_eq(module.key_runtime(), clone.key_runtime()));
        assert!(Arc::ptr_eq(
            module.key_runtime().pools(),
            relay.key_runtime.pools()
        ));
    }

    /// The start-up decision is made once, before anything is initialised, and the pools carry it.
    #[test]
    fn the_start_up_capacity_is_decided_and_carried_by_the_pools() {
        let pools = KeyOpsPools::at_startup();
        let capacity = pools.capacity().expect("decided at start-up");

        assert!(capacity.concurrency >= 1);
        assert_eq!(pools.key_capacity(), capacity.concurrency);
        assert_eq!(pools.decrypt_capacity(), 2);
    }
}
