use crate::kratos::KratosRegistrationFlowDirectory;
use application::instance_identity::{DependOnInstanceKeyCache, InstanceKeyCache};
use driver::crypto::{
    Argon2Encryptor, FilePasswordProvider, Rsa2048PreparedSignerFactory, Rsa2048RawGenerator,
    Rsa2048Signer, Rsa2048Verifier,
};
use driver::database::PostgresDatabase;
use driver::http_signing::{HttpSignatureVerifierImpl, HttpSignerImpl};
use driver::hydra::HydraAdminClient;
use driver::keto::KetoClient;
use driver::kratos::KratosSessionClient;
use driver::link_consent_seal::HmacLinkConsentSealer;
use driver::profile_delivery::{HttpProfileDeliverySender, HttpRemoteActorResolver};
#[cfg(test)]
use driver::registration_protection::SmtpSettings;
use driver::registration_protection::{HttpTurnstileVerifier, SmtpEmailTransport};
use driver::storage::{NoopProfileMediaCopyGateway, S3ImageStorage};
use driver::webhook::{AeadWebhookSecretCipher, HttpWebhookSender};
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
    DependOnEmailTransport, DependOnProfileDeliverySender, DependOnRegistrationFlowDirectory,
    DependOnRegistrationProtectionPolicy, DependOnRemoteActorResolver, DependOnTurnstileVerifier,
    DependOnWebhookSecretCipher, DependOnWebhookSender,
};
use kernel::prelude::entity::{EmailChallengePolicy, ReadinessPolicy};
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
    raw_key_generator: Rsa2048RawGenerator,
    key_encryptor: Argon2Encryptor,
    signer: Rsa2048Signer,
    prepared_signer_factory: Rsa2048PreparedSignerFactory,
    verifier: Rsa2048Verifier,
    http_signer: HttpSignerImpl,
    http_signature_verifier: HttpSignatureVerifierImpl,
    public_base_url: PublicBaseUrl,
    hydra_authorize_endpoint: HydraAuthorizeEndpoint,
    post_relay_inbox_enabled: bool,
    hydra_admin_client: HydraAdminClient,
    kratos_session_client: KratosSessionClient,
    keto_client: KetoClient,
    image_storage: S3ImageStorage,
    profile_media_copy_gateway: NoopProfileMediaCopyGateway,
    webhook_sender: HttpWebhookSender,
    webhook_secret_cipher: AeadWebhookSecretCipher,
    turnstile_verifier: HttpTurnstileVerifier,
    email_transport: SmtpEmailTransport,
    registration_flow_directory: KratosRegistrationFlowDirectory,
    readiness_policy: ReadinessPolicy,
    email_challenge_policy: EmailChallengePolicy,
    profile_delivery_sender: HttpProfileDeliverySender,
    remote_actor_resolver: HttpRemoteActorResolver,
    enforcement_probe: driver::registration_enforcement_probe::HttpKratosEnforcementProbe,
    /// Unlocked instance signing key of this process (bounded, TTL; shared by every clone).
    instance_key_cache: Arc<InstanceKeyCache>,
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

/// 鮮度・TTL・rate limit のうち運用で調整する値だけ環境変数で上書きできる (既定値と根拠は
/// docs/registration-protection-readiness.md)。
fn registration_protection_policies_from_env() -> (ReadinessPolicy, EmailChallengePolicy) {
    let mut readiness = ReadinessPolicy::default();
    if let Some(secs) = positive_secs_from_env("REGISTRATION_PROTECTION_SUCCESS_TTL_SECS") {
        readiness.success_ttl = time::Duration::seconds(secs);
    }
    if let Some(secs) = positive_secs_from_env("REGISTRATION_PROTECTION_PROBE_MAX_AGE_SECS") {
        readiness.probe_max_age = time::Duration::seconds(secs);
    }
    let mut email = EmailChallengePolicy::default();
    if let Some(secs) = positive_secs_from_env("REGISTRATION_PROOF_REUSE_WINDOW_SECS") {
        email.proof_reuse_window = time::Duration::seconds(secs);
    }
    if let Some(limit) = positive_secs_from_env("REGISTRATION_EMAIL_MAX_PER_SOURCE_HOUR") {
        email.limits.source_per_hour = limit;
    }
    (readiness, email)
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
            cache: self.instance_key_cache.clone(),
            password: self.password_provider.clone(),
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
        let keto_read_url =
            dotenvy::var("KETO_READ_URL").unwrap_or_else(|_| "http://localhost:4466".to_string());
        let keto_write_url =
            dotenvy::var("KETO_WRITE_URL").unwrap_or_else(|_| "http://localhost:4467".to_string());
        let public_base_url =
            dotenvy::var("PUBLIC_BASE_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());

        let pgpool = PostgresDatabase::new().await?;
        let image_storage = S3ImageStorage::from_env().await?;
        let (readiness_policy, email_challenge_policy) =
            registration_protection_policies_from_env();
        let registration_flow_directory = KratosRegistrationFlowDirectory::new(&kratos_public_url);

        Ok(Self {
            home_origin_policy: driver::home_origin::HomeOriginAllowlist::from_env()?,
            post_relay_inbox_database: pgpool.inbox_intake_pool(),
            pgpool,
            password_provider: FilePasswordProvider::new(),
            link_consent_sealer: HmacLinkConsentSealer::new(FilePasswordProvider::new()),
            raw_key_generator: Rsa2048RawGenerator,
            key_encryptor: Argon2Encryptor::default(),
            signer: Rsa2048Signer,
            prepared_signer_factory: Rsa2048PreparedSignerFactory,
            verifier: Rsa2048Verifier,
            http_signer: HttpSignerImpl,
            http_signature_verifier: HttpSignatureVerifierImpl::new()?,
            post_relay_inbox_enabled: inbox_enabled(&public_base_url)?,
            public_base_url: PublicBaseUrl::new(public_base_url),
            hydra_authorize_endpoint: hydra_authorize_endpoint_from_env(),
            hydra_admin_client: HydraAdminClient::new(hydra_admin_url),
            kratos_session_client: KratosSessionClient::new(kratos_public_url),
            keto_client: KetoClient::new(keto_read_url, keto_write_url),
            image_storage,
            profile_media_copy_gateway: NoopProfileMediaCopyGateway,
            webhook_sender: HttpWebhookSender::from_env(),
            webhook_secret_cipher: AeadWebhookSecretCipher::from_env(),
            turnstile_verifier: HttpTurnstileVerifier::from_env(),
            email_transport: SmtpEmailTransport::from_env(),
            registration_flow_directory,
            readiness_policy,
            email_challenge_policy,
            profile_delivery_sender: profile_delivery_sender(),
            remote_actor_resolver: remote_actor_resolver(),
            enforcement_probe:
                driver::registration_enforcement_probe::HttpKratosEnforcementProbe::from_env(),
            instance_key_cache: Arc::new(InstanceKeyCache::default()),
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
        let image_storage = S3ImageStorage::from_env().await?;
        let public_base_url =
            dotenvy::var("PUBLIC_BASE_URL").unwrap_or_else(|_| "http://localhost:8080".to_string());
        let registration_flow_directory = KratosRegistrationFlowDirectory::new(&kratos_public_url);
        Ok(Self {
            home_origin_policy: driver::home_origin::HomeOriginAllowlist::from_env()?,
            post_relay_inbox_database: pgpool.inbox_intake_pool(),
            pgpool,
            password_provider: FilePasswordProvider::new(),
            link_consent_sealer: HmacLinkConsentSealer::new(FilePasswordProvider::new()),
            raw_key_generator: Rsa2048RawGenerator,
            key_encryptor: Argon2Encryptor::default(),
            signer: Rsa2048Signer,
            prepared_signer_factory: Rsa2048PreparedSignerFactory,
            verifier: Rsa2048Verifier,
            http_signer: HttpSignerImpl,
            http_signature_verifier: HttpSignatureVerifierImpl::new()?,
            post_relay_inbox_enabled: inbox_enabled(&public_base_url)?,
            public_base_url: PublicBaseUrl::new(public_base_url),
            hydra_authorize_endpoint: hydra_authorize_endpoint_from_env(),
            hydra_admin_client: HydraAdminClient::new(hydra_admin_url),
            kratos_session_client: KratosSessionClient::new(kratos_public_url),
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
            registration_flow_directory,
            readiness_policy: ReadinessPolicy::default(),
            email_challenge_policy: EmailChallengePolicy::default(),
            profile_delivery_sender: HttpProfileDeliverySender::new(),
            remote_actor_resolver: HttpRemoteActorResolver::new(),
            enforcement_probe:
                driver::registration_enforcement_probe::HttpKratosEnforcementProbe::new(vec![
                    driver::registration_enforcement_probe::ProbeTargetSettings {
                        public_url: "http://localhost:65535/".to_string(),
                        admin_url: "http://localhost:65535/".to_string(),
                    },
                ]),
            instance_key_cache: Arc::new(InstanceKeyCache::default()),
        })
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

    #[cfg(test)]
    pub(crate) fn with_password_provider(
        mut self,
        password_provider: FilePasswordProvider,
    ) -> Self {
        self.link_consent_sealer = HmacLinkConsentSealer::new(password_provider.clone());
        self.password_provider = password_provider;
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
    type RawKeyGenerator = Rsa2048RawGenerator;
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
    type Signer = Rsa2048Signer;
    fn signer(&self) -> &Self::Signer {
        &self.signer
    }
}

impl DependOnPreparedSignerFactory for AppModule {
    type PreparedSignerFactory = Rsa2048PreparedSignerFactory;
    fn prepared_signer_factory(&self) -> &Self::PreparedSignerFactory {
        &self.prepared_signer_factory
    }
}

impl DependOnSignatureVerifier for AppModule {
    type SignatureVerifier = Rsa2048Verifier;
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

impl DependOnRegistrationFlowDirectory for AppModule {
    type RegistrationFlowDirectory = KratosRegistrationFlowDirectory;

    fn registration_flow_directory(&self) -> &Self::RegistrationFlowDirectory {
        &self.registration_flow_directory
    }
}

impl DependOnRegistrationProtectionPolicy for AppModule {
    fn readiness_policy(&self) -> ReadinessPolicy {
        self.readiness_policy
    }

    fn email_challenge_policy(&self) -> EmailChallengePolicy {
        self.email_challenge_policy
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

impl DependOnInstanceKeyCache for AppModule {
    fn instance_key_cache(&self) -> &InstanceKeyCache {
        &self.instance_key_cache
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
        self.kratos_session_client = KratosSessionClient::new(kratos_public_url);
        self
    }
}
