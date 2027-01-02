use crate::key_ops::observer::{observe_once, start_key_engine};
use crate::key_ops::pool::KeyOpsPools;
use crate::key_ops::runtime::{DependOnKeyRuntime, KeyRuntime};
use driver::crypto::{
    Argon2Encryptor, Argon2Params, PasswordRing, RsaPreparedSignerFactory, RsaRawGenerator,
    RsaVerifier,
};
use driver::database::isolated_db::IsolatedDatabase;
use driver::database::PostgresDatabase;
use kernel::interfaces::config::{DependOnPublicBaseUrl, PublicBaseUrl};
use kernel::interfaces::crypto::{
    DependOnKeyEncryptor, DependOnRawKeyGenerator, MasterKeyRing, RawKeyGenerator, RawKeyPair,
    SigningAlgorithm,
};
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::read_model::{
    AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
};
use kernel::prelude::entity::{AccountId, ProfileId};
use kernel::test_utils::{AccountBuilder, ProfileBuilder};
use kernel::KernelError;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;
use zeroize::Zeroizing;

pub const BASE: &str = "https://emumet.example";

/// Cheap Argon2 parameters for the encryption of the key material in these tests.
pub fn cheap_encryptor() -> Argon2Encryptor {
    Argon2Encryptor::new(Argon2Params {
        memory_cost: 64,
        time_cost: 1,
        parallelism: 1,
    })
}

/// An RSA pair that is generated once per test binary and handed out again and again.
pub struct FixedRawGenerator {
    pair: &'static (String, Vec<u8>),
    delay: Duration,
    hold: Option<(Arc<Notify>, Mutex<Receiver<()>>)>,
}

fn shared_pair() -> &'static (String, Vec<u8>) {
    static PAIR: OnceLock<(String, Vec<u8>)> = OnceLock::new();
    PAIR.get_or_init(|| {
        let raw = RsaRawGenerator
            .generate_raw()
            .expect("generate the shared pair");
        (raw.public_key_pem.clone(), raw.private_key_pem.to_vec())
    })
}

impl FixedRawGenerator {
    pub fn new() -> Self {
        Self::slow(Duration::ZERO)
    }

    /// A generator whose generation takes `delay` (it runs on the key pool, outside any
    /// transaction).
    pub fn slow(delay: Duration) -> Self {
        Self {
            pair: shared_pair(),
            delay,
            hold: None,
        }
    }

    /// A generator that stops inside every generation: the `Notify` fires when one has started,
    /// and it goes on when the test sends on the `Sender` or drops it (as a failing test does).
    pub fn held() -> (Self, Arc<Notify>, Sender<()>) {
        let started = Arc::new(Notify::new());
        let (release, released) = std::sync::mpsc::channel();
        let mut generator = Self::new();
        generator.hold = Some((started.clone(), Mutex::new(released)));
        (generator, started, release)
    }
}

impl RawKeyGenerator for FixedRawGenerator {
    fn generate_raw(&self) -> error_stack::Result<RawKeyPair, KernelError> {
        std::thread::sleep(self.delay);
        if let Some((started, released)) = &self.hold {
            started.notify_one();
            // wait-ok: only an upper bound that turns a deadlock into a failure; the test releases.
            let end = released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(60));
            assert_ne!(end, Err(RecvTimeoutError::Timeout), "never released");
        }
        Ok(RawKeyPair {
            public_key_pem: self.pair.0.clone(),
            private_key_pem: Zeroizing::new(self.pair.1.clone()),
            algorithm: SigningAlgorithm::Rsa3072,
        })
    }

    fn algorithm(&self) -> SigningAlgorithm {
        SigningAlgorithm::Rsa3072
    }
}

/// One process: its own runtime, password ring and caches on the shared database.
#[derive(Clone)]
pub struct TestModule {
    pub database: PostgresDatabase,
    pub key_runtime: Arc<KeyRuntime>,
    pub ring: Arc<PasswordRing>,
    raw_key_generator: Arc<FixedRawGenerator>,
    key_encryptor: Arc<Argon2Encryptor>,
    signer_factory: Arc<RsaPreparedSignerFactory>,
    verifier: RsaVerifier,
    public_base_url: PublicBaseUrl,
}

kernel::impl_database_delegation!(TestModule, database, PostgresDatabase);

impl DependOnKeyRuntime for TestModule {
    fn key_runtime(&self) -> &Arc<KeyRuntime> {
        &self.key_runtime
    }
}

impl DependOnRawKeyGenerator for TestModule {
    type RawKeyGenerator = FixedRawGenerator;
    fn raw_key_generator(&self) -> &Self::RawKeyGenerator {
        self.raw_key_generator.as_ref()
    }
}

impl DependOnKeyEncryptor for TestModule {
    type KeyEncryptor = Argon2Encryptor;
    fn key_encryptor(&self) -> &Self::KeyEncryptor {
        self.key_encryptor.as_ref()
    }
}

impl kernel::interfaces::crypto::DependOnPreparedSignerFactory for TestModule {
    type PreparedSignerFactory = RsaPreparedSignerFactory;
    fn prepared_signer_factory(&self) -> &Self::PreparedSignerFactory {
        self.signer_factory.as_ref()
    }
}

impl kernel::interfaces::crypto::DependOnSignatureVerifier for TestModule {
    type SignatureVerifier = RsaVerifier;
    fn signature_verifier(&self) -> &Self::SignatureVerifier {
        &self.verifier
    }
}

impl DependOnPublicBaseUrl for TestModule {
    fn public_base_url(&self) -> &PublicBaseUrl {
        &self.public_base_url
    }
}

impl TestModule {
    /// The versions this process can see after its last observation.
    pub fn visible(&self) -> Vec<i64> {
        self.ring
            .visible_versions()
            .into_iter()
            .map(|version| version.get())
            .collect()
    }

    pub async fn observe(&self) {
        observe_once(self).await.expect("observation");
    }

    pub async fn start(&self) -> error_stack::Result<(), KernelError> {
        start_key_engine(self).await
    }
}

pub struct Env {
    pub iso: IsolatedDatabase,
}

impl Env {
    pub async fn new() -> Self {
        kernel::ensure_generator_initialized();
        Self {
            iso: IsolatedDatabase::create().await,
        }
    }

    /// A process that can read `current` and `next` (`None` is an absent file). It has not
    /// started yet.
    pub fn process(&self, current: Option<&[u8]>, next: Option<&[u8]>) -> TestModule {
        self.process_with(current, next, FixedRawGenerator::new())
    }

    pub fn process_with(
        &self,
        current: Option<&[u8]>,
        next: Option<&[u8]>,
        generator: FixedRawGenerator,
    ) -> TestModule {
        let ring = Arc::new(PasswordRing::fixed(current.unwrap_or_default().to_vec()));
        ring.set_current(current.map(<[u8]>::to_vec));
        ring.set_next(next.map(<[u8]>::to_vec));
        TestModule {
            database: self.iso.database.clone(),
            key_runtime: KeyRuntime::new(ring.clone(), KeyOpsPools::new(2)),
            ring,
            raw_key_generator: Arc::new(generator),
            key_encryptor: Arc::new(cheap_encryptor()),
            signer_factory: Arc::new(RsaPreparedSignerFactory),
            verifier: RsaVerifier,
            public_base_url: PublicBaseUrl::new(BASE.to_string()),
        }
    }

    /// A process that has started (initialised the versions when there were none, observed).
    pub async fn started(&self, current: Option<&[u8]>, next: Option<&[u8]>) -> TestModule {
        let module = self.process(current, next);
        module.start().await.expect("the key engine starts");
        module
    }

    /// Registers a master key password version for `password` and returns its id. It does not
    /// become the write version.
    pub async fn register_version(&self, module: &TestModule, password: &[u8]) -> i64 {
        let salt = [7u8; 16];
        let fingerprint = module.ring.fingerprint(password, &salt).unwrap();
        sqlx::query_scalar(
            "INSERT INTO master_key_versions (id, salt, fingerprint) \
             VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM master_key_versions), $1, $2) RETURNING id",
        )
        .bind(salt.to_vec())
        .bind(fingerprint)
        .fetch_one(&self.iso.pool)
        .await
        .unwrap()
    }

    /// Makes `version` the version new ciphertext is written under (gen +1).
    pub async fn set_write_version(&self, version: i64) {
        sqlx::query("UPDATE master_key_state SET write_version = $1, gen = gen + 1")
            .bind(version)
            .execute(&self.iso.pool)
            .await
            .unwrap();
    }

    /// A personal Account with its Profile (no key yet).
    pub async fn seed_profile(&self, module: &TestModule) -> (ProfileId, String) {
        let mut conn = self.iso.database.connection().await.unwrap();
        let account_id = AccountId::default();
        let account = AccountBuilder::new()
            .id(account_id.clone())
            .name(format!("key-test-{}", account_id.as_ref()))
            .build();
        module
            .account_read_model()
            .create(&mut conn, &account)
            .await
            .unwrap();
        let profile = ProfileBuilder::new().account_id(account_id).build();
        module
            .profile_read_model()
            .create_initial_personal_account_profile(&mut conn, &profile)
            .await
            .unwrap();
        (profile.id().clone(), profile.nanoid().as_ref().to_string())
    }

    pub async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(&self.iso.pool)
            .await
            .unwrap()
    }

    pub async fn write_version(&self) -> Option<i64> {
        sqlx::query_scalar("SELECT write_version FROM master_key_state")
            .fetch_one(&self.iso.pool)
            .await
            .unwrap()
    }

    /// The open notifications of a kind: `(target, reason)`.
    pub async fn open_notifications(&self, kind: &str) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT target, reason FROM key_notifications \
             WHERE kind = $1 AND resolved_at IS NULL ORDER BY target",
        )
        .bind(kind)
        .fetch_all(&self.iso.pool)
        .await
        .unwrap()
    }

    /// Steps around the immutability triggers to simulate a damaged or an old database.
    pub async fn damage(&self, table: &str, sql: &str) {
        let mut connection = self.iso.pool.acquire().await.unwrap();
        sqlx::query(&format!("ALTER TABLE {table} DISABLE TRIGGER USER"))
            .execute(&mut *connection)
            .await
            .unwrap();
        sqlx::query(sql).execute(&mut *connection).await.unwrap();
        sqlx::query(&format!("ALTER TABLE {table} ENABLE TRIGGER USER"))
            .execute(&mut *connection)
            .await
            .unwrap();
    }
}
