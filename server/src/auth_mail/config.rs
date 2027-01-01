use driver::registration_protection::{ProcessEnv, ValueSource};
use std::net::{IpAddr, SocketAddr};

pub const ENV_LISTEN: &str = "AUTH_MAIL_COURIER_LISTEN";
pub const ENV_COURIER_SECRET: &str = "AUTH_MAIL_COURIER_SECRET";
pub const ENV_COURIER_SECRET_FILE: &str = "AUTH_MAIL_COURIER_SECRET_FILE";
pub const ENV_PERMIT_SECRET: &str = "AUTH_MAIL_PERMIT_SECRET";
pub const ENV_PERMIT_SECRET_FILE: &str = "AUTH_MAIL_PERMIT_SECRET_FILE";
pub const ENV_COURIER_PEERS: &str = "AUTH_MAIL_COURIER_ALLOWED_PEERS";
pub const ENV_PERMIT_PEERS: &str = "AUTH_MAIL_PERMIT_ALLOWED_PEERS";
pub const ENV_SETTINGS_HOOK_SECRET: &str = "AUTH_SETTINGS_HOOK_SECRET";
pub const ENV_SETTINGS_HOOK_SECRET_FILE: &str = "AUTH_SETTINGS_HOOK_SECRET_FILE";
pub const ENV_SETTINGS_HOOK_PEERS: &str = "AUTH_SETTINGS_HOOK_ALLOWED_PEERS";
/// Read only to refuse a settings hook secret that is also the registration guard's.
const ENV_GUARD_SECRET: &str = "REGISTRATION_HOOK_SECRET";
const ENV_GUARD_SECRET_FILE: &str = "REGISTRATION_HOOK_SECRET_FILE";

/// Deliberately not Debug: contains the authentication secrets.
pub struct AuthMailConfig {
    pub listen: SocketAddr,
    pub courier_secret: String,
    pub permit_secret: String,
    pub courier_peers: Vec<IpAddr>,
    pub permit_peers: Vec<IpAddr>,
    /// `None` leaves the settings hook route out, so Kratos cannot persist a passkey change.
    pub settings_hook_secret: Option<String>,
    pub settings_hook_peers: Vec<IpAddr>,
}

impl AuthMailConfig {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        Self::from_source(&ProcessEnv)
    }

    /// secret の変数がすべて未設定なら `Ok(None)` (listener を起動しない)。
    /// どれかが設定されていて、不足・不正・同じ値なら `Err` (listener を起動しない)。
    /// settings の hook の secret は任意で、なければ hook の経路を置かない。
    pub fn from_source(source: &dyn ValueSource) -> Result<Option<Self>, &'static str> {
        let secret_names = [
            ENV_COURIER_SECRET,
            ENV_COURIER_SECRET_FILE,
            ENV_PERMIT_SECRET,
            ENV_PERMIT_SECRET_FILE,
            ENV_SETTINGS_HOOK_SECRET,
            ENV_SETTINGS_HOOK_SECRET_FILE,
        ];
        if secret_names.iter().all(|name| source.get(name).is_none()) {
            return Ok(None);
        }
        let courier_secret = load_secret(
            source,
            ENV_COURIER_SECRET,
            ENV_COURIER_SECRET_FILE,
            "auth mail courier secret",
        )?;
        let permit_secret = load_secret(
            source,
            ENV_PERMIT_SECRET,
            ENV_PERMIT_SECRET_FILE,
            "auth mail permit secret",
        )?;
        if courier_secret == permit_secret {
            return Err("The courier secret and the permit secret must differ");
        }
        let settings_hook_secret = settings_hook_secret(source, &courier_secret, &permit_secret)?;
        let settings_hook_peers = match settings_hook_secret {
            Some(_) => peers(source, ENV_SETTINGS_HOOK_PEERS)?,
            None => Vec::new(),
        };
        let listen = source
            .get(ENV_LISTEN)
            .unwrap_or_else(|| "127.0.0.1:8082".into())
            .parse()
            .map_err(|_| "Invalid auth mail listen address")?;
        Ok(Some(Self {
            listen,
            courier_secret,
            permit_secret,
            courier_peers: peers(source, ENV_COURIER_PEERS)?,
            permit_peers: peers(source, ENV_PERMIT_PEERS)?,
            settings_hook_secret,
            settings_hook_peers,
        }))
    }
}

fn settings_hook_secret(
    source: &dyn ValueSource,
    courier_secret: &str,
    permit_secret: &str,
) -> Result<Option<String>, &'static str> {
    if source.get(ENV_SETTINGS_HOOK_SECRET).is_none()
        && source.get(ENV_SETTINGS_HOOK_SECRET_FILE).is_none()
    {
        return Ok(None);
    }
    let secret = load_secret(
        source,
        ENV_SETTINGS_HOOK_SECRET,
        ENV_SETTINGS_HOOK_SECRET_FILE,
        "auth settings hook secret",
    )?;
    // The guard reports its own configuration errors; an unreadable secret cannot be shared.
    let guard_secret = load_secret(
        source,
        ENV_GUARD_SECRET,
        ENV_GUARD_SECRET_FILE,
        "registration hook secret",
    )
    .ok();
    if secret == courier_secret || secret == permit_secret || guard_secret.as_ref() == Some(&secret)
    {
        return Err("The settings hook secret must differ from every other hook secret");
    }
    Ok(Some(secret))
}

fn load_secret(
    source: &dyn ValueSource,
    value_name: &str,
    file_name: &str,
    _label: &'static str,
) -> Result<String, &'static str> {
    let secret = match (source.get(value_name), source.get(file_name)) {
        (Some(secret), None) => secret,
        (None, Some(path)) => {
            std::fs::read_to_string(&path).map_err(|_| "Cannot read an auth mail secret file")?
        }
        _ => return Err("Set exactly one source for each auth mail secret"),
    };
    let secret = secret.trim().to_string();
    if secret.len() < 32 || !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("An auth mail secret must contain at least 32 visible ASCII bytes");
    }
    Ok(secret)
}

fn peers(source: &dyn ValueSource, name: &str) -> Result<Vec<IpAddr>, &'static str> {
    let raw = source.get(name).unwrap_or_else(|| "127.0.0.1,::1".into());
    let peers: Vec<IpAddr> = raw
        .split(',')
        .map(|value| value.trim().parse())
        .collect::<Result<_, _>>()
        .map_err(|_| "Invalid auth mail peer allowlist")?;
    if peers.is_empty() {
        return Err("The auth mail peer allowlist cannot be empty");
    }
    Ok(peers)
}
