//! 送信 worker と掃除。1 秒ごとに poll し、プロセスごとに同時に最大 4 件を扱う。lease は 1 件ずつ取る。
//! 送信できない設定 (SMTP・From・`AUTH_MAIL_SITE_HOST` のどれかがない) の間は lease を取らない。

use application::service::auth_mail::{
    deliver_leased_auth_mail, lease_next_auth_mail, run_auth_mail_cleanup, AuthMailDeps,
    LeaseOutcome,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{watch, Semaphore},
    time::Instant,
};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
pub(crate) const MAX_IN_FLIGHT: usize = 4;

pub(crate) async fn run<T: AuthMailDeps>(deps: Arc<T>, mut stop: watch::Receiver<bool>) {
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT));
    let mut next_cleanup = Instant::now();
    loop {
        tokio::select! {
            () = tokio::time::sleep(POLL_INTERVAL) => {}
            _ = stop.changed() => {}
        }
        if *stop.borrow() {
            return;
        }
        if Instant::now() >= next_cleanup {
            let stop_flag = stop.clone();
            if run_auth_mail_cleanup(&*deps, move || *stop_flag.borrow())
                .await
                .is_err()
            {
                tracing::warn!("auth mail cleanup failed; it will be retried");
            }
            next_cleanup = Instant::now() + CLEANUP_INTERVAL;
        }
        poll_once(&deps, &slots).await;
    }
}

/// 空いている枠の数だけ lease を取り、取れた行を別 task で送る。
pub(crate) async fn poll_once<T: AuthMailDeps>(deps: &Arc<T>, slots: &Arc<Semaphore>) {
    loop {
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            return;
        };
        match lease_next_auth_mail(&**deps).await {
            Ok(LeaseOutcome::Idle) => return,
            Ok(LeaseOutcome::Settled) => continue,
            Ok(LeaseOutcome::Leased(leased)) => {
                let deps = deps.clone();
                tokio::spawn(async move {
                    if deliver_leased_auth_mail(&*deps, leased).await.is_err() {
                        tracing::warn!("auth mail result could not be recorded");
                    }
                    drop(slot);
                });
            }
            Err(_) => {
                tracing::warn!("auth mail lease failed");
                return;
            }
        }
    }
}
