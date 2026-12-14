//! Cancels a link's unsent private / unclassified bodies when its private setting is turned off
//! (and, with the same accounting, the migration that moved old links to "private off").
use super::*;

/// The caller's transaction holds the Account, Profile and relationship gates and the link row.
/// A body whose send is already authorized may still complete; its job is removed (as for an
/// unlink, an authorized send is allowed to finish).
pub(in crate::database::postgres) async fn cancel_unsent_private(
    c: &mut PostgresConnection,
    link: &str,
    generation: i64,
    profile: i64,
    owner: i64,
) -> error_stack::Result<u64, KernelError> {
    tx(c)?;
    let receipts: Vec<String> = sqlx::query_scalar(
        "SELECT receipt FROM post_relay_bodies WHERE link_id=$1 AND generation=$2 AND audience_private IS DISTINCT FROM false ORDER BY seq",
    )
    .bind(link)
    .bind(generation)
    .fetch_all(&mut **c)
    .await
    .convert_error()?;
    if receipts.is_empty() {
        return Ok(0);
    }
    let gate = Gate {
        profile,
        owner,
        active: false,
        actor: false,
        links: vec![],
    };
    if !STORE.existing_quota(c, &gate).await? {
        return Err(Report::new(KernelError::Internal)
            .attach_printable("post relay missing quota for stored bodies"));
    }
    let mut cancelled = 0u64;
    for receipt in &receipts {
        if let Some(job) = STORE.job(c, receipt).await? {
            if let Some(operation) = &job.operation_id {
                sqlx::query("UPDATE post_relay_operations SET cancelled=cancelled+1 WHERE id=$1")
                    .bind(operation)
                    .execute(&mut **c)
                    .await
                    .convert_error()?;
            }
            STORE.remove_body(c, &job).await?;
            cancelled += 1;
            continue;
        }
        let bytes: Option<i64> = sqlx::query_scalar(
            "SELECT logical_bytes FROM post_relay_bodies WHERE receipt=$1 FOR UPDATE",
        )
        .bind(receipt)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?;
        let Some(bytes) = bytes else { continue };
        STORE.delta(c, profile, -1, -bytes, 0, 0).await?;
        STORE.usage(c, link, -1, -bytes, 0).await?;
        sqlx::query("DELETE FROM post_relay_bodies WHERE receipt=$1")
            .bind(receipt)
            .execute(&mut **c)
            .await
            .convert_error()?;
        sqlx::query("DELETE FROM post_relay_link_usage WHERE link_id=$1 AND body_count=0")
            .bind(link)
            .execute(&mut **c)
            .await
            .convert_error()?;
        cancelled += 1;
    }
    sqlx::query("UPDATE post_relay_counters SET cancelled=cancelled+$1 WHERE singleton")
        .bind(cancelled as i64)
        .execute(&mut **c)
        .await
        .convert_error()?;
    Ok(cancelled)
}
