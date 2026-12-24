//! K2-09 (E1-V 6.2): the key lifecycle against a real Mastodon and a real Iceshrimp.
//!
//! The same Profile rotates its key through K0, K1 (normal), K2 (immediate) and K3 (bulk) while the
//! peer follows it and it follows the peer; after each switch the peer's own database must hold the
//! new `keyId` with the public key that Emumet publishes, and what Emumet sends is signed with it.
//! The scenario and what it publishes are in `support/key_rotation.rs`.
//!
//! Run by the `key-rotation-e2e` job of `.github/workflows/key-lifecycle.yml` through
//!   EMUMET_E2E_SUITE=key-rotation bash e2e/run-ap-e2e.sh
//! and by hand with
//!   EMUMET_E2E_EXTERNAL_SERVER=1 cargo test -p server --test e2e_ap_key_rotation -- \
//!     --ignored --exact key_rotation_mastodon --test-threads=1

#[allow(dead_code)]
mod support;

use support::key_rotation::{run_and_report, PeerKind};
use support::mastodon_setup;

#[tokio::test]
#[ignore]
async fn key_rotation_mastodon() {
    mastodon_setup::require_ap_e2e_external_server("K2-09 (Mastodon)");
    run_and_report(PeerKind::Mastodon).await;
}

#[tokio::test]
#[ignore]
async fn key_rotation_iceshrimp() {
    support::iceshrimp_setup::require_ap_e2e_external_server("K2-09 (Iceshrimp)");
    run_and_report(PeerKind::Iceshrimp).await;
}

mod helpers {
    use super::support::key_rotation::{
        key_id_text, parse_key_rows, same_public_key, Failure, PeerKind, Progress, Reason,
    };
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::pkcs8::EncodePublicKey;
    use rsa::pkcs8::LineEnding;

    #[test]
    fn a_public_key_is_the_same_in_spki_and_pkcs1_and_differs_from_another_key() {
        let mut rng = rand::thread_rng();
        let first = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let second = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let spki = first
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let pkcs1 = first.to_public_key().to_pkcs1_pem(LineEnding::LF).unwrap();
        let other = second
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        assert!(same_public_key(&spki, &pkcs1));
        assert!(same_public_key(&spki, &spki));
        assert!(!same_public_key(&spki, &other));
        assert!(!same_public_key(&spki, "not a key"));
    }

    #[test]
    fn the_rows_of_a_peer_are_read_with_the_lines_of_the_key_restored() {
        let rows = parse_key_rows(
            "https://emumet.example/ap/profiles/a#key-x|f|AAAA~BBBB~\nhttps://emumet.example/ap/profiles/a#key-y|-|CCCC~",
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].key_id, "https://emumet.example/ap/profiles/a#key-x");
        assert_eq!(rows[0].revoked.as_deref(), Some("f"));
        assert_eq!(rows[0].pem, "AAAA\nBBBB\n");
        assert_eq!(rows[1].revoked, None);
        assert!(parse_key_rows("garbage without separators").is_empty());
    }

    #[test]
    fn only_a_well_formed_key_id_is_published() {
        let good = "https://emumet.127.0.0.1.nip.io/ap/profiles/AbC-_1#key-Zz_9-";
        assert_eq!(key_id_text(good), good);
        assert_eq!(
            key_id_text("https://emumet.example/ap/instance#key-0a1b"),
            "https://emumet.example/ap/instance#key-0a1b"
        );
        for bad in [
            "https://emumet.example/ap/profiles/a",
            "ftp://emumet.example/a#key-x",
            "https://emumet.example/a#key-x y",
            "https://emumet.example/a#key-x\nsecret=482915",
            "482915",
        ] {
            assert_eq!(key_id_text(bad), "invalid", "{bad:?}");
        }
    }

    #[test]
    fn the_evidence_of_a_failure_names_the_stage_and_an_enumerated_reason_only() {
        let progress = Progress::new(PeerKind::Iceshrimp);
        progress.fail(&Failure {
            stage: 3,
            reason: Reason::KeyMismatch,
        });
        let json = progress.json();
        assert_eq!(json["version"], 1);
        assert_eq!(json["peer"], "iceshrimp");
        assert_eq!(json["peer_image_tag"], "v2026.5.1");
        assert_eq!(json["failed_stage"], 3);
        assert_eq!(json["failed_reason"], "key_mismatch");
        assert_eq!(json["stages"][0]["result"], "failed");
        assert_eq!(json["stages"][0]["reason"], "key_mismatch");
        assert!(json["keys"]["k0"].is_null());
    }
}
