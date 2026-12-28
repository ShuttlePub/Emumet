//! A software passkey authenticator for the Kratos browser flows: ES256, `none` attestation,
//! relying party `localhost`.
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const RP_ID: &str = "localhost";
/// User present and user verified.
const FLAGS_ASSERTION: u8 = 0x01 | 0x04;
/// ... and attested credential data.
const FLAGS_REGISTRATION: u8 = FLAGS_ASSERTION | 0x40;

pub struct Passkey {
    key: EcdsaKeyPair,
    credential_id: [u8; 16],
    user_handle: String,
    counter: u32,
}

fn cbor_head(out: &mut Vec<u8>, major: u8, length: usize) {
    let major = major << 5;
    match length {
        0..=23 => out.push(major | length as u8),
        24..=255 => out.extend([major | 24, length as u8]),
        _ => {
            out.push(major | 25);
            out.extend((length as u16).to_be_bytes());
        }
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": kind,
        "challenge": challenge,
        "origin": super::ORIGIN,
        "crossOrigin": false,
    }))
    .unwrap()
}

impl Passkey {
    /// Answers `passkey_create_data`; returns the value for `passkey_register` /
    /// `passkey_settings_register`.
    pub fn create(create_data: &str) -> (Self, String) {
        let options: Value = serde_json::from_str(create_data).unwrap();
        let options = if options["credentialOptions"].is_object() {
            &options["credentialOptions"]["publicKey"]
        } else {
            &options["publicKey"]
        };
        let random = SystemRandom::new();
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref(), &random)
                .unwrap();
        let mut credential_id = [0; 16];
        random.fill(&mut credential_id).unwrap();
        let passkey = Self {
            key,
            credential_id,
            user_handle: options["user"]["id"].as_str().unwrap().to_string(),
            counter: 0,
        };
        let client = client_data("webauthn.create", options["challenge"].as_str().unwrap());

        // COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        let point = passkey.key.public_key().as_ref();
        let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
        cbor_bytes(&mut cose, &point[1..33]);
        cose.push(0x22);
        cbor_bytes(&mut cose, &point[33..65]);

        let mut auth_data = passkey.authenticator_data(FLAGS_REGISTRATION);
        auth_data.extend([0; 16]); // AAGUID
        auth_data.extend((passkey.credential_id.len() as u16).to_be_bytes());
        auth_data.extend(passkey.credential_id);
        auth_data.extend(cose);

        let mut attestation = Vec::new();
        cbor_head(&mut attestation, 5, 3);
        cbor_text(&mut attestation, "fmt");
        cbor_text(&mut attestation, "none");
        cbor_text(&mut attestation, "attStmt");
        cbor_head(&mut attestation, 5, 0);
        cbor_text(&mut attestation, "authData");
        cbor_bytes(&mut attestation, &auth_data);

        let id = B64.encode(passkey.credential_id);
        let value = json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "attestationObject": B64.encode(attestation),
                "clientDataJSON": B64.encode(client),
            },
        })
        .to_string();
        (passkey, value)
    }

    /// Answers `passkey_challenge`; returns the value for `passkey_login`.
    pub fn assert(&mut self, challenge_data: &str) -> String {
        let options: Value = serde_json::from_str(challenge_data).unwrap();
        let client = client_data(
            "webauthn.get",
            options["publicKey"]["challenge"].as_str().unwrap(),
        );
        self.counter += 1;
        let auth_data = self.authenticator_data(FLAGS_ASSERTION);
        let mut signed = auth_data.clone();
        signed.extend(Sha256::digest(&client));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        let id = B64.encode(self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(auth_data),
                "clientDataJSON": B64.encode(client),
                "signature": B64.encode(signature.as_ref()),
                "userHandle": self.user_handle,
            },
        })
        .to_string()
    }

    fn authenticator_data(&self, flags: u8) -> Vec<u8> {
        let mut data = Sha256::digest(RP_ID.as_bytes()).to_vec();
        data.push(flags);
        data.extend(self.counter.to_be_bytes());
        data
    }
}
