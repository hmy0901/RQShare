//! UKEY2 authenticated key exchange state machine, 4-digit PIN derivation,
//! and AES-256-CBC / HMAC-SHA256 `SecureMessage` encrypted channel.
//!
//! Strictly implements Google's official UKEY2 + D2DConnectionContextV1 + SecureMessage
//! wire specification for full interoperability with Android Quick Share / Nearby Share:
//!
//! 1. `DHS = SHA-256(ECDH_P256(priv, peer_pub))`
//! 2. `auth_string = HKDF-SHA256(salt = b"UKEY2 v1 auth", ikm = DHS, info = M1 || M2, len = 32)`
//! 3. `next_secret = HKDF-SHA256(salt = b"UKEY2 v1 next", ikm = DHS, info = M1 || M2, len = 32)`
//! 4. `d2d_client_key = HKDF-SHA256(salt = SHA-256("D2D"), ikm = next_secret, info = b"client", len = 32)`
//!    `d2d_server_key = HKDF-SHA256(salt = SHA-256("D2D"), ikm = next_secret, info = b"server", len = 32)`
//! 5. Four independent SecureMessage keys (with `sm_salt = SHA-256("SecureMessage")`):
//!    - `client_enc_key = HKDF-SHA256(salt = sm_salt, ikm = d2d_client_key, info = b"ENC:2", len = 32)`
//!    - `client_sig_key = HKDF-SHA256(salt = sm_salt, ikm = d2d_client_key, info = b"SIG:1", len = 32)`
//!    - `server_enc_key = HKDF-SHA256(salt = sm_salt, ikm = d2d_server_key, info = b"ENC:2", len = 32)`
//!    - `server_sig_key = HKDF-SHA256(salt = sm_salt, ikm = d2d_server_key, info = b"SIG:1", len = 32)`

use crate::error::{Result, RqShareError};
use crate::proto::securegcm::{
    self, ukey2_client_init::CipherCommitment, ukey2_message, DeviceToDeviceMessage, GcmMetadata,
    Ukey2ClientFinished, Ukey2ClientInit, Ukey2HandshakeCipher, Ukey2Message, Ukey2ServerInit,
};
use crate::proto::securemessage::{
    EcP256PublicKey, EncScheme, GenericPublicKey, Header, HeaderAndBody, PublicKeyType,
    SecureMessage, SigScheme,
};
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use prost::Message;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// UKEY2 protocol version used by Nearby Connections / Quick Share.
pub const UKEY2_VERSION: i32 = 1;

/// Next-protocol identifier negotiated during UKEY2 for Quick Share.
pub const NEXT_PROTOCOL_AES_256_CBC_HMAC_SHA256: &str = "AES_256_CBC-HMAC_SHA256";

/// Standard D2DConnectionContextV1 HKDF salt (`SHA-256("D2D")`).
pub const D2D_SALT: [u8; 32] = [
    0x82, 0xAA, 0x55, 0xA0, 0xD3, 0x97, 0xF8, 0x83, 0x46, 0xCA, 0x1C, 0xEE, 0x8D, 0x39, 0x09, 0xB9,
    0x5F, 0x13, 0xFA, 0x7D, 0xEB, 0x1D, 0x4A, 0xB3, 0x83, 0x76, 0xB8, 0x25, 0x6D, 0xA8, 0x55, 0x10,
];

/// Standard SecureMessage HKDF salt (`SHA-256("SecureMessage")`).
pub const SECURE_MESSAGE_SALT: [u8; 32] = [
    0xBF, 0x9D, 0x2A, 0x53, 0xC6, 0x36, 0x16, 0xD7, 0x5D, 0xB0, 0xA7, 0x16, 0x5B, 0x91, 0xC1, 0xEF,
    0x73, 0xE5, 0x37, 0xF2, 0x42, 0x74, 0x05, 0xFA, 0x23, 0x61, 0x0A, 0x4B, 0xE6, 0x57, 0x64, 0x2E,
];

/// Role in the UKEY2 handshake (determines directional encryption/HMAC keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    /// Initiator / Sender (connects over TCP, sends `Ukey2ClientInit`).
    Client,
    /// Responder / Receiver (accepts TCP connection, sends `Ukey2ServerInit`).
    Server,
}

/// Complete set of 4 directional keys + auth string derived from a UKEY2 handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedKeySchedule {
    pub auth_string: [u8; 32],
    pub next_secret: [u8; 32],
    pub d2d_client_key: [u8; 32],
    pub d2d_server_key: [u8; 32],
    pub client_enc_key: [u8; 32],
    pub client_sig_key: [u8; 32],
    pub server_enc_key: [u8; 32],
    pub server_sig_key: [u8; 32],
}

/// Completed UKEY2 handshake session containing derived verification PIN and encrypted channel.
pub struct Ukey2Session {
    pub auth_string: [u8; 32],
    pub pin_code: String,
    pub channel: SecureChannel,
}

/// Derive Google Nearby Share / Quick Share's exact 4-digit verification PIN
/// from the 32-byte UKEY2 `auth_string` (signed-byte polynomial hash modulo 9973).
pub fn derive_pin_code(auth_string: &[u8]) -> String {
    const HASH_MODULO: i32 = 9973;
    const HASH_BASE_MULTIPLIER: i32 = 31;

    let mut hash: i32 = 0;
    let mut multiplier: i32 = 1;

    for &byte in auth_string {
        let signed = byte as i8 as i32;
        hash = (hash + signed * multiplier) % HASH_MODULO;
        multiplier = (multiplier * HASH_BASE_MULTIPLIER) % HASH_MODULO;
    }

    format!("{:04}", hash.abs())
}

/// Perform RFC 5869 HKDF-SHA256 returning a 32-byte derived key.
fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| RqShareError::Crypto("HKDF-SHA256 expand failed".into()))?;
    Ok(okm)
}

/// Derive the full UKEY2 + D2D + SecureMessage 4-key schedule from `DHS = SHA-256(shared_secret)`
/// and the raw serialized `Ukey2Message` frames `client_init_raw` (`M_1`) and `server_init_raw` (`M_2`).
pub fn derive_key_schedule_from_dhs(
    dhs: &[u8; 32],
    client_init_raw: &[u8],
    server_init_raw: &[u8],
) -> Result<DerivedKeySchedule> {
    let mut transcript = Vec::with_capacity(client_init_raw.len() + server_init_raw.len());
    transcript.extend_from_slice(client_init_raw);
    transcript.extend_from_slice(server_init_raw);

    // UKEY2 v1 spec: raw UTF-8 strings "UKEY2 v1 auth" and "UKEY2 v1 next" are used directly as HKDF salts.
    let auth_string = hkdf_sha256_32(b"UKEY2 v1 auth", dhs, &transcript)?;
    let next_secret = hkdf_sha256_32(b"UKEY2 v1 next", dhs, &transcript)?;

    // D2DConnectionContextV1: derive directional master keys with salt = SHA-256("D2D").
    let d2d_client_key = hkdf_sha256_32(&D2D_SALT, &next_secret, b"client")?;
    let d2d_server_key = hkdf_sha256_32(&D2D_SALT, &next_secret, b"server")?;

    // SecureMessage: derive 4 independent keys (Client/Server x ENC:2/SIG:1) with salt = SHA-256("SecureMessage").
    let client_enc_key = hkdf_sha256_32(&SECURE_MESSAGE_SALT, &d2d_client_key, b"ENC:2")?;
    let client_sig_key = hkdf_sha256_32(&SECURE_MESSAGE_SALT, &d2d_client_key, b"SIG:1")?;
    let server_enc_key = hkdf_sha256_32(&SECURE_MESSAGE_SALT, &d2d_server_key, b"ENC:2")?;
    let server_sig_key = hkdf_sha256_32(&SECURE_MESSAGE_SALT, &d2d_server_key, b"SIG:1")?;

    Ok(DerivedKeySchedule {
        auth_string,
        next_secret,
        d2d_client_key,
        d2d_server_key,
        client_enc_key,
        client_sig_key,
        server_enc_key,
        server_sig_key,
    })
}

/// Encode a 32-byte big-endian unsigned integer into Java `BigInteger.toByteArray()`
/// signed two's complement representation as required by UKEY2 `EcP256PublicKey`.
fn encode_twos_complement(coord: &[u8]) -> Vec<u8> {
    let first_nonzero = coord.iter().position(|&b| b != 0).unwrap_or(coord.len());
    if first_nonzero == coord.len() {
        return vec![0];
    }
    let slice = &coord[first_nonzero..];
    if slice[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(slice.len() + 1);
        out.push(0x00);
        out.extend_from_slice(slice);
        out
    } else {
        slice.to_vec()
    }
}

/// Decode a UKEY2 two's complement `EcP256PublicKey` coordinate into a fixed 32-byte big-endian array.
fn decode_twos_complement_32(bytes: &[u8]) -> Result<[u8; 32]> {
    let trimmed = if bytes.len() == 33 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if trimmed.len() > 32 {
        return Err(RqShareError::Handshake(format!(
            "Invalid P-256 coordinate length: {} bytes",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    let offset = 32 - trimmed.len();
    out[offset..].copy_from_slice(trimmed);
    Ok(out)
}

fn encode_generic_public_key(public_key: &PublicKey) -> Vec<u8> {
    let encoded = public_key.to_encoded_point(false);
    let x = encode_twos_complement(encoded.x().expect("uncompressed P-256 point has x"));
    let y = encode_twos_complement(encoded.y().expect("uncompressed P-256 point has y"));

    let gpk = GenericPublicKey {
        r#type: PublicKeyType::EcP256 as i32,
        ec_p256_public_key: Some(EcP256PublicKey { x, y }),
    };
    gpk.encode_to_vec()
}

fn decode_generic_public_key(bytes: &[u8]) -> Result<PublicKey> {
    let gpk = GenericPublicKey::decode(bytes)?;
    if gpk.r#type != PublicKeyType::EcP256 as i32 {
        return Err(RqShareError::Handshake(format!(
            "Unsupported UKEY2 public key type: {}",
            gpk.r#type
        )));
    }
    let ec = gpk
        .ec_p256_public_key
        .ok_or_else(|| RqShareError::Handshake("Missing EcP256PublicKey".into()))?;
    let x = decode_twos_complement_32(&ec.x)?;
    let y = decode_twos_complement_32(&ec.y)?;

    let point = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
    Option::from(PublicKey::from_encoded_point(&point))
        .ok_or_else(|| RqShareError::Handshake("Invalid P-256 public key point".into()))
}

fn derive_session(
    role: HandshakeRole,
    secret: EphemeralSecret,
    peer_public_key: &PublicKey,
    client_init_raw: &[u8],
    server_init_raw: &[u8],
) -> Result<Ukey2Session> {
    let shared = secret.diffie_hellman(peer_public_key);
    let dhs_digest = Sha256::digest(shared.raw_secret_bytes());
    let mut dhs = [0u8; 32];
    dhs.copy_from_slice(&dhs_digest);

    let schedule = derive_key_schedule_from_dhs(&dhs, client_init_raw, server_init_raw)?;
    let pin_code = derive_pin_code(&schedule.auth_string);
    let channel = SecureChannel::from_schedule(&schedule, role);

    Ok(Ukey2Session {
        auth_string: schedule.auth_string,
        pin_code,
        channel,
    })
}

/// Client-side UKEY2 state machine.
pub struct Ukey2ClientHandshake {
    secret: EphemeralSecret,
    client_init_raw: Vec<u8>,
    client_finished_raw: Vec<u8>,
}

impl Ukey2ClientHandshake {
    /// Step 1 (Client): Generate ephemeral P-256 keypair, precompute `Ukey2ClientFinished`,
    /// commit to its SHA-512 hash inside `Ukey2ClientInit`, and return `(state, client_init_bytes)`.
    pub fn initiate() -> (Self, Vec<u8>) {
        let mut rng = rand::thread_rng();
        let secret = EphemeralSecret::random(&mut rng);
        let public_key = PublicKey::from(&secret);

        let client_finished = Ukey2ClientFinished {
            public_key: Some(encode_generic_public_key(&public_key)),
        };
        let client_finished_msg = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientFinish as i32),
            message_data: Some(client_finished.encode_to_vec()),
        };
        let client_finished_raw = client_finished_msg.encode_to_vec();
        let commitment = Sha512::digest(&client_finished_raw).to_vec();

        let mut random = vec![0u8; 32];
        rng.fill_bytes(&mut random);

        let client_init = Ukey2ClientInit {
            version: Some(UKEY2_VERSION),
            random: Some(random),
            cipher_commitments: vec![CipherCommitment {
                handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
                commitment: Some(commitment),
            }],
            next_protocol: Some(NEXT_PROTOCOL_AES_256_CBC_HMAC_SHA256.to_string()),
        };
        let client_init_msg = Ukey2Message {
            message_type: Some(ukey2_message::Type::ClientInit as i32),
            message_data: Some(client_init.encode_to_vec()),
        };
        let client_init_raw = client_init_msg.encode_to_vec();

        (
            Self {
                secret,
                client_init_raw: client_init_raw.clone(),
                client_finished_raw,
            },
            client_init_raw,
        )
    }

    /// Step 2 (Client): Process `Ukey2ServerInit`, return `(client_finished_bytes, Ukey2Session)`.
    pub fn process_server_init(self, server_init_raw: &[u8]) -> Result<(Vec<u8>, Ukey2Session)> {
        let msg = Ukey2Message::decode(server_init_raw)?;
        if msg.message_type != Some(ukey2_message::Type::ServerInit as i32) {
            return Err(RqShareError::Handshake(format!(
                "Expected SERVER_INIT, got {:?}",
                msg.message_type
            )));
        }

        let data = msg
            .message_data
            .ok_or_else(|| RqShareError::Handshake("Missing SERVER_INIT message_data".into()))?;
        let server_init = Ukey2ServerInit::decode(data.as_slice())?;

        if server_init.version != Some(UKEY2_VERSION) {
            return Err(RqShareError::Handshake(format!(
                "Unsupported UKEY2 version: {:?}",
                server_init.version
            )));
        }
        if server_init.handshake_cipher != Some(Ukey2HandshakeCipher::P256Sha512 as i32) {
            return Err(RqShareError::Handshake(format!(
                "Unsupported UKEY2 cipher: {:?}",
                server_init.handshake_cipher
            )));
        }
        let server_random = server_init
            .random
            .as_deref()
            .ok_or_else(|| RqShareError::Handshake("Missing server random".into()))?;
        if server_random.len() != 32 {
            return Err(RqShareError::Handshake(format!(
                "Invalid server random length: {}",
                server_random.len()
            )));
        }

        let pub_bytes = server_init
            .public_key
            .as_deref()
            .ok_or_else(|| RqShareError::Handshake("Missing server public_key".into()))?;
        let peer_pub = decode_generic_public_key(pub_bytes)?;

        let session = derive_session(
            HandshakeRole::Client,
            self.secret,
            &peer_pub,
            &self.client_init_raw,
            server_init_raw,
        )?;

        Ok((self.client_finished_raw, session))
    }
}

/// Server-side UKEY2 state machine.
pub struct Ukey2ServerHandshake {
    secret: EphemeralSecret,
    client_init_raw: Vec<u8>,
    server_init_raw: Vec<u8>,
    expected_commitment: Vec<u8>,
}

impl Ukey2ServerHandshake {
    /// Step 1 (Server): Process `Ukey2ClientInit`, validate cipher commitment & next_protocol,
    /// generate ephemeral P-256 keypair, and return `(state, server_init_bytes)`.
    pub fn process_client_init(client_init_raw: &[u8]) -> Result<(Self, Vec<u8>)> {
        let msg = Ukey2Message::decode(client_init_raw)?;
        if msg.message_type != Some(ukey2_message::Type::ClientInit as i32) {
            return Err(RqShareError::Handshake(format!(
                "Expected CLIENT_INIT, got {:?}",
                msg.message_type
            )));
        }

        let data = msg
            .message_data
            .ok_or_else(|| RqShareError::Handshake("Missing CLIENT_INIT message_data".into()))?;
        let client_init = Ukey2ClientInit::decode(data.as_slice())?;

        if client_init.version != Some(UKEY2_VERSION) {
            return Err(RqShareError::Handshake(format!(
                "Unsupported UKEY2 version: {:?}",
                client_init.version
            )));
        }
        if client_init.random.as_deref().map_or(0, |r| r.len()) != 32 {
            return Err(RqShareError::Handshake(
                "Invalid client random length".into(),
            ));
        }
        if client_init.next_protocol.as_deref() != Some(NEXT_PROTOCOL_AES_256_CBC_HMAC_SHA256) {
            return Err(RqShareError::Handshake(format!(
                "Unsupported next_protocol: {:?}",
                client_init.next_protocol
            )));
        }

        let commitment = client_init
            .cipher_commitments
            .iter()
            .find(|c| c.handshake_cipher == Some(Ukey2HandshakeCipher::P256Sha512 as i32))
            .and_then(|c| c.commitment.clone())
            .ok_or_else(|| {
                RqShareError::Handshake("Client did not offer P256_SHA512 cipher".into())
            })?;

        let mut rng = rand::thread_rng();
        let secret = EphemeralSecret::random(&mut rng);
        let public_key = PublicKey::from(&secret);
        let mut random = vec![0u8; 32];
        rng.fill_bytes(&mut random);

        let server_init = Ukey2ServerInit {
            version: Some(UKEY2_VERSION),
            random: Some(random),
            handshake_cipher: Some(Ukey2HandshakeCipher::P256Sha512 as i32),
            public_key: Some(encode_generic_public_key(&public_key)),
        };
        let server_init_msg = Ukey2Message {
            message_type: Some(ukey2_message::Type::ServerInit as i32),
            message_data: Some(server_init.encode_to_vec()),
        };
        let server_init_raw = server_init_msg.encode_to_vec();

        Ok((
            Self {
                secret,
                client_init_raw: client_init_raw.to_vec(),
                server_init_raw: server_init_raw.clone(),
                expected_commitment: commitment,
            },
            server_init_raw,
        ))
    }

    /// Step 2 (Server): Verify SHA-512 commitment of `Ukey2ClientFinished` and derive session keys.
    pub fn process_client_finished(self, client_finished_raw: &[u8]) -> Result<Ukey2Session> {
        let actual_commitment = Sha512::digest(client_finished_raw);
        if actual_commitment.as_slice() != self.expected_commitment.as_slice() {
            return Err(RqShareError::Handshake(
                "UKEY2 CLIENT_FINISH commitment mismatch".into(),
            ));
        }

        let msg = Ukey2Message::decode(client_finished_raw)?;
        if msg.message_type != Some(ukey2_message::Type::ClientFinish as i32) {
            return Err(RqShareError::Handshake(format!(
                "Expected CLIENT_FINISH, got {:?}",
                msg.message_type
            )));
        }

        let data = msg
            .message_data
            .ok_or_else(|| RqShareError::Handshake("Missing CLIENT_FINISH message_data".into()))?;
        let client_finished = Ukey2ClientFinished::decode(data.as_slice())?;
        let pub_bytes = client_finished
            .public_key
            .as_deref()
            .ok_or_else(|| RqShareError::Handshake("Missing client public_key".into()))?;
        let peer_pub = decode_generic_public_key(pub_bytes)?;

        derive_session(
            HandshakeRole::Server,
            self.secret,
            &peer_pub,
            &self.client_init_raw,
            &self.server_init_raw,
        )
    }
}

/// Directional half of an AES-256-CBC + HMAC-SHA256 `SecureMessage` channel.
#[derive(Clone)]
pub struct SecureChannelHalf {
    enc_key: [u8; 32],
    sig_key: [u8; 32],
    seq_num: i32,
}

impl SecureChannelHalf {
    /// Construct directly from already-derived 32-byte AES-256 encryption key and HMAC-SHA256 key.
    pub fn from_keys(enc_key: [u8; 32], sig_key: [u8; 32]) -> Self {
        Self {
            enc_key,
            sig_key,
            seq_num: 0,
        }
    }

    /// Derive both AES-256 (`ENC:2`) and HMAC-SHA256 (`SIG:1`) keys from a D2D directional master key.
    pub fn from_d2d_master(d2d_master_key: [u8; 32]) -> Result<Self> {
        let enc_key = hkdf_sha256_32(&SECURE_MESSAGE_SALT, &d2d_master_key, b"ENC:2")?;
        let sig_key = hkdf_sha256_32(&SECURE_MESSAGE_SALT, &d2d_master_key, b"SIG:1")?;
        Ok(Self::from_keys(enc_key, sig_key))
    }

    /// Encrypt and MAC a payload into a serialized standard Google `SecureMessage` frame.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seq_num += 1;

        let d2d = DeviceToDeviceMessage {
            message: Some(plaintext.to_vec()),
            sequence_number: Some(self.seq_num),
        };
        let d2d_bytes = d2d.encode_to_vec();

        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);

        let ciphertext = Aes256CbcEnc::new(&self.enc_key.into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(&d2d_bytes);

        let metadata = GcmMetadata {
            r#type: securegcm::Type::DeviceToDeviceMessage as i32,
            version: Some(1),
        };

        let header = Header {
            signature_scheme: SigScheme::HmacSha256 as i32,
            encryption_scheme: EncScheme::Aes256Cbc as i32,
            verification_key_id: None,
            decryption_key_id: None,
            iv: Some(iv.to_vec()),
            public_metadata: Some(metadata.encode_to_vec()),
            associated_data_length: None,
        };

        let header_and_body = HeaderAndBody {
            header,
            body: ciphertext,
        };
        let hab_bytes = header_and_body.encode_to_vec();

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.sig_key)
            .map_err(|_| RqShareError::Crypto("HMAC key init failed".into()))?;
        mac.update(&hab_bytes);
        let signature = mac.finalize().into_bytes().to_vec();

        let sm = SecureMessage {
            header_and_body: hab_bytes,
            signature,
        };
        Ok(sm.encode_to_vec())
    }

    /// Verify HMAC-SHA256 over raw `header_and_body`, decrypt AES-256-CBC, and verify monotonic sequence number.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        let sm = SecureMessage::decode(frame)?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.sig_key)
            .map_err(|_| RqShareError::Crypto("HMAC key init failed".into()))?;
        mac.update(&sm.header_and_body);
        mac.verify_slice(&sm.signature).map_err(|_| {
            RqShareError::Crypto("HMAC-SHA256 signature verification failed".into())
        })?;

        let hab = HeaderAndBody::decode(sm.header_and_body.as_slice())?;
        if hab.header.signature_scheme != SigScheme::HmacSha256 as i32
            || hab.header.encryption_scheme != EncScheme::Aes256Cbc as i32
        {
            return Err(RqShareError::Crypto(
                "Unexpected SecureMessage signature/encryption scheme".into(),
            ));
        }

        let iv = hab
            .header
            .iv
            .as_deref()
            .ok_or_else(|| RqShareError::Crypto("Missing AES-CBC IV".into()))?;
        if iv.len() != 16 {
            return Err(RqShareError::Crypto(format!(
                "Invalid IV length: {} bytes",
                iv.len()
            )));
        }
        let iv_arr: [u8; 16] = iv.try_into().unwrap();

        let plaintext = Aes256CbcDec::new(&self.enc_key.into(), &iv_arr.into())
            .decrypt_padded_vec_mut::<Pkcs7>(&hab.body)
            .map_err(|_| RqShareError::Crypto("AES-256-CBC decryption/unpadding failed".into()))?;

        let d2d = DeviceToDeviceMessage::decode(plaintext.as_slice())?;
        let expected_seq = self.seq_num + 1;
        let actual_seq = d2d.sequence_number.unwrap_or(0);
        if actual_seq != expected_seq {
            return Err(RqShareError::Crypto(format!(
                "Sequence number mismatch: expected {expected_seq}, got {actual_seq}"
            )));
        }
        self.seq_num = actual_seq;

        Ok(d2d.message.unwrap_or_default())
    }
}

/// Bidirectional encrypted channel established by UKEY2.
#[derive(Clone)]
pub struct SecureChannel {
    pub encoder: SecureChannelHalf,
    pub decoder: SecureChannelHalf,
}

impl SecureChannel {
    /// Construct from a derived 4-key schedule according to the local handshake role.
    ///
    /// - `Client` (Sender): encodes with Client keys, decodes with Server keys.
    /// - `Server` (Receiver): encodes with Server keys, decodes with Client keys.
    pub fn from_schedule(schedule: &DerivedKeySchedule, role: HandshakeRole) -> Self {
        match role {
            HandshakeRole::Client => Self {
                encoder: SecureChannelHalf::from_keys(
                    schedule.client_enc_key,
                    schedule.client_sig_key,
                ),
                decoder: SecureChannelHalf::from_keys(
                    schedule.server_enc_key,
                    schedule.server_sig_key,
                ),
            },
            HandshakeRole::Server => Self {
                encoder: SecureChannelHalf::from_keys(
                    schedule.server_enc_key,
                    schedule.server_sig_key,
                ),
                decoder: SecureChannelHalf::from_keys(
                    schedule.client_enc_key,
                    schedule.client_sig_key,
                ),
            },
        }
    }

    pub fn new(encode_d2d_master: [u8; 32], decode_d2d_master: [u8; 32]) -> Result<Self> {
        Ok(Self {
            encoder: SecureChannelHalf::from_d2d_master(encode_d2d_master)?,
            decoder: SecureChannelHalf::from_d2d_master(decode_d2d_master)?,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encoder.encrypt(plaintext)
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        self.decoder.decrypt(frame)
    }

    pub fn into_split(self) -> (SecureChannelHalf, SecureChannelHalf) {
        (self.encoder, self.decoder)
    }
}
