//! UKEY2 authenticated key exchange state machine, 4-digit PIN derivation,
//! and AES-256-CBC / HMAC-SHA256 `SecureMessage` encrypted channel.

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
const D2D_SALT: [u8; 32] = [
    0x82, 0xAA, 0x55, 0xA0, 0xD3, 0x97, 0xF8, 0x83, 0x46, 0xCA, 0x1C, 0xEE, 0x8D, 0x39, 0x09, 0xB9,
    0x5F, 0x13, 0xFA, 0x7D, 0xEB, 0x1D, 0x4A, 0xB3, 0x83, 0x76, 0xB8, 0x25, 0x6D, 0xA8, 0x55, 0x10,
];

/// Role in the UKEY2 handshake (determines directional encryption keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    Client,
    Server,
}

/// Completed UKEY2 handshake session containing derived verification PIN and encrypted channel keys.
pub struct Ukey2Session {
    pub auth_string: [u8; 32],
    pub pin_code: String,
    pub channel: SecureChannel,
}

/// Derive Google Nearby Share / Quick Share's exact 4-digit verification PIN
/// from the 32-byte UKEY2 `auth_string` (using the first 5 bytes as the Nearby auth token).
pub fn derive_pin_code(auth_string: &[u8]) -> String {
    const HASH_MODULO: i32 = 9973;
    const HASH_BASE_MULTIPLIER: i32 = 31;

    let token = &auth_string[..auth_string.len().min(5)];
    let mut hash: i32 = 0;
    let mut multiplier: i32 = 1;

    for &byte in token {
        let signed = byte as i8 as i32;
        hash = (hash + signed * multiplier) % HASH_MODULO;
        multiplier = (multiplier * HASH_BASE_MULTIPLIER) % HASH_MODULO;
    }

    format!("{:04}", hash.abs())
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
    let dhs = Sha256::digest(shared.raw_secret_bytes());

    let mut info = Vec::with_capacity(client_init_raw.len() + server_init_raw.len());
    info.extend_from_slice(client_init_raw);
    info.extend_from_slice(server_init_raw);

    // 1. Auth string (32 bytes) -> 4-digit PIN
    let auth_salt = Sha256::digest(b"UKEY2 v1 auth");
    let hk_auth = Hkdf::<Sha256>::new(Some(&auth_salt), &dhs);
    let mut auth_string = [0u8; 32];
    hk_auth
        .expand(&info, &mut auth_string)
        .map_err(|_| RqShareError::Crypto("HKDF auth_string expand failed".into()))?;
    let pin_code = derive_pin_code(&auth_string);

    // 2. Next protocol secret (32 bytes) -> directional D2D keys
    let next_salt = Sha256::digest(b"UKEY2 v1 next");
    let hk_next = Hkdf::<Sha256>::new(Some(&next_salt), &dhs);
    let mut next_secret = [0u8; 32];
    hk_next
        .expand(&info, &mut next_secret)
        .map_err(|_| RqShareError::Crypto("HKDF next_secret expand failed".into()))?;

    let hk_d2d = Hkdf::<Sha256>::new(Some(&D2D_SALT), &next_secret);
    let mut client_key = [0u8; 32];
    let mut server_key = [0u8; 32];
    hk_d2d
        .expand(b"client", &mut client_key)
        .map_err(|_| RqShareError::Crypto("HKDF client key expand failed".into()))?;
    hk_d2d
        .expand(b"server", &mut server_key)
        .map_err(|_| RqShareError::Crypto("HKDF server key expand failed".into()))?;

    let (encode_master, decode_master) = match role {
        HandshakeRole::Client => (client_key, server_key),
        HandshakeRole::Server => (server_key, client_key),
    };

    let channel = SecureChannel::new(encode_master, decode_master)?;

    Ok(Ukey2Session {
        auth_string,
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
            return Err(RqShareError::Handshake("Invalid client random length".into()));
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
    fn from_master(master_key: [u8; 32]) -> Result<Self> {
        let sm_salt = Sha256::digest(b"SecureMessage");
        let hk = Hkdf::<Sha256>::new(Some(&sm_salt), &master_key);
        let mut enc_key = [0u8; 32];
        hk.expand(b"ENC:2", &mut enc_key)
            .map_err(|_| RqShareError::Crypto("HKDF AES-256 key derivation failed".into()))?;
        Ok(Self {
            enc_key,
            sig_key: master_key,
            seq_num: 0,
        })
    }

    /// Encrypt and MAC a payload into a serialized `SecureMessage` frame.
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

    /// Verify HMAC-SHA256, decrypt AES-256-CBC, and verify monotonic sequence number.
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        let sm = SecureMessage::decode(frame)?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.sig_key)
            .map_err(|_| RqShareError::Crypto("HMAC key init failed".into()))?;
        mac.update(&sm.header_and_body);
        mac.verify_slice(&sm.signature)
            .map_err(|_| RqShareError::Crypto("HMAC-SHA256 signature verification failed".into()))?;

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
    pub fn new(encode_master: [u8; 32], decode_master: [u8; 32]) -> Result<Self> {
        Ok(Self {
            encoder: SecureChannelHalf::from_master(encode_master)?,
            decoder: SecureChannelHalf::from_master(decode_master)?,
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
