//! `rqshare-core`: Cross-platform, high-throughput Quick Share / Nearby Share engine.

pub mod crypto;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod framing;
pub mod proto;
pub mod transfer;
pub mod types;

pub use discovery::{AdvertisementState, InterfaceDecision, InterfaceSelection};
pub use engine::{EngineStatus, RqShareEngine};
pub use error::{Result, RqShareError};
pub use transfer::OutgoingItem;
pub use types::{
    DeviceType, IncomingTransferRequest, PeerDevice, RqShareConfig, RqShareEvent,
    TransferDirection, TransferFileInfo, TransferProgress, TransferState, TransferTextInfo,
    Visibility,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_pin_code, Ukey2ClientHandshake, Ukey2ServerHandshake};
    use crate::discovery::{
        decode_instance_name, encode_instance_name, EndpointInfo, PCP_P2P_CLUSTER,
        QUICK_SHARE_SERVICE_TYPE, SERVICE_ID_HASH,
    };
    use crate::framing::bind_tuned_listener;
    use crate::proto::connections::{
        offline_frame, payload_transfer_frame, v1_frame, ConnectionRequestFrame, OfflineFrame,
        PayloadTransferFrame, V1Frame,
    };
    use crate::transfer::{
        handle_incoming_connection, sanitize_filename, send_items_to_addr, ConsentBroker,
    };
    use prost::Message;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    #[test]
    fn test_protobuf_offline_frame_roundtrip() {
        let frame = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::ConnectionRequest as i32),
                connection_request: Some(ConnectionRequestFrame {
                    endpoint_id: Some("RQ01".to_string()),
                    endpoint_name: Some("RQShare-Test".to_string()),
                    nonce: Some(42),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };

        let encoded = frame.encode_to_vec();
        let decoded = OfflineFrame::decode(encoded.as_slice()).expect("decode OfflineFrame");
        assert_eq!(decoded.version, Some(offline_frame::Version::V1 as i32));
        let req = decoded
            .v1
            .expect("v1")
            .connection_request
            .expect("connection_request");
        assert_eq!(req.endpoint_id.as_deref(), Some("RQ01"));
        assert_eq!(req.endpoint_name.as_deref(), Some("RQShare-Test"));
        assert_eq!(req.nonce, Some(42));
    }

    #[test]
    fn test_protobuf_payload_transfer_roundtrip() {
        let payload = vec![0xAB; 4096];
        let frame = OfflineFrame {
            version: Some(offline_frame::Version::V1 as i32),
            v1: Some(V1Frame {
                r#type: Some(v1_frame::FrameType::PayloadTransfer as i32),
                payload_transfer: Some(PayloadTransferFrame {
                    packet_type: Some(payload_transfer_frame::PacketType::Data as i32),
                    payload_header: Some(payload_transfer_frame::PayloadHeader {
                        id: Some(987_654_321),
                        r#type: Some(
                            payload_transfer_frame::payload_header::PayloadType::File as i32,
                        ),
                        total_size: Some(4096),
                        file_name: Some("benchmark.bin".into()),
                        ..Default::default()
                    }),
                    payload_chunk: Some(payload_transfer_frame::PayloadChunk {
                        flags: Some(payload_transfer_frame::payload_chunk::Flags::LastChunk as i32),
                        offset: Some(0),
                        body: Some(payload.clone()),
                    }),
                    control_message: None,
                }),
                ..Default::default()
            }),
        };

        let bytes = frame.encode_to_vec();
        let decoded = OfflineFrame::decode(bytes.as_slice()).expect("decode PayloadTransferFrame");
        let pt = decoded.v1.unwrap().payload_transfer.unwrap();
        assert_eq!(pt.payload_header.unwrap().id, Some(987_654_321));
        assert_eq!(pt.payload_chunk.unwrap().body.unwrap(), payload);
    }

    #[test]
    fn test_mdns_instance_name_and_txt_record() {
        let ep_id = "AB9Z";
        let instance = encode_instance_name(ep_id).expect("encode instance");
        let fullname = format!("{instance}.{QUICK_SHARE_SERVICE_TYPE}");
        let parsed = decode_instance_name(&fullname).expect("decode instance");
        assert_eq!(parsed.pcp, PCP_P2P_CLUSTER);
        assert_eq!(parsed.endpoint_id, ep_id);
        assert_eq!(parsed.service_id_hash, SERVICE_ID_HASH);

        // Visible Laptop EndpointInfo
        let info = EndpointInfo::new(
            "MacBook Pro 繁體測試",
            DeviceType::Laptop,
            Visibility::Everyone,
        );
        let txt_n = info.to_txt_n_value();
        let decoded = EndpointInfo::from_txt_n_value(&txt_n).expect("decode TXT 'n'");
        assert_eq!(decoded.version, 0);
        assert_eq!(decoded.visibility, Visibility::Everyone);
        assert_eq!(decoded.device_type, DeviceType::Laptop);
        assert_eq!(decoded.device_name.as_deref(), Some("MacBook Pro 繁體測試"));

        // Hidden EndpointInfo
        let hidden = EndpointInfo::new("ShouldNotLeak", DeviceType::Laptop, Visibility::Hidden);
        let hidden_decoded = EndpointInfo::from_txt_n_value(&hidden.to_txt_n_value()).unwrap();
        assert_eq!(hidden_decoded.visibility, Visibility::Hidden);
        assert_eq!(hidden_decoded.device_name, None);

        // Trailing TLV bytes tolerated
        let mut raw_with_tlv = info.to_bytes();
        raw_with_tlv.extend_from_slice(&[0x01, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]);
        let decoded_tlv = EndpointInfo::from_bytes(&raw_with_tlv).unwrap();
        assert_eq!(
            decoded_tlv.device_name.as_deref(),
            Some("MacBook Pro 繁體測試")
        );
    }

    #[test]
    fn test_ukey2_handshake_pin_and_encrypted_channel() {
        let (client_state, client_init) = Ukey2ClientHandshake::initiate();
        let (server_state, server_init) =
            Ukey2ServerHandshake::process_client_init(&client_init).expect("server process init");
        let (client_finish, mut client_session) = client_state
            .process_server_init(&server_init)
            .expect("client process server_init");
        let mut server_session = server_state
            .process_client_finished(&client_finish)
            .expect("server process finish");

        // Both sides derive identical auth_string and 4-digit PIN
        assert_eq!(client_session.auth_string, server_session.auth_string);
        assert_eq!(client_session.pin_code, server_session.pin_code);
        assert_eq!(client_session.pin_code.len(), 4);
        assert!(client_session.pin_code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(
            client_session.pin_code,
            derive_pin_code(&client_session.auth_string)
        );

        // Bidirectional encryption & decryption
        let msg_c2s = b"Hello Quick Share from Client -> Server!";
        let ct1 = client_session
            .channel
            .encrypt(msg_c2s)
            .expect("c2s encrypt");
        let pt1 = server_session.channel.decrypt(&ct1).expect("c2s decrypt");
        assert_eq!(pt1, msg_c2s);

        let msg_s2c = b"Hello Quick Share from Server -> Client!";
        let ct2 = server_session
            .channel
            .encrypt(msg_s2c)
            .expect("s2c encrypt");
        let pt2 = client_session.channel.decrypt(&ct2).expect("s2c decrypt");
        assert_eq!(pt2, msg_s2c);

        // Tampered ciphertext / HMAC must be rejected
        let mut tampered = client_session.channel.encrypt(b"secret").unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(server_session.channel.decrypt(&tampered).is_err());

        // Replay of an older sequence number must be rejected
        assert!(server_session.channel.decrypt(&ct1).is_err());
    }

    fn hex_to_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn test_ukey2_hkdf_golden_vectors_and_pin() {
        use crate::crypto::{derive_key_schedule_from_dhs, D2D_SALT, SECURE_MESSAGE_SALT};
        use sha2::{Digest, Sha256};

        // Verify SHA-256 salt constants match Google's D2D / SecureMessage spec
        assert_eq!(D2D_SALT.as_slice(), Sha256::digest(b"D2D").as_slice());
        assert_eq!(
            SECURE_MESSAGE_SALT.as_slice(),
            Sha256::digest(b"SecureMessage").as_slice()
        );

        let dhs = hex_to_32("190d38a24b304df7caeb30e944eb4769c67613531056e98120caa36ec2d0a360");
        let m1 = b"mock-ukey2-client-init-raw-frame";
        let m2 = b"mock-ukey2-server-init-raw-frame";

        let schedule = derive_key_schedule_from_dhs(&dhs, m1, m2).expect("derive schedule");

        assert_eq!(
            schedule.auth_string,
            hex_to_32("45119038363d21051715561e3ce8b269becde3dfefcb8c58ce269c6e9235d42d")
        );
        assert_eq!(
            schedule.next_secret,
            hex_to_32("18cafc721787bf0be268fe46e75b7750a8caf82fabb7236c64c066aa59c846ba")
        );
        assert_eq!(
            schedule.d2d_client_key,
            hex_to_32("82ad706f36b1a957668334d2af5bc4499831bf9e5f1249d622c59f5b6762af28")
        );
        assert_eq!(
            schedule.d2d_server_key,
            hex_to_32("d15b36a6f2a71607e239683c77e496cde086360b46df482b50f14972010dd732")
        );
        assert_eq!(
            schedule.client_enc_key,
            hex_to_32("6c004077b599fccc5cee0b4b348491fb0707b5d0d6016b4b03183c890dc4bf4f")
        );
        assert_eq!(
            schedule.client_sig_key,
            hex_to_32("c0b6c7cc43c0f99668644e17fae65a324bd3c8ebebf4866c09001e7dcf82cd0c")
        );
        assert_eq!(
            schedule.server_enc_key,
            hex_to_32("7af030d1ff5a68bddb4a63117074d47746dfd9c4970ed38654531ecab60759f2")
        );
        assert_eq!(
            schedule.server_sig_key,
            hex_to_32("ed6fda8c24336cb1818538b8994920fc67f7b4e712fdfcffaaa7d3c797406e66")
        );

        // Verify all 4 keys are distinct from each other and from the D2D master keys
        assert_ne!(schedule.client_sig_key, schedule.d2d_client_key);
        assert_ne!(schedule.server_sig_key, schedule.d2d_server_key);
        assert_ne!(schedule.client_enc_key, schedule.client_sig_key);
        assert_ne!(schedule.server_enc_key, schedule.server_sig_key);

        // Verify 4-digit PIN over full 32-byte auth_string
        assert_eq!(derive_pin_code(&schedule.auth_string), "7211");
    }

    #[test]
    fn test_standard_secure_message_wire_format_and_hmac() {
        use crate::crypto::{derive_key_schedule_from_dhs, HandshakeRole, SecureChannel};
        use crate::proto::securegcm::{self, GcmMetadata};
        use crate::proto::securemessage::{EncScheme, HeaderAndBody, SecureMessage, SigScheme};
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        let dhs = hex_to_32("190d38a24b304df7caeb30e944eb4769c67613531056e98120caa36ec2d0a360");
        let schedule = derive_key_schedule_from_dhs(
            &dhs,
            b"mock-ukey2-client-init-raw-frame",
            b"mock-ukey2-server-init-raw-frame",
        )
        .unwrap();

        // Android sender = Client (Initiator), Desktop receiver = Server (Responder)
        let mut client_ch = SecureChannel::from_schedule(&schedule, HandshakeRole::Client);
        let mut server_ch = SecureChannel::from_schedule(&schedule, HandshakeRole::Server);

        let payload = b"PairedKeyEncryption payload from Android";
        let wire_frame = client_ch.encrypt(payload).expect("client encrypt");

        // Inspect outer SecureMessage wire structure directly
        let sm = SecureMessage::decode(wire_frame.as_slice()).expect("decode SecureMessage");
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&schedule.client_sig_key).unwrap();
        mac.update(&sm.header_and_body);
        assert_eq!(
            sm.signature.as_slice(),
            mac.finalize().into_bytes().as_slice(),
            "HMAC-SHA256 must be computed directly over header_and_body using client SIG:1 key"
        );

        let hab =
            HeaderAndBody::decode(sm.header_and_body.as_slice()).expect("decode HeaderAndBody");
        assert_eq!(hab.header.signature_scheme, SigScheme::HmacSha256 as i32);
        assert_eq!(hab.header.encryption_scheme, EncScheme::Aes256Cbc as i32);
        assert_eq!(hab.header.iv.as_deref().map(|v| v.len()), Some(16));

        let meta_bytes = hab.header.public_metadata.expect("public_metadata present");
        let meta = GcmMetadata::decode(meta_bytes.as_slice()).expect("decode GcmMetadata");
        assert_eq!(meta.r#type, securegcm::Type::DeviceToDeviceMessage as i32);
        assert_eq!(meta.r#type, 13);
        assert_eq!(meta.version, Some(1));

        // Responder (Server) verifies & decrypts using client_sig_key + client_enc_key
        let decrypted = server_ch.decrypt(&wire_frame).expect("server decrypt");
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_sanitize_filename_prevents_traversal() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("dir/sub/photo:1?.jpg"), "photo_1_.jpg");
        assert_eq!(sanitize_filename("..."), "unnamed_file");
    }

    #[tokio::test]
    async fn test_loopback_encrypted_multi_file_and_text_transfer() {
        let src_dir = tempdir().unwrap();
        let dst_dir = tempdir().unwrap();

        // Create two test files: a 4 MiB binary payload (multi-chunk) and a small UTF-8 document
        let file1_path = src_dir.path().join("large_video_sample.bin");
        let file1_data: Vec<u8> = (0..(4 * 1024 * 1024))
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        tokio::fs::write(&file1_path, &file1_data).await.unwrap();

        let file2_path = src_dir.path().join("notes_測試.txt");
        let file2_data = b"RQShare high-throughput loopback verification payload!".to_vec();
        tokio::fs::write(&file2_path, &file2_data).await.unwrap();

        let shared_url = "https://github.com/hmy0901/RQShare".to_string();

        // Bind tuned loopback TCP listener
        let listener =
            bind_tuned_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let recv_cfg = RqShareConfig {
            device_name: "Receiver-PC".into(),
            device_type: DeviceType::Laptop,
            visibility: Visibility::Everyone,
            download_dir: dst_dir.path().to_path_buf(),
            ..Default::default()
        };

        let send_cfg = RqShareConfig {
            device_name: "Sender-Mac".into(),
            device_type: DeviceType::Laptop,
            visibility: Visibility::Everyone,
            download_dir: src_dir.path().to_path_buf(),
            ..Default::default()
        };

        let seen_pin_recv = Arc::new(Mutex::new(String::new()));
        let seen_pin_recv_clone = Arc::clone(&seen_pin_recv);

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let broker = ConsentBroker {
                on_request: Box::new(move |req, tx| {
                    *seen_pin_recv_clone.lock().unwrap() = req.pin_code.clone();
                    assert_eq!(req.peer_name, "Sender-Mac");
                    assert_eq!(req.files.len(), 2);
                    assert_eq!(req.texts.len(), 1);
                    let _ = tx.send(true);
                }),
            };
            let sink = Arc::new(|_p: TransferProgress| {});
            handle_incoming_connection(
                stream,
                recv_cfg,
                broker,
                Arc::new(AtomicBool::new(false)),
                sink,
            )
            .await
            .expect("receiver transfer succeeded")
        });

        let client_progress = send_items_to_addr(
            listen_addr,
            "Receiver-PC".into(),
            "SND1".into(),
            send_cfg,
            vec![
                OutgoingItem::File(file1_path),
                OutgoingItem::File(file2_path),
                OutgoingItem::Text {
                    title: "Repo Link".into(),
                    content: shared_url.clone(),
                },
            ],
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .await
        .expect("sender transfer succeeded");

        let server_progress = server_task.await.unwrap();

        // Verify matching 4-digit PIN on both ends
        assert_eq!(client_progress.pin_code, *seen_pin_recv.lock().unwrap());
        assert_eq!(client_progress.pin_code, server_progress.pin_code);
        assert_eq!(client_progress.state, TransferState::Completed);
        assert_eq!(server_progress.state, TransferState::Completed);
        assert_eq!(server_progress.saved_paths.len(), 2);
        assert_eq!(server_progress.received_texts, vec![shared_url]);

        // Byte-for-byte integrity verification
        let recv_file1 = tokio::fs::read(&server_progress.saved_paths[0])
            .await
            .unwrap();
        let recv_file2 = tokio::fs::read(&server_progress.saved_paths[1])
            .await
            .unwrap();
        assert_eq!(recv_file1, file1_data);
        assert_eq!(recv_file2, file2_data);

        // Verify no leftover .rqpart temporary files
        let mut entries = tokio::fs::read_dir(dst_dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.ends_with(".rqpart"),
                "Leftover temp file found: {name}"
            );
        }
    }

    #[tokio::test]
    async fn test_loopback_rejected_transfer_cleanly_aborts() {
        let src_dir = tempdir().unwrap();
        let dst_dir = tempdir().unwrap();
        let sample = src_dir.path().join("secret.txt");
        tokio::fs::write(&sample, b"do not save me").await.unwrap();

        let listener =
            bind_tuned_listener(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let listen_addr = listener.local_addr().unwrap();

        let recv_cfg = RqShareConfig {
            download_dir: dst_dir.path().to_path_buf(),
            ..Default::default()
        };
        let send_cfg = RqShareConfig::default();

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let broker = ConsentBroker {
                on_request: Box::new(|_req, tx| {
                    let _ = tx.send(false); // Reject!
                }),
            };
            handle_incoming_connection(
                stream,
                recv_cfg,
                broker,
                Arc::new(AtomicBool::new(false)),
                Arc::new(|_| {}),
            )
            .await
        });

        let client_res = send_items_to_addr(
            listen_addr,
            "Receiver".into(),
            "SND2".into(),
            send_cfg,
            vec![OutgoingItem::File(sample)],
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .await;

        assert!(matches!(client_res, Err(RqShareError::Rejected)));
        let server_res = server_task.await.unwrap();
        assert!(matches!(server_res, Err(RqShareError::Rejected)));
        assert!(!dst_dir.path().join("secret.txt").exists());
    }

    #[test]
    fn test_quick_share_mdns_reference_vectors_neardrop_rquickshare() {
        use crate::discovery::{build_mdns_hostname, sort_peer_addresses};
        use sha2::{Digest, Sha256};

        // 1. Verify _FC9F5ED42C8A._tcp.local. and SERVICE_ID_HASH match SHA-256("NearbySharing")
        let digest = Sha256::digest(b"NearbySharing");
        let hex6 = format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
        );
        assert_eq!(QUICK_SHARE_SERVICE_TYPE, format!("_{hex6}._tcp.local."));
        assert_eq!(SERVICE_ID_HASH, [digest[0], digest[1], digest[2]]);

        // 2. Verify 10-byte instance name -> 14-char Base64URL no-pad golden vectors
        // [0x23, 'A', 'B', '9', 'Z', 0xFC, 0x9F, 0x5E, 0x00, 0x00] => "I0FCOVr8n14AAA"
        assert_eq!(encode_instance_name("AB9Z").unwrap(), "I0FCOVr8n14AAA");
        assert_eq!(encode_instance_name("1234").unwrap(), "IzEyMzT8n14AAA");
        assert_eq!(encode_instance_name("AB9Z").unwrap().len(), 14);

        // Decode with full domain AND with optional '=' padding
        let parsed = decode_instance_name("I0FCOVr8n14AAA._FC9F5ED42C8A._tcp.local.").unwrap();
        assert_eq!(parsed.pcp, 0x23);
        assert_eq!(parsed.endpoint_id, "AB9Z");
        assert_eq!(parsed.service_id_hash, [0xFC, 0x9F, 0x5E]);
        let parsed_padded = decode_instance_name("I0FCOVr8n14AAA==").unwrap();
        assert_eq!(parsed_padded, parsed);

        // 3. Verify TXT 'n' binary layout against Google Nearby advertisement.cc & NearDrop
        let info = EndpointInfo {
            version: 0,
            visibility: Visibility::Everyone,
            device_type: DeviceType::Laptop,
            salt: [0x12, 0x34],
            encrypted_metadata_key: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
            device_name: Some("Pixel".into()),
        };
        let bytes = info.to_bytes();
        // Header: version=0 << 5 | vis=0 << 4 | Laptop(3) << 1 = 0x06
        assert_eq!(bytes[0], 0x06);
        assert_eq!(&bytes[1..3], &[0x12, 0x34]);
        assert_eq!(
            &bytes[3..17],
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
        );
        assert_eq!(bytes[17], 5);
        assert_eq!(&bytes[18..23], b"Pixel");

        // Verify EndpointInfo::new fills random non-all-zero salt/key (matching NearDrop/rquickshare)
        let fresh = EndpointInfo::new("Win11-PC", DeviceType::Laptop, Visibility::Everyone);
        assert!(
            fresh.encrypted_metadata_key.iter().any(|&b| b != 0),
            "encrypted_metadata_key should be random bytes like NearDrop/rquickshare"
        );

        // Verify Android GmsCore v2 advertisement (version=1, vis=0, Phone=1 => 0x22) + TLV
        let mut gmscore_v2 = vec![0x22];
        gmscore_v2.extend_from_slice(&[0xAA; 16]);
        gmscore_v2.push(7);
        gmscore_v2.extend_from_slice(b"Pixel 9");
        // Vendor ID TLV (type=2, len=1, val=0) + Capabilities TLV (type=3, len=1, val=1)
        gmscore_v2.extend_from_slice(&[0x02, 0x01, 0x00, 0x03, 0x01, 0x01]);
        let decoded_v2 = EndpointInfo::from_bytes(&gmscore_v2).unwrap();
        assert_eq!(decoded_v2.version, 1);
        assert_eq!(decoded_v2.visibility, Visibility::Everyone);
        assert_eq!(decoded_v2.device_type, DeviceType::Phone);
        assert_eq!(decoded_v2.device_name.as_deref(), Some("Pixel 9"));

        // Verify padded Base64URL TXT 'n' decoding
        let padded_txt = format!("{}=", info.to_txt_n_value());
        let decoded_padded = EndpointInfo::from_txt_n_value(&padded_txt).unwrap();
        assert_eq!(decoded_padded.device_name.as_deref(), Some("Pixel"));

        // Verify unique RFC 1123 mDNS hostname avoids Windows Dnscache collision
        assert_eq!(build_mdns_hostname("AB9Z"), "rqshare-ab9z.local.");

        // Verify peer address sorting prefers LAN IPv4 over IPv6 and loopback
        let sorted = sort_peer_addresses([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "fe80::1".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            "2001:db8::1".parse().unwrap(),
        ]);
        assert_eq!(sorted[0], IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)));
    }

    #[tokio::test]
    async fn test_engine_concurrent_visibility_toggles_no_deadlock() {
        let engine = Arc::new(RqShareEngine::new(RqShareConfig::default()));
        let start_res = engine.start().await;
        assert!(start_res.is_ok(), "engine.start() failed: {:?}", start_res);

        // Hammer visibility toggles, status reads, and peer reads concurrently across tasks
        let mut handles = Vec::new();
        for worker in 0..4 {
            let eng = Arc::clone(&engine);
            handles.push(tokio::spawn(async move {
                for step in 0..15 {
                    let vis = if (worker + step) % 2 == 0 {
                        Visibility::Everyone
                    } else {
                        Visibility::Hidden
                    };
                    eng.set_visibility(vis)
                        .expect("set_visibility non-blocking");
                    let _ = eng.status();
                    let _ = eng.peers();
                    let _ = eng.advertisement_state();
                }
            }));
        }

        let join_all = async {
            for h in handles {
                h.await.unwrap();
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), join_all)
            .await
            .expect("concurrent visibility toggles must never deadlock");

        // Final deterministic toggle + clean async shutdown within timeout
        engine.set_visibility(Visibility::Hidden).unwrap();
        assert_eq!(engine.config().visibility, Visibility::Hidden);

        tokio::time::timeout(std::time::Duration::from_secs(5), engine.stop_async())
            .await
            .expect("engine.stop_async() must complete cleanly without hanging");
        assert!(!engine.status().running);
    }
}
