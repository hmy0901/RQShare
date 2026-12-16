//! `rqshare-core`: Cross-platform, high-throughput Quick Share / Nearby Share engine.

pub mod crypto;
pub mod discovery;
pub mod engine;
pub mod error;
pub mod framing;
pub mod proto;
pub mod transfer;
pub mod types;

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
    use crate::transfer::{handle_incoming_connection, sanitize_filename, send_items_to_addr, ConsentBroker};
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
        let info = EndpointInfo::new("MacBook Pro 繁體測試", DeviceType::Laptop, Visibility::Everyone);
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
        assert_eq!(decoded_tlv.device_name.as_deref(), Some("MacBook Pro 繁體測試"));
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
        let ct1 = client_session.channel.encrypt(msg_c2s).expect("c2s encrypt");
        let pt1 = server_session.channel.decrypt(&ct1).expect("c2s decrypt");
        assert_eq!(pt1, msg_c2s);

        let msg_s2c = b"Hello Quick Share from Server -> Client!";
        let ct2 = server_session.channel.encrypt(msg_s2c).expect("s2c encrypt");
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
        let recv_file1 = tokio::fs::read(&server_progress.saved_paths[0]).await.unwrap();
        let recv_file2 = tokio::fs::read(&server_progress.saved_paths[1]).await.unwrap();
        assert_eq!(recv_file1, file1_data);
        assert_eq!(recv_file2, file2_data);

        // Verify no leftover .rqpart temporary files
        let mut entries = tokio::fs::read_dir(dst_dir.path()).await.unwrap();
        while let Some(entry) = entries.next_entry().await.unwrap() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(!name.ends_with(".rqpart"), "Leftover temp file found: {name}");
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
}
