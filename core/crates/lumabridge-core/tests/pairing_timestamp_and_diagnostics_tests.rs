// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

use lumabridge_core::diagnostics::{
    classify_connection_error, emit_sanitized_diag_line, format_state_event,
    ConnectionFailureCategory, ConnectionFailurePhase, DiagnosticContext,
};
use lumabridge_core::node::{LumaBridgeNode, NodeConfig, NodeError};
use lumabridge_protocol::control::{
    ActiveDisplayConfig, CaptureMode, CodecCapability, ColorFormat, DisplayMode, DisplayRequest,
    InputCapabilities, LatencyProfile, NodeCapabilities, OsGraphicsPlatform, Permissions,
    RoleFlags, RotationDeg,
};
use lumabridge_protocol::version::CodecId;
use lumabridge_security::authorization::AuthorizationPolicyContext;
use lumabridge_security::error::SecurityError;
use lumabridge_security::identity::{DeviceId, PeerRole};
use lumabridge_security::pairing::{HumanApprovalDecision, PinPairingWindow};
use lumabridge_security::secret::{CheckedOsCryptoRng, PinSecret};
use lumabridge_security::tls::{LUMABRIDGE_ALPN_V1, LUMABRIDGE_PAIR_ALPN_V1};
use lumabridge_security::trust_store::{RevocationReason, TrustStore as _};
use lumabridge_transport::config::{TransportConfig, TransportKind};
use lumabridge_transport::error::TransportError;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn test_caps() -> NodeCapabilities {
    NodeCapabilities {
        roles_mask: RoleFlags::CAN_RECEIVE_VIDEO
            .union(RoleFlags::CAN_EXTEND_SESSION)
            .union(RoleFlags::CAN_SEND_INPUT)
            .union(RoleFlags::CAN_RECEIVE_INPUT),
        platform: OsGraphicsPlatform::WindowsDwm,
        codecs: vec![CodecCapability {
            codec_id: CodecId::H264,
            can_encode: true,
            can_decode: true,
            hw_accelerated: true,
            max_width: 1920,
            max_height: 1080,
            max_fps_num: 60,
            max_fps_den: 1,
            max_b_frames: 0,
        }],
        max_virtual_displays: 1,
        supports_scale: true,
        supports_rotation: false,
        input_caps_mask: InputCapabilities::POINTER,
    }
}

fn make_node_at(
    role: PeerRole,
    name: &str,
    kind: TransportKind,
    not_before_unix: u64,
) -> LumaBridgeNode {
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    LumaBridgeNode::generate(
        NodeConfig {
            friendly_name: String::from(name),
            role,
            capabilities: test_caps(),
            transport_config: TransportConfig {
                kind,
                ..TransportConfig::default()
            },
            policy_ctx: AuthorizationPolicyContext::allow_all_v1(),
            session_ttl_secs: 3600,
            resume_ttl_secs: 600,
            max_connections: 4,
        },
        &mut rng,
        not_before_unix,
        3600,
    )
    .expect("node generate")
}

async fn run_node_server_before_client_pairing_and_session(kind: TransportKind) {
    let t_now = now_unix();
    let t_rx_start = t_now.saturating_sub(15);
    let clock = Arc::new(AtomicU64::new(t_rx_start));

    let rx = Arc::new(make_node_at(
        PeerRole::Controller,
        "RxDelayed",
        kind,
        t_rx_start,
    ));
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let pin_win = PinPairingWindow::new();
    let pin = pin_win.open_with_new_pin(&mut rng, 0).expect("pin");
    let pair_srv = rx
        .bind_server(kind, SocketAddr::from(([127, 0, 0, 1], 0)), true)
        .await
        .expect("pair bind");
    let op_srv = rx
        .bind_server(kind, SocketAddr::from(([127, 0, 0, 1], 0)), false)
        .await
        .expect("op bind");
    let pair_addr = pair_srv.local_addr().expect("pair addr");
    let op_addr = op_srv.local_addr().expect("op addr");

    let rx_bg = Arc::clone(&rx);
    let rx_clock = Arc::clone(&clock);
    let srv_task = tokio::spawn(async move {
        let pair_link = pair_srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, || rx_clock.load(Ordering::SeqCst))
            .await
            .expect("pair accept_link_with_clock");
        rx_bg
            .accept_pairing_over_link(
                pair_link,
                Some(&pin_win),
                None,
                rx_clock.load(Ordering::SeqCst),
                100,
                |p| HumanApprovalDecision::Approve {
                    pairing_attempt_id: p.pairing_attempt_id,
                    peer_device_id: p.peer_device_id,
                    granted_base_perms: Permissions::EXTEND_DISPLAY,
                },
            )
            .await
            .expect("accept_pairing_over_link");
        pair_srv.close();

        let op_link = op_srv
            .accept_link_with_clock(LUMABRIDGE_ALPN_V1, || rx_clock.load(Ordering::SeqCst))
            .await
            .expect("op accept_link_with_clock");
        let sess = rx_bg
            .accept_operational_session(
                op_link,
                |_req, _caps| {
                    vec![ActiveDisplayConfig {
                        display_id: 0,
                        mode: DisplayMode::Extend,
                        width: 1920,
                        height: 1080,
                        fps_num: 60,
                        fps_den: 1,
                        scale_milli: 1000,
                        rotation_deg: RotationDeg::Deg0,
                        codec_id: CodecId::H264,
                        color_format: ColorFormat::Nv12_8Bit,
                        initial_bitrate_bps: 12_000_000,
                        capture_mode: CaptureMode::WindowsIddVirtualMonitor,
                    }]
                },
                rx_clock.load(Ordering::SeqCst),
            )
            .await
            .expect("accept_operational_session");
        (sess, op_srv)
    });

    // Advance wall clock and generate Host AFTER receiver started awaiting.
    let t_host_gen = t_now;
    clock.store(t_host_gen, Ordering::SeqCst);
    let host = make_node_at(PeerRole::Host, "HostDelayed", kind, t_host_gen);

    let paired = host
        .pair_with_pin_with_clock(
            kind,
            pair_addr,
            rx.device_id(),
            &pin,
            || clock.load(Ordering::SeqCst),
            |p| HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            },
        )
        .await
        .expect("pair_with_pin_with_clock");

    let host_sess = host
        .connect_operational_session_with_clock(
            kind,
            op_addr,
            paired.device_id,
            vec![DisplayRequest {
                display_id: 0,
                mode: DisplayMode::Extend,
                width: 1920,
                height: 1080,
                fps_num: 60,
                fps_den: 1,
                scale_milli: 1000,
                rotation_deg: RotationDeg::Deg0,
                codec_pref: vec![CodecId::H264],
                max_bitrate_bps: 12_000_000,
                latency_profile: LatencyProfile::LowLatency,
            }],
            Permissions::EXTEND_DISPLAY,
            || clock.load(Ordering::SeqCst),
        )
        .await
        .expect("connect_operational_session_with_clock");

    let (rx_sess, op_srv) = srv_task.await.expect("server join");
    assert_eq!(host_sess.session_id(), rx_sess.session_id());
    op_srv.close();
}

#[tokio::test]
async fn node_pairing_and_session_succeed_when_server_starts_before_client_cert_quic_and_tcp() {
    run_node_server_before_client_pairing_and_session(TransportKind::QuicDatagram).await;
    run_node_server_before_client_pairing_and_session(TransportKind::TcpTls).await;
}

#[test]
fn diagnostic_classifier_distinguishes_all_nine_failure_categories_and_correlated_format() {
    let cases = [
        (
            ConnectionFailurePhase::Pairing,
            NodeError::Transport(TransportError::Timeout("TCP connect timed out")),
            ConnectionFailureCategory::NetworkTimeout,
        ),
        (
            ConnectionFailurePhase::Pairing,
            NodeError::Transport(TransportError::ConnectionClosed("connection refused")),
            ConnectionFailureCategory::NetworkUnreachableOrRefused,
        ),
        (
            ConnectionFailurePhase::Pairing,
            NodeError::Security(SecurityError::PairingWindowClosed),
            ConnectionFailureCategory::PinExpired,
        ),
        (
            ConnectionFailurePhase::PairingAccept,
            NodeError::Transport(TransportError::HandshakeFailed("QUIC handshake rejected")),
            ConnectionFailureCategory::TlsTransportHandshake,
        ),
        (
            ConnectionFailurePhase::PairingAccept,
            NodeError::Transport(TransportError::Security(SecurityError::CertificateExpired)),
            ConnectionFailureCategory::CertificateValidity,
        ),
        (
            ConnectionFailurePhase::OperationalSession,
            NodeError::Security(SecurityError::IdentityMismatch(
                "peer certificate device_id does not match pinned device_id",
            )),
            ConnectionFailureCategory::SpkiPinning,
        ),
        (
            ConnectionFailurePhase::Pairing,
            NodeError::Security(SecurityError::Spake2Failed),
            ConnectionFailureCategory::Spake2,
        ),
        (
            ConnectionFailurePhase::Pairing,
            NodeError::Security(SecurityError::ApprovalRequired),
            ConnectionFailureCategory::BilateralConsent,
        ),
        (
            ConnectionFailurePhase::OperationalSession,
            NodeError::Security(SecurityError::AuthorizationDenied("session open rejected")),
            ConnectionFailureCategory::OperationalSession,
        ),
    ];

    let ctx = DiagnosticContext {
        attempt: 7,
        utc_unix: 1_796_170_000,
        elapsed_ms: 42,
        transport: "quic-datagram",
        listeners: "pair=open,op=open",
    };

    std::env::set_var("LUMABRIDGE_CORRELATION_ID", "m2-20261202T034500Z-a1b2c3d4");
    for (phase, err, expected_cat) in cases {
        let diag = classify_connection_error(phase, &err);
        assert_eq!(diag.category, expected_cat);
        let line = diag.format_log_line("host");
        assert!(line.starts_with("[LB-FFI][DIAG] role=host phase="));
        assert!(line.contains(expected_cat.as_str()));

        let corr = diag.format_correlated_log_line("receiver", ctx);
        assert!(corr.contains("corr=m2-20261202T034500Z-a1b2c3d4"));
        assert!(corr.contains("attempt=7"));
        assert!(corr.contains("utc=1796170000"));
        assert!(corr.contains("elapsed_ms=42"));
        assert!(corr.contains("transport=quic-datagram"));
        assert!(corr.contains("listeners=pair=open,op=open"));
        assert!(corr.contains(expected_cat.as_str()));
    }

    let state_line = format_state_event(
        "receiver",
        ctx,
        ConnectionFailurePhase::PairingAccept,
        "listeners_bound",
    );
    assert!(state_line.starts_with(
        "[LB-FFI][STATE] role=receiver corr=m2-20261202T034500Z-a1b2c3d4 attempt=7 utc=1796170000"
    ));
    assert!(state_line.contains("event=listeners_bound"));

    // Numeric PIN-like or unsafe correlation IDs must be sanitized to "none".
    for bad_corr in ["12345678", "bad id;rm", "ab", "a\"b"] {
        std::env::set_var("LUMABRIDGE_CORRELATION_ID", bad_corr);
        let sanitized_state = format_state_event(
            "host",
            ctx,
            ConnectionFailurePhase::Pairing,
            "connect_start",
        );
        assert!(sanitized_state.contains("corr=none"));
        assert!(!sanitized_state.contains(bad_corr));
    }
    std::env::remove_var("LUMABRIDGE_CORRELATION_ID");

    let log_path = std::env::temp_dir().join(format!(
        "lb_diag_test_{}_{}.log",
        std::process::id(),
        now_unix()
    ));
    let _ = std::fs::remove_file(&log_path);
    std::env::set_var("LUMABRIDGE_DIAG_LOG_PATH", &log_path);
    emit_sanitized_diag_line(&state_line);
    std::env::remove_var("LUMABRIDGE_DIAG_LOG_PATH");
    let written = std::fs::read_to_string(&log_path).expect("diag log written");
    assert!(written.contains("event=listeners_bound"));
    let _ = std::fs::remove_file(&log_path);
}

#[tokio::test]
async fn real_spake2_and_consent_failures_produce_sanitized_diagnostics_without_leaking_pin() {
    let t_now = now_unix();
    let sentinel_pin = "84729103";
    let wrong_pin = PinSecret::new(sentinel_pin).expect("pin");

    let rx = Arc::new(make_node_at(
        PeerRole::Controller,
        "RxDiag",
        TransportKind::TcpTls,
        t_now,
    ));
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let pin_win = PinPairingWindow::new();
    let _actual_pin = pin_win.open_with_new_pin(&mut rng, 0).expect("pin");
    let pair_srv = rx
        .bind_server(
            TransportKind::TcpTls,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            true,
        )
        .await
        .expect("bind");
    let addr = pair_srv.local_addr().expect("addr");

    let rx_bg = Arc::clone(&rx);
    let srv_task = tokio::spawn(async move {
        let link = pair_srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await
            .expect("accept");
        let res = rx_bg
            .accept_pairing_over_link(link, Some(&pin_win), None, now_unix(), 100, |p| {
                HumanApprovalDecision::Approve {
                    pairing_attempt_id: p.pairing_attempt_id,
                    peer_device_id: p.peer_device_id,
                    granted_base_perms: Permissions::EXTEND_DISPLAY,
                }
            })
            .await;
        pair_srv.close();
        res
    });

    let host = make_node_at(PeerRole::Host, "HostDiag", TransportKind::TcpTls, t_now);
    let host_err = host
        .pair_with_pin_with_clock(
            TransportKind::TcpTls,
            addr,
            DeviceId::from_bytes([0u8; 32]),
            &wrong_pin,
            now_unix,
            |p| HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            },
        )
        .await
        .expect_err("wrong PIN must fail");

    let srv_err = srv_task
        .await
        .expect("srv join")
        .expect_err("server must reject wrong PIN");

    let host_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &host_err);
    let rx_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &srv_err);
    assert_eq!(host_diag.category, ConnectionFailureCategory::Spake2);
    assert_eq!(rx_diag.category, ConnectionFailureCategory::Spake2);

    let host_line = host_diag.format_log_line("host");
    let rx_line = rx_diag.format_log_line("receiver");
    assert!(!host_line.contains(sentinel_pin));
    assert!(!rx_line.contains(sentinel_pin));
    assert!(!host_line.contains("HostDiag"));
    assert!(!rx_line.contains("RxDiag"));
}

#[test]
fn operational_phase_distinguishes_tls_handshake_from_protocol_error() {
    let tls_diag = classify_connection_error(
        ConnectionFailurePhase::OperationalSession,
        &NodeError::Transport(TransportError::HandshakeFailed("QUIC handshake rejected")),
    );
    assert_eq!(
        tls_diag.category,
        ConnectionFailureCategory::TlsTransportHandshake
    );

    let op_diag = classify_connection_error(
        ConnectionFailurePhase::OperationalSession,
        &NodeError::Transport(TransportError::HandshakeFailed("expected HelloAck")),
    );
    assert_eq!(
        op_diag.category,
        ConnectionFailureCategory::OperationalSession
    );
}

#[tokio::test]
async fn bilateral_consent_rejection_and_revocation_classify_cleanly_without_secret_leakage() {
    let t_now = now_unix();
    let rx = Arc::new(make_node_at(
        PeerRole::Controller,
        "RxAdversarial",
        TransportKind::TcpTls,
        t_now,
    ));
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let pin_win = PinPairingWindow::new();
    let pin = pin_win.open_with_new_pin(&mut rng, 0).expect("pin");
    let pair_srv = rx
        .bind_server(
            TransportKind::TcpTls,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            true,
        )
        .await
        .expect("bind");
    let pair_addr = pair_srv.local_addr().expect("addr");

    // 1. Bilateral consent rejection must fail with BilateralConsent on both sides.
    let rx_bg = Arc::clone(&rx);
    let reject_srv = tokio::spawn(async move {
        let link = pair_srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await
            .expect("accept");
        let res = rx_bg
            .accept_pairing_over_link(link, Some(&pin_win), None, now_unix(), 100, |p| {
                HumanApprovalDecision::Reject {
                    pairing_attempt_id: p.pairing_attempt_id,
                    peer_device_id: p.peer_device_id,
                }
            })
            .await;
        pair_srv.close();
        res
    });

    let host = make_node_at(
        PeerRole::Host,
        "HostAdversarial",
        TransportKind::TcpTls,
        t_now,
    );
    let host_err = host
        .pair_with_pin_with_clock(
            TransportKind::TcpTls,
            pair_addr,
            rx.device_id(),
            &pin,
            now_unix,
            |p| HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            },
        )
        .await
        .expect_err("receiver consent rejection must fail host pairing");
    let srv_err = reject_srv
        .await
        .expect("srv join")
        .expect_err("receiver rejection must return error");

    let host_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &host_err);
    let rx_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &srv_err);
    assert_eq!(
        host_diag.category,
        ConnectionFailureCategory::BilateralConsent
    );
    assert_eq!(
        rx_diag.category,
        ConnectionFailureCategory::BilateralConsent
    );
    assert!(!host_diag
        .format_log_line("host")
        .contains("HostAdversarial"));
    assert!(!rx_diag
        .format_log_line("receiver")
        .contains("RxAdversarial"));

    // 2. Peer revocation must reject operational reconnection and classify as SpkiPinning.
    let pin_win2 = PinPairingWindow::new();
    let pin2 = pin_win2.open_with_new_pin(&mut rng, 0).expect("pin2");
    let pair_srv2 = rx
        .bind_server(
            TransportKind::TcpTls,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            true,
        )
        .await
        .expect("bind2");
    let pair_addr2 = pair_srv2.local_addr().expect("addr2");
    let op_srv = rx
        .bind_server(
            TransportKind::TcpTls,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            false,
        )
        .await
        .expect("op bind");
    let op_addr = op_srv.local_addr().expect("op addr");

    let rx_bg2 = Arc::clone(&rx);
    let ok_srv = tokio::spawn(async move {
        let link = pair_srv2
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await
            .expect("accept2");
        let rec = rx_bg2
            .accept_pairing_over_link(link, Some(&pin_win2), None, now_unix(), 5_000, |p| {
                HumanApprovalDecision::Approve {
                    pairing_attempt_id: p.pairing_attempt_id,
                    peer_device_id: p.peer_device_id,
                    granted_base_perms: Permissions::EXTEND_DISPLAY,
                }
            })
            .await
            .expect("pair2");
        pair_srv2.close();
        rec
    });

    let paired = host
        .pair_with_pin_with_clock(
            TransportKind::TcpTls,
            pair_addr2,
            rx.device_id(),
            &pin2,
            now_unix,
            |p| HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            },
        )
        .await
        .expect("host pair2");
    let _rx_rec = ok_srv.await.expect("ok_srv join");

    rx.revoke_peer(
        host.device_id(),
        RevocationReason::UserRemovedDevice,
        now_unix(),
    )
    .expect("revoke_peer");

    let op_srv_task = tokio::spawn(async move {
        let res = op_srv
            .accept_link_with_clock(LUMABRIDGE_ALPN_V1, now_unix)
            .await;
        op_srv.close();
        res
    });
    let _host_op_res = host
        .connect_operational_session_with_clock(
            TransportKind::TcpTls,
            op_addr,
            paired.device_id,
            vec![],
            Permissions::EXTEND_DISPLAY,
            now_unix,
        )
        .await;
    let op_accept_err = op_srv_task
        .await
        .expect("op_srv join")
        .err()
        .expect("revoked host must be rejected on operational accept");
    let revoke_diag = classify_connection_error(
        ConnectionFailurePhase::OperationalAccept,
        &NodeError::Transport(op_accept_err),
    );
    assert_eq!(revoke_diag.category, ConnectionFailureCategory::SpkiPinning);
    assert_eq!(revoke_diag.code, "revoked_device");
}

#[tokio::test]
async fn synchronous_consent_approval_past_pin_window_is_rejected_without_trust_commit() {
    let t_now = now_unix();
    let rx = Arc::new(make_node_at(
        PeerRole::Controller,
        "RxConsentTimeout",
        TransportKind::TcpTls,
        t_now,
    ));
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let pin_win = PinPairingWindow::new();
    // Opened at 0s -> expires_at_secs = 90s (PIN_TTL_SECS).
    let pin = pin_win.open_with_new_pin(&mut rng, 0).expect("pin");
    let pair_srv = rx
        .bind_server(
            TransportKind::TcpTls,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            true,
        )
        .await
        .expect("bind");
    let pair_addr = pair_srv.local_addr().expect("addr");

    let rx_bg = Arc::clone(&rx);
    let srv_task = tokio::spawn(async move {
        let link = pair_srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await
            .expect("accept");
        // Attempt starts at 89s (1s before expiry), but synchronous human consent blocks 2.1s.
        let res = rx_bg
            .accept_pairing_over_link(link, Some(&pin_win), None, now_unix(), 89_000, |p| {
                std::thread::sleep(std::time::Duration::from_millis(2_100));
                HumanApprovalDecision::Approve {
                    pairing_attempt_id: p.pairing_attempt_id,
                    peer_device_id: p.peer_device_id,
                    granted_base_perms: Permissions::EXTEND_DISPLAY,
                }
            })
            .await;
        pair_srv.close();
        res
    });

    let host = make_node_at(
        PeerRole::Host,
        "HostConsentTimeout",
        TransportKind::TcpTls,
        t_now,
    );
    let host_err = host
        .pair_with_pin_with_clock(
            TransportKind::TcpTls,
            pair_addr,
            rx.device_id(),
            &pin,
            now_unix,
            |p| HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            },
        )
        .await
        .expect_err("host must fail when receiver consent completes after 90s PIN window");

    let srv_err = srv_task
        .await
        .expect("srv join")
        .expect_err("receiver must reject approval past PIN_TTL_SECS");

    let srv_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &srv_err);
    let host_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &host_err);
    assert_eq!(srv_diag.category, ConnectionFailureCategory::PinExpired);
    assert_eq!(host_diag.category, ConnectionFailureCategory::PinExpired);
    assert!(
        rx.trust_store().get_peer(host.device_id()).is_none(),
        "receiver must not commit trust after expired consent"
    );
    assert!(
        host.trust_store().get_peer(rx.device_id()).is_none(),
        "host must not commit trust after PairCancel(Timeout)"
    );
}

#[tokio::test]
async fn pre_spake2_delay_plus_synchronous_consent_past_pin_window_rejected_without_trust_commit() {
    use lumabridge_protocol::control::{AuthMode, ControlMessage, PairCancelReason, PairHello};
    use lumabridge_protocol::version::{LBWP_PROTOCOL_MAJOR, LBWP_PROTOCOL_MINOR};
    use lumabridge_security::certificate::generate_self_signed_device_cert;
    use lumabridge_security::identity::IdentityKeyPair;
    use lumabridge_security::pairing::PairingInitiator;
    use lumabridge_security::tls::TlsPeerTrustPolicy;
    use lumabridge_security::trust_store::InMemoryTrustStore;
    use lumabridge_transport::connection::{connect_client_link_with_clock, PairingConnection};

    let t_now = now_unix();
    let rx = Arc::new(make_node_at(
        PeerRole::Controller,
        "RxPreSpakeConsent",
        TransportKind::TcpTls,
        t_now,
    ));
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let pin_win = PinPairingWindow::new();
    // Opened at 0s -> expires_at_secs = 90s (PIN_TTL_SECS).
    let pin = pin_win.open_with_new_pin(&mut rng, 0).expect("pin");
    let pair_srv = rx
        .bind_server(
            TransportKind::TcpTls,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            true,
        )
        .await
        .expect("bind");
    let pair_addr = pair_srv.local_addr().expect("addr");

    let rx_bg = Arc::clone(&rx);
    let srv_task = tokio::spawn(async move {
        let link = pair_srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await
            .expect("accept");
        // Attempt enters at 88s (2s remaining). Neither the 1.6s pre-SPAKE2 delay alone (89.6s)
        // nor the 1.6s consent delay alone (89.6s) exceeds 90s, but combined 3.2s -> 91.2s > 90s!
        let res = rx_bg
            .accept_pairing_over_link(link, Some(&pin_win), None, now_unix(), 88_000, |p| {
                std::thread::sleep(std::time::Duration::from_millis(1_600));
                HumanApprovalDecision::Approve {
                    pairing_attempt_id: p.pairing_attempt_id,
                    peer_device_id: p.peer_device_id,
                    granted_base_perms: Permissions::EXTEND_DISPLAY,
                }
            })
            .await;
        pair_srv.close();
        res
    });

    let client_id = IdentityKeyPair::generate(&mut rng).expect("client identity");
    let client_cert = generate_self_signed_device_cert(
        &client_id,
        t_now.saturating_sub(60),
        t_now.saturating_add(3600),
    )
    .expect("client cert");
    let client_dev_id = client_id.device_id();

    let link = connect_client_link_with_clock(
        TransportKind::TcpTls,
        pair_addr,
        &client_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: Arc::new(InMemoryTrustStore::new()),
        },
        rx.device_id(),
        LUMABRIDGE_PAIR_ALPN_V1,
        now_unix,
        &TransportConfig {
            kind: TransportKind::TcpTls,
            ..TransportConfig::default()
        },
    )
    .await
    .expect("client connect");
    let conn = PairingConnection::from_link(
        link,
        TransportConfig {
            kind: TransportKind::TcpTls,
            ..TransportConfig::default()
        },
        true,
    )
    .expect("pairing conn");

    // Pre-SPAKE2 delay AFTER accept_pairing_over_link started (before PairHello).
    tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;

    conn.send_pairing_message(&ControlMessage::PairHello(PairHello {
        protocol_major: LBWP_PROTOCOL_MAJOR,
        protocol_minor: LBWP_PROTOCOL_MINOR,
        auth_mode: AuthMode::PinSpake2,
        device_id: *client_dev_id.as_bytes(),
        spki_ed25519: client_id.public_identity().spki_der().to_vec(),
        friendly_name: String::from("ClientPreDelay"),
    }))
    .await
    .expect("send PairHello");

    let ControlMessage::PairHello(peer_hello) =
        conn.recv_pairing_message().await.expect("recv PairHello")
    else {
        panic!("expected PairHello");
    };
    let mut init = PairingInitiator::start_with_expected_peer_epoch(
        42,
        &client_id,
        PeerRole::Host,
        &peer_hello,
        conn.tls_session(),
        AuthMode::PinSpake2,
        0,
    )
    .expect("init");
    let p_a = init.begin_spake2(&pin, &mut rng).expect("begin_spake2");
    conn.send_pairing_message(&ControlMessage::PairSpakeMsg(p_a))
        .await
        .expect("send p_a");
    let ControlMessage::PairSpakeMsg(p_b) = conn.recv_pairing_message().await.expect("recv p_b")
    else {
        panic!("expected PairSpakeMsg p_b");
    };
    let c_a = init
        .finish_spake2_and_emit_confirmation(&p_b)
        .expect("finish_spake2");
    conn.send_pairing_message(&ControlMessage::PairSpakeMsg(c_a))
        .await
        .expect("send c_a");
    let ControlMessage::PairSpakeMsg(c_b) = conn.recv_pairing_message().await.expect("recv c_b")
    else {
        panic!("expected PairSpakeMsg c_b");
    };
    init.verify_spake2_peer_confirmation(&c_b)
        .expect("verify c_b");

    match conn.recv_pairing_message().await.expect("recv cancel") {
        ControlMessage::PairCancel(cancel) => {
            assert_eq!(cancel.reason_code, PairCancelReason::Timeout);
        }
        other => panic!("expected PairCancel(Timeout), got {other:?}"),
    }
    conn.close();

    let srv_err = srv_task
        .await
        .expect("srv join")
        .expect_err("receiver must reject cumulative pre-SPAKE2 + consent delay past 90s");
    let srv_diag = classify_connection_error(ConnectionFailurePhase::Pairing, &srv_err);
    assert_eq!(srv_diag.category, ConnectionFailureCategory::PinExpired);
    assert!(
        rx.trust_store().get_peer(client_dev_id).is_none(),
        "receiver must not commit trust after cumulative delay past PIN_TTL_SECS"
    );
}
