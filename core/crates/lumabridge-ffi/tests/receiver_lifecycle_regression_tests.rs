// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

use lumabridge_ffi::{
    lb_core_release_buffer, lb_node_create, lb_node_destroy, lb_node_host_close,
    lb_node_host_connect, lb_node_host_submit_h264, lb_node_receiver_get_endpoints,
    lb_node_receiver_poll_event, lb_node_receiver_start, lb_node_receiver_stop, LbAbiHeader,
    LbEncodedCodec, LbEncodedFrameMeta, LbHostConnectConfig, LbHostSessionHandle, LbNodeConfig,
    LbNodeHandle, LbNodeRole, LbNodeTransportKind, LbOwnedBuffer, LbPairingApprovalDecision,
    LbPairingApprovalPrompt, LbReceiverEndpoints, LbReceiverEventKind, LbReceiverMediaEvent,
    LbReceiverSessionHandle, LbReceiverStartConfig, LbStatus, LB_PERM_EXTEND_DISPLAY,
};
use std::ffi::c_void;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

fn make_node_cfg(role: LbNodeRole, kind: LbNodeTransportKind, name: &str) -> LbNodeConfig {
    let mut buf = [0u8; 48];
    let bytes = name.as_bytes();
    buf[..bytes.len()].copy_from_slice(bytes);
    LbNodeConfig {
        abi: LbAbiHeader::new::<LbNodeConfig>(),
        role: role as u32,
        transport_kind: kind as u32,
        max_virtual_displays: 1,
        reserved0: 0,
        heartbeat_timeout_ms: 4_000,
        friendly_name: buf,
        friendly_name_len: u32::try_from(bytes.len()).unwrap_or(0),
        reserved1: 0,
    }
}

extern "C" fn approve_pairing_cb(
    _user_ctx: *mut c_void,
    prompt: *const LbPairingApprovalPrompt,
    out_decision: *mut LbPairingApprovalDecision,
) -> LbStatus {
    if prompt.is_null() || out_decision.is_null() {
        return LbStatus::InvalidArgument;
    }
    // SAFETY: Valid pointers supplied by FFI pairing approval dispatcher.
    let p = unsafe { &*prompt };
    let d = unsafe { &mut *out_decision };
    d.abi = LbAbiHeader::new::<LbPairingApprovalDecision>();
    d.pairing_attempt_id = p.pairing_attempt_id;
    d.peer_device_id_hex = p.peer_device_id_hex;
    d.approved = 1;
    d.reserved0 = [0; 2];
    d.granted_base_perms = LB_PERM_EXTEND_DISPLAY;
    LbStatus::Ok
}

fn cstr_len(s: &[u8]) -> usize {
    s.iter().position(|&b| b == 0).unwrap_or(s.len())
}

fn find_free_consecutive_ports(base: u16) -> u16 {
    for offset in (0..2000u16).step_by(2) {
        let Some(p) = base.checked_add(offset) else {
            break;
        };
        let Some(p_next) = p.checked_add(1) else {
            break;
        };
        if let (Ok(t1), Ok(t2), Ok(u1), Ok(u2)) = (
            TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p))),
            TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p_next))),
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p))),
            UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p_next))),
        ) {
            drop((t1, t2, u1, u2));
            return p;
        }
    }
    panic!("failed finding free consecutive port pair near {base}");
}

/// Atomically reserves a consecutive `(p, p + 1)` pair in a non-ephemeral range, keeping the
/// second port bound as the collision blocker so `p + 1` cannot be stolen between probe and bind.
fn reserve_pair_with_second_port_blocked(
    base: u16,
    kind: LbNodeTransportKind,
) -> (u16, Option<UdpSocket>, Option<TcpListener>) {
    for offset in (0..2000u16).step_by(2) {
        let Some(p) = base.checked_add(offset) else {
            break;
        };
        let Some(p_next) = p.checked_add(1) else {
            break;
        };
        match kind {
            LbNodeTransportKind::TcpTls => {
                if let (Ok(p_probe), Ok(blocker_p1)) = (
                    TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p))),
                    TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p_next))),
                ) {
                    drop(p_probe);
                    return (p, None, Some(blocker_p1));
                }
            }
            LbNodeTransportKind::QuicDatagram | LbNodeTransportKind::QuicStream => {
                if let (Ok(p_probe), Ok(blocker_p1)) = (
                    UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p))),
                    UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p_next))),
                ) {
                    drop(p_probe);
                    return (p, Some(blocker_p1), None);
                }
            }
        }
    }
    panic!("failed reserving consecutive port pair with blocked p+1 near {base}");
}

fn make_rx_start_cfg(kind: LbNodeTransportKind, bind: &str) -> LbReceiverStartConfig {
    let mut buf = [0u8; 64];
    let b = bind.as_bytes();
    buf[..b.len()].copy_from_slice(b);
    LbReceiverStartConfig {
        abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
        transport_kind: kind as u32,
        bind_addr_len: u32::try_from(b.len()).unwrap_or(0),
        bind_addr_utf8: buf,
        width: 1920,
        height: 1080,
        fps_num: 60,
        fps_den: 1,
        enable_mdns: 0,
        reserved0: 0,
        reserved1: 0,
        reserved2: 0,
        approval_cb: Some(approve_pairing_cb),
        approval_user_ctx: ptr::null_mut(),
    }
}

fn empty_endpoints() -> LbReceiverEndpoints {
    LbReceiverEndpoints {
        abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
        pair_addr_utf8: [0u8; 64],
        op_addr_utf8: [0u8; 64],
        device_id_hex: [0u8; 65],
        pin_ascii: [0u8; 17],
        reserved0: [0u8; 6],
    }
}

fn make_host_conn_cfg(
    kind: LbNodeTransportKind,
    ep: &LbReceiverEndpoints,
    pin_override: Option<&[u8]>,
    timeout_ms: u32,
) -> LbHostConnectConfig {
    let pair_len = cstr_len(&ep.pair_addr_utf8);
    let op_len = cstr_len(&ep.op_addr_utf8);
    let did_len = cstr_len(&ep.device_id_hex);
    let mut pin_16 = [0u8; 16];
    let pin_len = if let Some(ov) = pin_override {
        pin_16[..ov.len()].copy_from_slice(ov);
        ov.len()
    } else {
        let len = cstr_len(&ep.pin_ascii);
        pin_16[..len].copy_from_slice(&ep.pin_ascii[..len]);
        len
    };
    let mut did_64 = [0u8; 64];
    did_64[..did_len].copy_from_slice(&ep.device_id_hex[..did_len]);
    LbHostConnectConfig {
        abi: LbAbiHeader::new::<LbHostConnectConfig>(),
        transport_kind: kind as u32,
        reserved0: 0,
        pair_addr_utf8: ep.pair_addr_utf8,
        op_addr_utf8: ep.op_addr_utf8,
        pin_ascii: pin_16,
        peer_device_id_hex: did_64,
        pair_addr_len: u32::try_from(pair_len).unwrap_or(0),
        op_addr_len: u32::try_from(op_len).unwrap_or(0),
        pin_len: u32::try_from(pin_len).unwrap_or(0),
        peer_device_id_len: u32::try_from(did_len).unwrap_or(0),
        width: 1920,
        height: 1080,
        fps_num: 60,
        fps_den: 1,
        initial_bitrate_bps: 15_000_000,
        timeout_ms,
        approval_cb: Some(approve_pairing_cb),
        approval_user_ctx: ptr::null_mut(),
    }
}

#[test]
fn repro_fixed_nonzero_bind_port_allocates_consecutive_op_port() {
    for (idx, kind) in [
        LbNodeTransportKind::TcpTls,
        LbNodeTransportKind::QuicDatagram,
    ]
    .into_iter()
    .enumerate()
    {
        let p = find_free_consecutive_ports(45420 + u16::try_from(idx * 20).unwrap_or(0));
        let bind_str = format!("127.0.0.1:{p}");
        let rx_cfg = make_node_cfg(LbNodeRole::Controller, kind, "FixedPortRx");
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );

        let rx_start_cfg = make_rx_start_cfg(kind, &bind_str);
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        let start_st =
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) };
        assert_eq!(
            start_st,
            LbStatus::Ok,
            "fixed non-zero bind port {bind_str} failed ({kind:?})"
        );

        let mut ep = empty_endpoints();
        assert_eq!(
            unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
            LbStatus::Ok
        );
        let pair_ep = std::str::from_utf8(&ep.pair_addr_utf8[..cstr_len(&ep.pair_addr_utf8)])
            .expect("pair utf8");
        let op_ep =
            std::str::from_utf8(&ep.op_addr_utf8[..cstr_len(&ep.op_addr_utf8)]).expect("op utf8");
        assert_eq!(pair_ep, format!("127.0.0.1:{p}"));
        assert_eq!(op_ep, format!("127.0.0.1:{}", p + 1));

        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }
}

#[test]
fn repro_stale_tcp_probe_on_op_port_does_not_kill_receiver() {
    let rx_cfg = make_node_cfg(
        LbNodeRole::Controller,
        LbNodeTransportKind::TcpTls,
        "ProbeResilientRx",
    );
    let host_cfg = make_node_cfg(
        LbNodeRole::Host,
        LbNodeTransportKind::TcpTls,
        "ProbeResilientHost",
    );
    let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
    let mut host_node: *mut LbNodeHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
        LbStatus::Ok
    );
    assert_eq!(
        unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
        LbStatus::Ok
    );

    let rx_start_cfg = make_rx_start_cfg(LbNodeTransportKind::TcpTls, "127.0.0.1:0");
    let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
        LbStatus::Ok
    );

    let mut ep = empty_endpoints();
    assert_eq!(
        unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
        LbStatus::Ok
    );
    let op_str =
        std::str::from_utf8(&ep.op_addr_utf8[..cstr_len(&ep.op_addr_utf8)]).expect("op utf8");
    let op_addr: SocketAddr = op_str.parse().expect("op addr");

    // Simulate a pre-flight raw TCP probe hitting the operational port before pairing completes.
    let probe = TcpStream::connect(op_addr).expect("raw tcp probe connect");
    drop(probe);

    let host_conn_cfg = make_host_conn_cfg(LbNodeTransportKind::TcpTls, &ep, None, 8_000);
    let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
    let conn_st =
        unsafe { lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess) };
    assert_eq!(
        conn_st,
        LbStatus::Ok,
        "stale raw TCP probe on op_port must not kill receiver operational accept"
    );

    assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}

fn poll_until_session_closed(rx_sess: *mut LbReceiverSessionHandle, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut evt = LbReceiverMediaEvent {
            abi: LbAbiHeader::new::<LbReceiverMediaEvent>(),
            kind: 0,
            display_id: 0,
            gop_id: 0,
            frame_id: 0,
            video_flags: 0,
            capture_ts_us: 0,
            encode_done_ts_us: 0,
            session_id: 0,
            payload: LbOwnedBuffer {
                data: ptr::null(),
                len: 0,
                capacity: 0,
                release: None,
                user_ctx: ptr::null_mut(),
            },
            force_idr_requested: 0,
            padding_reserved: [0u8; 7],
        };
        if unsafe { lb_node_receiver_poll_event(rx_sess, 100, &raw mut evt) } != LbStatus::Ok {
            return false;
        }
        if evt.kind == LbReceiverEventKind::SessionClosed as u32 {
            return true;
        }
    }
    false
}

#[test]
fn fixed_port_65535_rejected_with_invalid_argument_quic_and_tcp() {
    for kind in [
        LbNodeTransportKind::QuicDatagram,
        LbNodeTransportKind::TcpTls,
    ] {
        let rx_cfg = make_node_cfg(LbNodeRole::Controller, kind, "PortOverflowRx");
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );
        let start_cfg = make_rx_start_cfg(kind, "127.0.0.1:65535");
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const start_cfg, &raw mut rx_sess) },
            LbStatus::InvalidArgument
        );
        assert!(rx_sess.is_null());
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }
}

#[test]
fn fixed_port_second_port_collision_releases_first_socket_quic_and_tcp() {
    for kind in [
        LbNodeTransportKind::QuicDatagram,
        LbNodeTransportKind::TcpTls,
    ] {
        // Use non-ephemeral bases (below Linux 32768..60999 and Windows 49152..65535) and hold
        // p + 1 continuously from discovery until explicit release.
        let base = match kind {
            LbNodeTransportKind::QuicDatagram | LbNodeTransportKind::QuicStream => 24100,
            LbNodeTransportKind::TcpTls => 26100,
        };
        let (p, blocker_udp, blocker_tcp) = reserve_pair_with_second_port_blocked(base, kind);

        let rx_cfg = make_node_cfg(LbNodeRole::Controller, kind, "PartialBindRx");
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );
        let start_cfg = make_rx_start_cfg(kind, &format!("127.0.0.1:{p}"));
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const start_cfg, &raw mut rx_sess) },
            LbStatus::Faulted
        );
        assert!(rx_sess.is_null());

        // First socket p MUST have been released cleanly on partial bind failure.
        if kind == LbNodeTransportKind::TcpTls {
            let probe = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p)))
                .expect("pair port p must be released after op_port bind failure");
            drop(probe);
        } else {
            let probe = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p)))
                .expect("pair port p must be released after op_port bind failure");
            drop(probe);
        }

        drop(blocker_udp);
        drop(blocker_tcp);

        // Now both p and p+1 are free; start must succeed and stop must release both sockets.
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const start_cfg, &raw mut rx_sess) },
            LbStatus::Ok
        );
        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);

        if kind == LbNodeTransportKind::TcpTls {
            let _a = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p)))
                .expect("pair port released after stop");
            let _b = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p + 1)))
                .expect("op port released after stop");
        } else {
            let _a = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p)))
                .expect("pair port released after stop");
            let _b = std::net::UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], p + 1)))
                .expect("op port released after stop");
        }
    }
}

#[test]
fn spurious_pair_probe_flood_hits_dos_cap_and_emits_session_closed() {
    let rx_cfg = make_node_cfg(
        LbNodeRole::Controller,
        LbNodeTransportKind::TcpTls,
        "PairFloodRx",
    );
    let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
        LbStatus::Ok
    );

    let p = find_free_consecutive_ports(44600);
    let start_cfg = make_rx_start_cfg(LbNodeTransportKind::TcpTls, &format!("127.0.0.1:{p}"));
    let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_receiver_start(rx_node, &raw const start_cfg, &raw mut rx_sess) },
        LbStatus::Ok
    );

    let pair_sa = SocketAddr::from(([127, 0, 0, 1], p));
    for _ in 0..20 {
        let _ = std::net::TcpStream::connect_timeout(&pair_sa, Duration::from_millis(500));
    }

    assert!(
        poll_until_session_closed(rx_sess, Duration::from_secs(10)),
        "receiver must cap spurious pairing probes and emit SessionClosed without waiting 90s"
    );

    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);

    let _a = std::net::TcpListener::bind(pair_sa).expect("pair port released after DoS cap");
    let _b = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p + 1)))
        .expect("op port released after DoS cap");
}

#[test]
fn spurious_op_probe_flood_hits_dos_cap_and_emits_session_closed() {
    let rx_cfg = make_node_cfg(
        LbNodeRole::Controller,
        LbNodeTransportKind::TcpTls,
        "OpFloodRx",
    );
    let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
        LbStatus::Ok
    );

    let p = find_free_consecutive_ports(45100);
    let start_cfg = make_rx_start_cfg(LbNodeTransportKind::TcpTls, &format!("127.0.0.1:{p}"));
    let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_receiver_start(rx_node, &raw const start_cfg, &raw mut rx_sess) },
        LbStatus::Ok
    );

    let mut ep = empty_endpoints();
    assert_eq!(
        unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
        LbStatus::Ok
    );

    // Pair with a host pointing operational port to a closed/wrong port so pairing succeeds
    // and leaves op_srv open, then flood op_port (p + 1) with spurious TCP closes.
    let closed_port = find_free_consecutive_ports(45600);
    let mut ep_bad_op = ep;
    let bad_op_str = format!("127.0.0.1:{closed_port}");
    ep_bad_op.op_addr_utf8 = [0u8; 64];
    ep_bad_op.op_addr_utf8[..bad_op_str.len()].copy_from_slice(bad_op_str.as_bytes());

    let host_cfg = make_node_cfg(LbNodeRole::Host, LbNodeTransportKind::TcpTls, "OpFloodHost");
    let mut host_node: *mut LbNodeHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
        LbStatus::Ok
    );
    let host_conn_cfg = make_host_conn_cfg(LbNodeTransportKind::TcpTls, &ep_bad_op, None, 5_000);
    let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess) },
        LbStatus::Faulted
    );

    let op_sa = SocketAddr::from(([127, 0, 0, 1], p + 1));
    for _ in 0..20 {
        let _ = std::net::TcpStream::connect_timeout(&op_sa, Duration::from_millis(500));
    }

    assert!(
        poll_until_session_closed(rx_sess, Duration::from_secs(10)),
        "receiver must cap spurious operational probes and emit SessionClosed before 30s"
    );

    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);

    let _a = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], p)))
        .expect("pair port released");
    let _b = std::net::TcpListener::bind(op_sa).expect("op port released");
}

fn discover_bind_ipv4_preferring_non_loopback() -> Ipv4Addr {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.1:9").is_ok() {
            if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
                let ip = *v4.ip();
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && TcpListener::bind(SocketAddr::from((ip, 0))).is_ok()
                {
                    return ip;
                }
            }
        }
    }
    Ipv4Addr::LOCALHOST
}

fn find_free_consecutive_ports_on(ip: Ipv4Addr, base: u16) -> u16 {
    for offset in (0..200).step_by(2) {
        let p = base + offset;
        if let (Ok(t1), Ok(t2), Ok(u1), Ok(u2)) = (
            TcpListener::bind(SocketAddr::new(IpAddr::V4(ip), p)),
            TcpListener::bind(SocketAddr::new(IpAddr::V4(ip), p + 1)),
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(ip), p)),
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(ip), p + 1)),
        ) {
            drop((t1, t2, u1, u2));
            return p;
        }
    }
    panic!("failed finding free consecutive port pair on {ip} near {base}");
}

#[test]
fn non_loopback_fixed_consecutive_ports_quic_and_tcp_pairing_succeeds() {
    let bind_ip = discover_bind_ipv4_preferring_non_loopback();
    for (idx, kind) in [
        LbNodeTransportKind::QuicDatagram,
        LbNodeTransportKind::TcpTls,
    ]
    .into_iter()
    .enumerate()
    {
        let p =
            find_free_consecutive_ports_on(bind_ip, 46420 + u16::try_from(idx * 20).unwrap_or(0));
        let bind_str = format!("{bind_ip}:{p}");

        let rx_cfg = make_node_cfg(LbNodeRole::Controller, kind, "NonLoopbackRx");
        let host_cfg = make_node_cfg(LbNodeRole::Host, kind, "NonLoopbackHost");
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        let mut host_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
            LbStatus::Ok
        );

        let rx_start_cfg = make_rx_start_cfg(kind, &bind_str);
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
            LbStatus::Ok
        );

        let mut ep = empty_endpoints();
        assert_eq!(
            unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
            LbStatus::Ok
        );

        let host_conn_cfg = make_host_conn_cfg(kind, &ep, None, 8_000);
        let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
            },
            LbStatus::Ok,
            "non-loopback pairing failed on {bind_str} ({kind:?})"
        );

        let payload_idr = vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29, 0xAA, 0xBB];
        let meta = LbEncodedFrameMeta {
            abi: LbAbiHeader::new::<LbEncodedFrameMeta>(),
            session_id: 1,
            capture_ts_us: 1_000,
            encode_done_ts_us: 1_400,
            submit_qpc_ticks: 10,
            codec: LbEncodedCodec::H264AnnexB as u32,
            flags: 1,
            frame_id: 1,
            display_id: 0,
            gop_id: 1,
        };
        assert_eq!(
            unsafe {
                lb_node_host_submit_h264(
                    host_sess,
                    &raw const meta,
                    payload_idr.as_ptr(),
                    payload_idr.len(),
                )
            },
            LbStatus::Ok
        );

        let mut evt = LbReceiverMediaEvent {
            abi: LbAbiHeader::new::<LbReceiverMediaEvent>(),
            kind: 0,
            display_id: 0,
            gop_id: 0,
            frame_id: 0,
            video_flags: 0,
            capture_ts_us: 0,
            encode_done_ts_us: 0,
            session_id: 0,
            payload: LbOwnedBuffer {
                data: ptr::null(),
                len: 0,
                capacity: 0,
                release: None,
                user_ctx: ptr::null_mut(),
            },
            force_idr_requested: 0,
            padding_reserved: [0u8; 7],
        };
        let mut got_frame = false;
        for _ in 0..40 {
            assert_eq!(
                unsafe { lb_node_receiver_poll_event(rx_sess, 50, &raw mut evt) },
                LbStatus::Ok
            );
            if evt.kind == LbReceiverEventKind::VideoFrame as u32 {
                assert_eq!(evt.frame_id, 1);
                let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
                got_frame = true;
                break;
            }
        }
        assert!(
            got_frame,
            "receiver did not receive frame on {bind_str} ({kind:?})"
        );

        assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }
}

#[test]
fn cross_process_fixed_consecutive_ports_h264_e2e_non_loopback_or_loopback() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let core_manifest = manifest_dir
        .parent()
        .expect("crates")
        .parent()
        .expect("core")
        .join("Cargo.toml");
    let build_status = Command::new("cargo")
        .arg("build")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(&core_manifest)
        .arg("-p")
        .arg("lumabridge-core")
        .arg("--bin")
        .arg("lumabridge_node")
        .status()
        .expect("build lumabridge_node");
    assert!(build_status.success(), "cargo build lumabridge_node failed");

    let target_root = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| core_manifest.parent().expect("core").join("target"));
    let target_bin = target_root.join("debug").join(if cfg!(windows) {
        "lumabridge_node.exe"
    } else {
        "lumabridge_node"
    });
    assert!(
        target_bin.is_file(),
        "lumabridge_node binary missing at {}",
        target_bin.display()
    );

    let bind_ip = discover_bind_ipv4_preferring_non_loopback();
    let p = find_free_consecutive_ports_on(bind_ip, 47420);
    let bind_str = format!("{bind_ip}:{p}");
    let diag_log =
        std::env::temp_dir().join(format!("lb_cross_proc_diag_{}.log", std::process::id()));
    let _ = std::fs::remove_file(&diag_log);

    let mut rx_child = Command::new(&target_bin)
        .args([
            "--mode",
            "receiver",
            "--transport",
            "quic-datagram",
            "--bind",
            &bind_str,
            "--frames",
            "15",
            "--fps",
            "60",
            "--ci-auto-approve-pairing",
        ])
        .env("LUMABRIDGE_DIAG_LOG_PATH", &diag_log)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn receiver");

    let rx_stdout = rx_child.stdout.take().expect("rx stdout");
    let mut reader = BufReader::new(rx_stdout);
    let mut ready_line = String::new();
    for _ in 0..32 {
        ready_line.clear();
        let n = reader.read_line(&mut ready_line).expect("read ready");
        if n == 0 || ready_line.starts_with("READY ") {
            break;
        }
    }
    let payload = ready_line
        .trim()
        .strip_prefix("READY ")
        .expect("READY prefix");
    let parts: Vec<&str> = payload.split('|').collect();
    assert_eq!(parts.len(), 4, "malformed READY line");
    assert_eq!(parts[0], format!("{bind_ip}:{p}"));
    assert_eq!(parts[1], format!("{bind_ip}:{}", p + 1));

    let host_out = Command::new(&target_bin)
        .args([
            "--mode",
            "host",
            "--transport",
            "quic-datagram",
            "--connect",
            parts[0],
            "--op-connect",
            parts[1],
            "--peer-device-hex",
            parts[2],
            "--pin-stdin",
            "--frames",
            "15",
            "--fps",
            "60",
            "--send-blank-end",
            "--ci-auto-approve-pairing",
        ])
        .env("LUMABRIDGE_DIAG_LOG_PATH", &diag_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            if let Some(mut stdin) = child.stdin.take() {
                writeln!(stdin, "{}", parts[3])?;
            }
            child.wait_with_output()
        })
        .expect("run host child");
    assert!(
        host_out.status.success(),
        "host child failed: {}",
        String::from_utf8_lossy(&host_out.stderr)
    );

    let rx_out = rx_child.wait_with_output().expect("wait receiver child");
    assert!(
        rx_out.status.success(),
        "receiver child failed: {}",
        String::from_utf8_lossy(&rx_out.stderr)
    );

    let diag_contents = std::fs::read_to_string(&diag_log).expect("read cross-proc diag log");
    assert!(diag_contents.contains("event=listeners_bound"));
    assert!(!diag_contents.contains(parts[3]));
    let _ = std::fs::remove_file(&diag_log);
}

#[test]
fn repro_pairing_termination_emits_session_closed_not_zombie_none() {
    let rx_cfg = make_node_cfg(
        LbNodeRole::Controller,
        LbNodeTransportKind::TcpTls,
        "NoZombieRx",
    );
    let host_cfg = make_node_cfg(
        LbNodeRole::Host,
        LbNodeTransportKind::TcpTls,
        "WrongPinHost",
    );
    let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
    let mut host_node: *mut LbNodeHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
        LbStatus::Ok
    );
    assert_eq!(
        unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
        LbStatus::Ok
    );

    let rx_start_cfg = make_rx_start_cfg(LbNodeTransportKind::TcpTls, "127.0.0.1:0");
    let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
        LbStatus::Ok
    );

    let mut ep = empty_endpoints();
    assert_eq!(
        unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
        LbStatus::Ok
    );

    let bad_pin = if &ep.pin_ascii[..8] == b"00000000" {
        b"11111111"
    } else {
        b"00000000"
    };
    let host_conn_cfg = make_host_conn_cfg(LbNodeTransportKind::TcpTls, &ep, Some(bad_pin), 5_000);
    for idx in 0..3 {
        if idx == 1 {
            // Respect AuthRateLimiter exponential backoff (1s after 1st, 2s after 2nd failure).
            std::thread::sleep(Duration::from_millis(1150));
        } else if idx == 2 {
            std::thread::sleep(Duration::from_millis(2200));
        }
        let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
            },
            LbStatus::Faulted
        );
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut saw_closed = false;
    while Instant::now() < deadline {
        let mut evt = LbReceiverMediaEvent {
            abi: LbAbiHeader::new::<LbReceiverMediaEvent>(),
            kind: 0,
            display_id: 0,
            gop_id: 0,
            frame_id: 0,
            video_flags: 0,
            capture_ts_us: 0,
            encode_done_ts_us: 0,
            session_id: 0,
            payload: LbOwnedBuffer {
                data: ptr::null(),
                len: 0,
                capacity: 0,
                release: None,
                user_ctx: ptr::null_mut(),
            },
            force_idr_requested: 0,
            padding_reserved: [0u8; 7],
        };
        assert_eq!(
            unsafe { lb_node_receiver_poll_event(rx_sess, 100, &raw mut evt) },
            LbStatus::Ok
        );
        if evt.kind == LbReceiverEventKind::SessionClosed as u32 {
            saw_closed = true;
            break;
        }
    }
    assert!(
        saw_closed,
        "receiver must emit SessionClosed when pairing terminates instead of staying zombie"
    );

    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}
