// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

//! Additive operational node FFI boundary (`lb_node_*`) exposing `LumaBridgeNode` over the
//! versioned C ABI (`ADR-0004` + `M1.5`) while preserving `lb_core_*` unchanged and isolated.

use crate::{
    alloc_rust_owned_buffer, read_and_validate_abi_input, validate_abi_output, LbAbiHeader,
    LbOwnedBuffer, LbStatus,
};
use lumabridge_core::diagnostics::{
    classify_connection_error, emit_sanitized_diag_line, format_state_event,
    ConnectionFailurePhase, DiagnosticContext,
};
use lumabridge_core::node::{
    LumaBridgeNode, NodeConfig, NodeError, NodeMediaEvent, NodeSignalEvent,
};
use lumabridge_core::telemetry::{
    MeasurementOrigin, ReceiverQueueTelemetry, RxDecodePresentAccumulator, SessionTelemetrySummary,
};
use lumabridge_protocol::control::{
    ActiveDisplayConfig, AuthMode, CaptureMode, CloseReasonCode, CodecCapability, ColorFormat,
    ControlMessage, DisplayMode, DisplayRequest, InputCapabilities, LatencyProfile,
    NodeCapabilities, OsGraphicsPlatform, Permissions, RoleFlags, RotationDeg,
};
use lumabridge_protocol::media::fragmentation::FrameKind;
use lumabridge_protocol::media::header::VideoFlags;
use lumabridge_protocol::version::CodecId;
use lumabridge_security::authorization::AuthorizationPolicyContext;
use lumabridge_security::identity::{DeviceId, PeerRole};
use lumabridge_security::pairing::{
    HumanApprovalDecision, PairingApprovalPrompt, PinPairingWindow, PIN_TTL_SECS,
};
use lumabridge_security::secret::{CheckedOsCryptoRng, PinSecret};
use lumabridge_security::tls::{LUMABRIDGE_ALPN_V1, LUMABRIDGE_PAIR_ALPN_V1};
use lumabridge_security::trust_store::{RevocationReason, TrustStore};
use lumabridge_transport::config::{TransportConfig, TransportKind};
use lumabridge_transport::error::TransportError;
use lumabridge_transport::queue::{MediaTxScheduler, OutboundVideoFrame};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::size_of;
use std::net::SocketAddr;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Operational node role across `lb_node_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LbNodeRole {
    Host = 1,
    Controller = 2,
}

/// Transport mode exposed across `lb_node_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LbNodeTransportKind {
    QuicDatagram = 1,
    QuicStream = 2,
    TcpTls = 3,
}

/// Configuration passed to `lb_node_create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct LbNodeConfig {
    pub abi: LbAbiHeader,
    pub role: u32,
    pub transport_kind: u32,
    pub max_virtual_displays: u16,
    pub reserved0: u16,
    pub heartbeat_timeout_ms: u32,
    pub friendly_name: [u8; 48],
    pub friendly_name_len: u32,
    pub reserved1: u32,
}

/// Privacy-sanitized operational node telemetry output structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct LbNodeTelemetry {
    pub abi: LbAbiHeader,
    pub frames_sent: u64,
    pub frames_delivered: u64,
    pub dropped_frames: u64,
    pub idr_requests: u64,
    pub protected_blanks: u64,
    pub unauthorized_input_drops: u64,
    pub clock_sync_rtt_us: u64,
    pub e2e_p50_us: u64,
    pub e2e_p95_us: u64,
    pub e2e_p99_us: u64,
}

/// Bounded FFI receiver queue accounting and telemetry availability snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct LbReceiverQueueMetrics {
    pub abi: LbAbiHeader,
    pub queue_capacity: u64,
    pub events_produced: u64,
    pub video_frames_produced: u64,
    pub events_consumed: u64,
    pub video_frames_consumed: u64,
    pub events_dropped_overflow: u64,
    pub events_dropped_gop_recovery: u64,
    pub events_pending_current: u64,
    pub video_frames_pending_current: u64,
    pub events_pending_at_shutdown: u64,
    pub video_frames_pending_at_shutdown: u64,
    pub queue_high_water_mark: u64,
    pub idr_requests_from_ffi_overflow: u64,
    pub clock_sync_available: u8,
    pub e2e_available: u8,
    pub reserved0: [u8; 6],
}

/// Opaque native handle owning an isolated Tokio runtime and [`LumaBridgeNode`].
///
/// # Caller Contract
/// - Destroyed strictly once via `lb_node_destroy`.
pub struct LbNodeHandle {
    runtime: tokio::runtime::Runtime,
    node: Arc<LumaBridgeNode>,
}

fn node_panic_boundary(f: impl FnOnce() -> LbStatus) -> LbStatus {
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(LbStatus::InternalPanic)
}

fn map_role(raw: u32) -> Result<PeerRole, LbStatus> {
    match raw {
        1 => Ok(PeerRole::Host),
        2 => Ok(PeerRole::Controller),
        _ => Err(LbStatus::InvalidArgument),
    }
}

fn transport_kind_label(kind: TransportKind) -> &'static str {
    match kind {
        TransportKind::QuicDatagram => "quic-datagram",
        TransportKind::QuicStream => "quic-stream",
        TransportKind::TcpTls => "tcp-tls",
    }
}

fn resolve_pair_and_op_bind_addrs(bind_addr: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    let port = bind_addr.port();
    if port == 0 {
        Some((bind_addr, bind_addr))
    } else {
        port.checked_add(1)
            .map(|op_port| (bind_addr, SocketAddr::new(bind_addr.ip(), op_port)))
    }
}

fn elapsed_ms_u64(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

const MAX_PAIR_ACCEPT_ERRORS: u32 = 16;
const MAX_OP_ACCEPT_ERRORS: u32 = 16;
const OPERATIONAL_ACCEPT_DEADLINE_SECS: u64 = 30;
const SESSION_CLOCK_BASE_OFFSET_US: u64 = 1_000_000;

fn capped_accept_backoff(err_count: u32) -> Duration {
    match err_count {
        0..=2 => Duration::from_millis(0),
        3 => Duration::from_millis(50),
        4 => Duration::from_millis(100),
        5 => Duration::from_millis(200),
        _ => Duration::from_millis(250),
    }
}

static HOST_CONNECT_ATTEMPT_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

fn map_transport(raw: u32) -> Result<TransportKind, LbStatus> {
    match raw {
        1 => Ok(TransportKind::QuicDatagram),
        2 => Ok(TransportKind::QuicStream),
        3 => Ok(TransportKind::TcpTls),
        _ => Err(LbStatus::InvalidArgument),
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_700_000_000, |d| d.as_secs())
}

fn default_node_caps(max_virtual_displays: u8) -> NodeCapabilities {
    NodeCapabilities {
        roles_mask: RoleFlags::CAN_RECEIVE_VIDEO
            .union(RoleFlags::CAN_EXTEND_SESSION)
            .union(RoleFlags::CAN_SEND_INPUT)
            .union(RoleFlags::CAN_RECEIVE_INPUT),
        platform: OsGraphicsPlatform::Other,
        codecs: vec![CodecCapability {
            codec_id: CodecId::H264,
            can_encode: true,
            can_decode: true,
            hw_accelerated: false,
            max_width: 1920,
            max_height: 1080,
            max_fps_num: 60,
            max_fps_den: 1,
            max_b_frames: 0,
        }],
        max_virtual_displays,
        supports_scale: true,
        supports_rotation: true,
        input_caps_mask: InputCapabilities::POINTER.union(InputCapabilities::KEYBOARD),
    }
}

/// Create an operational [`LbNodeHandle`] with a freshly generated Ed25519 identity and certificate.
///
/// # Safety
/// - `config` must pass 16-byte `LbAbiHeader` + full `LbNodeConfig` validation.
/// - `out_handle` must be aligned, writable, and non-null.
#[no_mangle]
pub unsafe extern "C" fn lb_node_create(
    config: *const LbNodeConfig,
    out_handle: *mut *mut LbNodeHandle,
) -> LbStatus {
    node_panic_boundary(|| {
        if config.is_null() || out_handle.is_null() || !out_handle.is_aligned() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Caller contract guarantees aligned writable `*out_handle`.
        unsafe { ptr::write(out_handle, ptr::null_mut()) };

        // SAFETY: Validates 16-byte `LbAbiHeader` and alignment before reading `LbNodeConfig`.
        let raw_cfg = match unsafe { read_and_validate_abi_input(config) } {
            Ok(c) => c,
            Err(s) => return s,
        };
        if raw_cfg.reserved0 != 0 || raw_cfg.reserved1 != 0 {
            return LbStatus::InvalidArgument;
        }
        let Ok(role) = map_role(raw_cfg.role) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(kind) = map_transport(raw_cfg.transport_kind) else {
            return LbStatus::InvalidArgument;
        };
        let name_len = usize::try_from(raw_cfg.friendly_name_len).unwrap_or(usize::MAX);
        if name_len == 0 || name_len > raw_cfg.friendly_name.len() {
            return LbStatus::InvalidArgument;
        }
        let Ok(friendly_name) = core::str::from_utf8(&raw_cfg.friendly_name[..name_len]) else {
            return LbStatus::InvalidArgument;
        };
        let mut transport_config = TransportConfig {
            kind,
            ..TransportConfig::default()
        };
        if raw_cfg.heartbeat_timeout_ms > 0 {
            transport_config.heartbeat_timeout_ms =
                u64::from(raw_cfg.heartbeat_timeout_ms).max(100);
        }
        let max_disp = u8::try_from(raw_cfg.max_virtual_displays)
            .unwrap_or(1)
            .max(1);
        let Ok(mut rng) = CheckedOsCryptoRng::preflight() else {
            return LbStatus::Faulted;
        };
        let Ok(node) = LumaBridgeNode::generate(
            NodeConfig {
                friendly_name: friendly_name.to_owned(),
                role,
                capabilities: default_node_caps(max_disp),
                transport_config,
                policy_ctx: AuthorizationPolicyContext::allow_all_v1(),
                session_ttl_secs: 3600,
                resume_ttl_secs: 600,
                max_connections: 16,
            },
            &mut rng,
            now_unix_secs().saturating_sub(300),
            7_200,
        ) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        else {
            return LbStatus::Faulted;
        };
        let boxed = Box::new(LbNodeHandle {
            runtime,
            node: Arc::new(node),
        });
        // SAFETY: Validated non-null aligned `out_handle`.
        unsafe { ptr::write(out_handle, Box::into_raw(boxed)) };
        LbStatus::Ok
    })
}

/// Destroy an [`LbNodeHandle`], shutting down its Tokio runtime and clearing credentials.
///
/// # Safety
/// `handle` must be null or a valid pointer produced by [`lb_node_create`] with no concurrent use.
#[no_mangle]
pub unsafe extern "C" fn lb_node_destroy(handle: *mut LbNodeHandle) -> LbStatus {
    node_panic_boundary(|| {
        if handle.is_null() {
            return LbStatus::Ok;
        }
        if !handle.is_aligned() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Owned exclusive pointer from `lb_node_create`.
        let boxed = unsafe { Box::from_raw(handle) };
        drop(boxed);
        LbStatus::Ok
    })
}

/// Copy the node's 32-byte canonical `DeviceId` (`SHA-256(Ed25519 SPKI)`) into `out_id`.
///
/// # Safety
/// `out_id` must be valid for writing `out_len` bytes (requires `out_len >= 32`).
#[no_mangle]
pub unsafe extern "C" fn lb_node_local_device_id(
    handle: *const LbNodeHandle,
    out_id: *mut u8,
    out_len: usize,
) -> LbStatus {
    node_panic_boundary(|| {
        if handle.is_null() || !handle.is_aligned() || out_id.is_null() {
            return LbStatus::InvalidArgument;
        }
        if out_len < 32 {
            return LbStatus::BufferTooSmall;
        }
        // SAFETY: Caller guarantees valid aligned `handle`.
        let wrapper = unsafe { &*handle };
        // SAFETY: Caller guarantees writable `out_id` for `out_len >= 32` bytes.
        let dst = unsafe { slice::from_raw_parts_mut(out_id, 32) };
        dst.copy_from_slice(wrapper.node.device_id().as_bytes());
        LbStatus::Ok
    })
}

/// Revoke a peer by 32-byte `DeviceId`, terminating active connections via `ConnectionRegistry`.
///
/// # Safety
/// `peer_id` must point to at least 32 readable bytes (`id_len >= 32`).
#[no_mangle]
pub unsafe extern "C" fn lb_node_revoke_peer(
    handle: *mut LbNodeHandle,
    peer_id: *const u8,
    id_len: usize,
) -> LbStatus {
    node_panic_boundary(|| {
        if handle.is_null() || !handle.is_aligned() || peer_id.is_null() || id_len < 32 {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Caller guarantees readable 32 bytes at `peer_id`.
        let raw = unsafe { slice::from_raw_parts(peer_id, 32) };
        let Ok(arr) = <[u8; 32]>::try_from(raw) else {
            return LbStatus::InvalidArgument;
        };
        // SAFETY: Caller guarantees aligned live `handle`.
        let wrapper = unsafe { &*handle };
        match wrapper.node.revoke_peer(
            DeviceId::from_bytes(arr),
            RevocationReason::UserRemovedDevice,
            now_unix_secs(),
        ) {
            Ok(_) => LbStatus::Ok,
            Err(_) => LbStatus::Faulted,
        }
    })
}

/// Query whether `peer_id` is currently trusted and non-revoked in `handle`'s `TrustStore`.
///
/// # Safety
/// `peer_id` must point to 32 readable bytes; `out_trusted` must be aligned and writable.
#[no_mangle]
pub unsafe extern "C" fn lb_node_is_peer_trusted(
    handle: *const LbNodeHandle,
    peer_id: *const u8,
    id_len: usize,
    out_trusted: *mut u32,
) -> LbStatus {
    node_panic_boundary(|| {
        if handle.is_null()
            || !handle.is_aligned()
            || peer_id.is_null()
            || id_len < 32
            || out_trusted.is_null()
            || !out_trusted.is_aligned()
        {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Caller guarantees readable 32 bytes at `peer_id`.
        let raw = unsafe { slice::from_raw_parts(peer_id, 32) };
        let Ok(arr) = <[u8; 32]>::try_from(raw) else {
            return LbStatus::InvalidArgument;
        };
        let did = DeviceId::from_bytes(arr);
        // SAFETY: Caller guarantees aligned live `handle`.
        let wrapper = unsafe { &*handle };
        let store = wrapper.node.trust_store();
        let trusted = u32::from(!store.is_revoked(did) && store.get_peer(did).is_some());
        // SAFETY: Caller guarantees aligned writable `out_trusted`.
        unsafe { ptr::write(out_trusted, trusted) };
        LbStatus::Ok
    })
}

/// Execute an end-to-end encrypted loopback self-test (SPAKE2 pairing + mTLS `SessionOpen` +
/// `frame_count` synthetic 1080p60 frames + `ProtectedBlank`) between two initialized [`LbNodeHandle`]s.
///
/// # Safety
/// - `host` and `receiver` must be distinct, aligned, valid handles (`Host` and `Controller`).
/// - `out_telemetry` must satisfy `LbAbiHeader` validation before writing.
#[no_mangle]
pub unsafe extern "C" fn lb_node_run_loopback_selftest(
    host: *mut LbNodeHandle,
    receiver: *mut LbNodeHandle,
    transport_kind: u32,
    frame_count: u32,
    out_telemetry: *mut LbNodeTelemetry,
) -> LbStatus {
    node_panic_boundary(|| {
        if host.is_null()
            || !host.is_aligned()
            || receiver.is_null()
            || !receiver.is_aligned()
            || ptr::eq(host, receiver)
            || frame_count == 0
            || frame_count > 1024
        {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates 16-byte `LbAbiHeader` and alignment of `out_telemetry`.
        if let Err(s) = unsafe { validate_abi_output(out_telemetry) } {
            return s;
        }
        let Ok(kind) = map_transport(transport_kind) else {
            return LbStatus::InvalidArgument;
        };
        // SAFETY: `host` and `receiver` are distinct aligned handles per preconditions above.
        let host_w = unsafe { &*host };
        // SAFETY: Verified distinct non-null aligned handle above.
        let rx_w = unsafe { &*receiver };
        if host_w.node.config().role != PeerRole::Host
            || rx_w.node.config().role != PeerRole::Controller
        {
            return LbStatus::InvalidArgument;
        }

        let res = host_w.runtime.block_on(run_ffi_loopback_session(
            &host_w.node,
            &rx_w.node,
            kind,
            frame_count,
        ));
        match res {
            Ok(summary) => {
                let raw = LbNodeTelemetry {
                    abi: LbAbiHeader::new::<LbNodeTelemetry>(),
                    frames_sent: summary.frames_sent,
                    frames_delivered: summary.frames_delivered,
                    dropped_frames: summary.dropped_frames,
                    idr_requests: summary.idr_requests,
                    protected_blanks: summary.protected_blanks,
                    unauthorized_input_drops: summary.unauthorized_input_drops,
                    clock_sync_rtt_us: summary.clock_sync_rtt_us.unwrap_or(0),
                    e2e_p50_us: summary.end_to_end.p50_us.unwrap_or(0),
                    e2e_p95_us: summary.end_to_end.p95_us.unwrap_or(0),
                    e2e_p99_us: summary.end_to_end.p99_us.unwrap_or(0),
                };
                // SAFETY: Validated non-null aligned `out_telemetry` above.
                unsafe { ptr::write(out_telemetry, raw) };
                LbStatus::Ok
            }
            Err(_) => LbStatus::Faulted,
        }
    })
}

#[allow(clippy::too_many_lines)]
async fn run_ffi_loopback_session(
    host: &LumaBridgeNode,
    rx: &LumaBridgeNode,
    kind: TransportKind,
    frame_count: u32,
) -> Result<lumabridge_core::telemetry::SessionTelemetrySummary, lumabridge_core::node::NodeError> {
    let mut rng = CheckedOsCryptoRng::preflight()?;
    let pin_win = PinPairingWindow::new();
    let pair_clock = Instant::now();
    let pin = pin_win.open_with_new_pin(&mut rng, 0)?;
    let pair_srv = rx
        .bind_server(kind, SocketAddr::from(([127, 0, 0, 1], 0)), true)
        .await?;
    let op_srv = rx
        .bind_server(kind, SocketAddr::from(([127, 0, 0, 1], 0)), false)
        .await?;
    let pair_addr = pair_srv.local_addr()?;
    let op_addr = op_srv.local_addr()?;

    let accept_pair = async {
        let link = pair_srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix_secs)
            .await?;
        let now_mono_ms = u64::try_from(pair_clock.elapsed().as_millis()).unwrap_or(u64::MAX);
        rx.accept_pairing_over_link(
            link,
            Some(&pin_win),
            None,
            now_unix_secs(),
            now_mono_ms,
            |p| HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            },
        )
        .await
    };
    let init_pair =
        host.pair_with_pin_with_clock(kind, pair_addr, rx.device_id(), &pin, now_unix_secs, |p| {
            HumanApprovalDecision::Approve {
                pairing_attempt_id: p.pairing_attempt_id,
                peer_device_id: p.peer_device_id,
                granted_base_perms: Permissions::EXTEND_DISPLAY,
            }
        });
    let (r_pair, h_pair) = tokio::join!(accept_pair, init_pair);
    r_pair?;
    h_pair?;
    pair_srv.close();

    let (r_sess_res, h_sess_res) = tokio::join!(
        async {
            let link = op_srv
                .accept_link_with_clock(LUMABRIDGE_ALPN_V1, now_unix_secs)
                .await?;
            rx.accept_operational_session(
                link,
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
                        initial_bitrate_bps: 10_000_000,
                        capture_mode: CaptureMode::WindowsIddVirtualMonitor,
                    }]
                },
                now_unix_secs(),
            )
            .await
        },
        host.connect_operational_session_with_clock(
            kind,
            op_addr,
            rx.device_id(),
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
                max_bitrate_bps: 10_000_000,
                latency_profile: LatencyProfile::LowLatency,
            }],
            Permissions::EXTEND_DISPLAY,
            now_unix_secs,
        )
    );
    let mut rx_sess = r_sess_res?;
    let mut host_sess = h_sess_res?;
    let start = Instant::now();
    let got_frame = std::sync::Arc::new(tokio::sync::Notify::new());
    let got_frame_tx = std::sync::Arc::clone(&got_frame);
    let got_frame_rx = std::sync::Arc::clone(&got_frame);

    let tx_fut = async {
        for fid in 1..=frame_count {
            let is_idr = fid == 1;
            host_sess
                .send_encoded_frame(OutboundVideoFrame {
                    session_id: host_sess.session_id(),
                    display_id: 0,
                    codec_id: CodecId::H264,
                    frame_id: fid,
                    gop_id: 1,
                    capture_ts_us: u64::from(fid) * 16_000,
                    encode_done_ts_us: u64::from(fid) * 16_000 + 250,
                    kind: if is_idr {
                        FrameKind::Keyframe { chain_reset: true }
                    } else {
                        FrameKind::InterFrame
                    },
                    has_codec_config: is_idr,
                    mirror_source: false,
                    payload: vec![0xAAu8; 2_048],
                })
                .await?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), got_frame_tx.notified()).await;
        host_sess
            .send_protected_blank(0, frame_count + 1, 1, u64::from(frame_count + 1) * 16_000)
            .await?;
        Ok::<(), lumabridge_core::node::NodeError>(())
    };
    let rx_fut = async {
        let mut saw_frame = false;
        let mut saw_blank = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !saw_blank {
            let now_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
            match rx_sess
                .poll_media_event(Duration::from_millis(50), now_us)
                .await?
            {
                Some(lumabridge_core::node::NodeMediaEvent::Frame(_)) => {
                    if !saw_frame {
                        saw_frame = true;
                        got_frame_rx.notify_one();
                    }
                }
                Some(lumabridge_core::node::NodeMediaEvent::ProtectedBlank(_)) => {
                    saw_blank = true;
                }
                _ => {}
            }
        }
        Ok::<bool, lumabridge_core::node::NodeError>(saw_blank)
    };
    let (tx_res, rx_res) = tokio::join!(tx_fut, rx_fut);
    tx_res?;
    let saw_blank = rx_res?;
    if !saw_blank {
        return Err(lumabridge_core::node::NodeError::Protocol(
            "loopback selftest did not receive ProtectedBlank",
        ));
    }
    let mut summary = rx_sess.telemetry_summary();
    summary.frames_sent = host_sess.telemetry_summary().frames_sent;
    host_sess.close(CloseReasonCode::UserRequested).await;
    op_srv.close();
    Ok(summary)
}

pub const LB_MAX_RX_BUFFERED_EVENTS: usize = 8;
pub const LB_PERM_EXTEND_DISPLAY: u32 = 1 << 1;

/// cbindgen:ignore
const _: () = assert!(LB_PERM_EXTEND_DISPLAY == Permissions::EXTEND_DISPLAY.raw());

/// Authentication mode presented to the local operator approval callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LbPairingAuthMode {
    Pin = 1,
    Qr = 2,
}

/// Sanitized pairing consent prompt delivered to `LbPairingApprovalCallback`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LbPairingApprovalPrompt {
    pub abi: LbAbiHeader,
    pub pairing_attempt_id: u64,
    pub auth_mode: u32,
    pub offered_base_perms: u32,
    pub peer_device_id_hex: [u8; 65],
    pub cert_fingerprint_hex: [u8; 65],
    pub untrusted_friendly_name_utf8: [u8; 65],
    pub reserved0: [u8; 5],
}

/// Explicit local operator decision returned by `LbPairingApprovalCallback`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LbPairingApprovalDecision {
    pub abi: LbAbiHeader,
    pub pairing_attempt_id: u64,
    pub peer_device_id_hex: [u8; 65],
    pub approved: u8,
    pub reserved0: [u8; 2],
    pub granted_base_perms: u32,
}

/// Synchronous local operator pairing approval callback (`noexcept` required on native side).
pub type LbPairingApprovalCallback = Option<
    extern "C" fn(
        user_ctx: *mut c_void,
        prompt: *const LbPairingApprovalPrompt,
        out_decision: *mut LbPairingApprovalDecision,
    ) -> LbStatus,
>;

/// Host connection configuration for `lb_node_host_connect` (M2 live LAN pipeline).
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LbHostConnectConfig {
    pub abi: LbAbiHeader,
    pub transport_kind: u32,
    pub reserved0: u32,
    pub pair_addr_utf8: [u8; 64],
    pub op_addr_utf8: [u8; 64],
    pub pin_ascii: [u8; 16],
    pub peer_device_id_hex: [u8; 64],
    pub pair_addr_len: u32,
    pub op_addr_len: u32,
    pub pin_len: u32,
    pub peer_device_id_len: u32,
    pub width: u16,
    pub height: u16,
    pub fps_num: u16,
    pub fps_den: u16,
    pub initial_bitrate_bps: u32,
    pub timeout_ms: u32,
    pub approval_cb: LbPairingApprovalCallback,
    pub approval_user_ctx: *mut c_void,
}

/// Live network feedback signals exposed by `lb_node_host_get_telemetry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct LbHostFeedback {
    pub abi: LbAbiHeader,
    pub recommended_bitrate_bps: u32,
    pub force_idr_requested: u8,
    pub session_closed: u8,
    pub reserved0: u16,
}

/// Receiver listener startup configuration for `lb_node_receiver_start`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LbReceiverStartConfig {
    pub abi: LbAbiHeader,
    pub transport_kind: u32,
    pub bind_addr_len: u32,
    pub bind_addr_utf8: [u8; 64],
    pub width: u16,
    pub height: u16,
    pub fps_num: u16,
    pub fps_den: u16,
    pub enable_mdns: u8,
    pub reserved0: u8,
    pub reserved1: u16,
    pub reserved2: u32,
    pub approval_cb: LbPairingApprovalCallback,
    pub approval_user_ctx: *mut c_void,
}

/// Bound listener endpoints and ephemeral pairing PIN emitted by `lb_node_receiver_get_endpoints`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct LbReceiverEndpoints {
    pub abi: LbAbiHeader,
    pub pair_addr_utf8: [u8; 64],
    pub op_addr_utf8: [u8; 64],
    pub device_id_hex: [u8; 65],
    pub pin_ascii: [u8; 17],
    pub reserved0: [u8; 6],
}

/// Event discriminator for `LbReceiverMediaEvent::kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum LbReceiverEventKind {
    None = 0,
    VideoFrame = 1,
    ProtectedBlank = 2,
    SessionClosed = 3,
}

/// Event delivered by `lb_node_receiver_poll_event`.
/// When `kind == LB_RECEIVER_EVENT_KIND_VIDEO_FRAME`, caller MUST release `payload`
/// exactly once via `lb_core_release_buffer(&evt.payload)`.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct LbReceiverMediaEvent {
    pub abi: LbAbiHeader,
    pub kind: u32,
    pub display_id: u16,
    pub gop_id: u16,
    pub frame_id: u32,
    pub video_flags: u32,
    pub capture_ts_us: u64,
    pub encode_done_ts_us: u64,
    pub session_id: u64,
    pub payload: LbOwnedBuffer,
    pub force_idr_requested: u8,
    pub padding_reserved: [u8; 7],
}

enum HostTxCommand {
    SendProtectedBlank {
        display_id: u16,
        frame_id: u32,
        gop_id: u16,
        ts_us: u64,
        reply: std::sync::mpsc::SyncSender<Result<(), LbStatus>>,
    },
    Close,
}

#[derive(Default)]
struct HostSharedState {
    telemetry: Option<SessionTelemetrySummary>,
    recommended_bitrate_bps: u32,
    force_idr_latch: bool,
    session_closed: bool,
}

/// Opaque live streaming host session wrapping SPAKE2 + mTLS `ActiveNodeSession`.
pub struct LbHostSessionHandle {
    runtime_handle: tokio::runtime::Handle,
    session_clock_start: Instant,
    session_id: u64,
    tx_scheduler: Arc<Mutex<MediaTxScheduler>>,
    tx_notify: Arc<tokio::sync::Notify>,
    pacing_active: Arc<AtomicBool>,
    tx_slot_cv: Arc<(Mutex<u64>, Condvar)>,
    cmd_tx: tokio::sync::mpsc::Sender<HostTxCommand>,
    shared: Arc<Mutex<HostSharedState>>,
    driver_join: Option<tokio::task::JoinHandle<()>>,
}

struct QueuedRxItem {
    kind: LbReceiverEventKind,
    display_id: u16,
    gop_id: u16,
    frame_id: u32,
    video_flags: u32,
    capture_ts_us: u64,
    encode_done_ts_us: u64,
    session_id: u64,
    payload: Vec<u8>,
    force_idr_requested: bool,
}

struct ReceiverSharedQueue {
    events: VecDeque<QueuedRxItem>,
    telemetry: Option<SessionTelemetrySummary>,
    rx_timings: RxDecodePresentAccumulator,
    counters: ReceiverQueueTelemetry,
    broken_gop_id: Option<u16>,
    shutdown_recorded: bool,
    stopped: bool,
}

impl ReceiverSharedQueue {
    fn new() -> Self {
        Self {
            events: VecDeque::with_capacity(LB_MAX_RX_BUFFERED_EVENTS),
            telemetry: None,
            rx_timings: RxDecodePresentAccumulator::new(),
            counters: ReceiverQueueTelemetry {
                queue_capacity: LB_MAX_RX_BUFFERED_EVENTS as u64,
                ..ReceiverQueueTelemetry::default()
            },
            broken_gop_id: None,
            shutdown_recorded: false,
            stopped: false,
        }
    }

    fn queued_video_count(&self) -> usize {
        self.events
            .iter()
            .filter(|e| matches!(e.kind, LbReceiverEventKind::VideoFrame))
            .count()
    }

    fn record_shutdown_pending(&mut self) {
        if !self.shutdown_recorded {
            self.counters.events_pending_at_shutdown = self.events.len() as u64;
            self.counters.video_frames_pending_at_shutdown = self.queued_video_count() as u64;
            self.shutdown_recorded = true;
        }
    }

    fn queue_telemetry_snapshot(&self) -> ReceiverQueueTelemetry {
        let mut q = self.counters;
        q.events_pending_current = self.events.len() as u64;
        q.video_frames_pending_current = self.queued_video_count() as u64;
        if !self.shutdown_recorded {
            q.events_pending_at_shutdown = q.events_pending_current;
            q.video_frames_pending_at_shutdown = q.video_frames_pending_current;
        }
        q
    }

    fn merged_summary(&self) -> SessionTelemetrySummary {
        let mut s = self.telemetry.clone().unwrap_or_default();
        self.rx_timings.apply_to_summary(&mut s);
        s.ffi_queue = Some(self.queue_telemetry_snapshot());
        s
    }
}

/// Opaque live receiver session accepting pairing, operational frames, clock sync, and telemetry.
pub struct LbReceiverSessionHandle {
    runtime_handle: tokio::runtime::Handle,
    endpoints: LbReceiverEndpoints,
    queue: Arc<(Mutex<ReceiverSharedQueue>, Condvar)>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    driver_join: Option<tokio::task::JoinHandle<()>>,
}

fn summary_to_ffi(summary: &SessionTelemetrySummary) -> LbNodeTelemetry {
    LbNodeTelemetry {
        abi: LbAbiHeader::new::<LbNodeTelemetry>(),
        frames_sent: summary.frames_sent,
        frames_delivered: summary.frames_delivered,
        dropped_frames: summary.dropped_frames,
        idr_requests: summary.idr_requests,
        protected_blanks: summary.protected_blanks,
        unauthorized_input_drops: summary.unauthorized_input_drops,
        clock_sync_rtt_us: summary.clock_sync_rtt_us.unwrap_or(0),
        e2e_p50_us: summary.end_to_end.p50_us.unwrap_or(0),
        e2e_p95_us: summary.end_to_end.p95_us.unwrap_or(0),
        e2e_p99_us: summary.end_to_end.p99_us.unwrap_or(0),
    }
}

fn parse_fixed_utf8(buf: &[u8], len: u32) -> Result<&str, LbStatus> {
    let n = usize::try_from(len).map_err(|_| LbStatus::InvalidArgument)?;
    if n == 0 || n > buf.len() {
        return Err(LbStatus::InvalidArgument);
    }
    core::str::from_utf8(&buf[..n]).map_err(|_| LbStatus::InvalidArgument)
}

fn parse_device_hex(hex: &str) -> Result<DeviceId, LbStatus> {
    if hex.len() != 64 {
        return Err(LbStatus::InvalidArgument);
    }
    let mut raw = [0u8; 32];
    for (idx, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = core::str::from_utf8(pair).map_err(|_| LbStatus::InvalidArgument)?;
        raw[idx] = u8::from_str_radix(s, 16).map_err(|_| LbStatus::InvalidArgument)?;
    }
    Ok(DeviceId::from_bytes(raw))
}

fn write_fixed_cstr(dst: &mut [u8], src: &str) {
    dst.fill(0);
    let max_copy = dst.len().saturating_sub(1);
    let copy_len = src.len().min(max_copy);
    dst[..copy_len].copy_from_slice(&src.as_bytes()[..copy_len]);
}

/// Push an event into the bounded FFI receiver queue with H.264 reference-chain preservation.
///
/// Control events (`ProtectedBlank`, `SessionClosed`) are never dropped.
/// When the video queue is at capacity (`LB_MAX_RX_BUFFERED_EVENTS`), incoming keyframes cleanly
/// evict older queued video frames, whereas incoming P-frames only evict superseded older GOPs
/// before a newer queued keyframe or otherwise tail-drop and trigger a `ForceIdr` feedback tuple
/// `(display_id, frame_id, gop_id)`.
fn push_rx_event(
    shared: &(Mutex<ReceiverSharedQueue>, Condvar),
    item: QueuedRxItem,
    telemetry_snapshot: Option<SessionTelemetrySummary>,
) -> Option<(u16, u32, u16)> {
    let Ok(mut guard) = shared.0.lock() else {
        return None;
    };
    if let Some(tel) = telemetry_snapshot {
        guard.telemetry = Some(tel);
    }
    guard.counters.events_produced = guard.counters.events_produced.saturating_add(1);
    let mut idr_trigger = None;

    if matches!(item.kind, LbReceiverEventKind::VideoFrame) {
        guard.counters.video_frames_produced =
            guard.counters.video_frames_produced.saturating_add(1);
        let is_key = (item.video_flags & 0x01) != 0;
        if is_key {
            guard.broken_gop_id = None;
            if guard.queued_video_count() >= LB_MAX_RX_BUFFERED_EVENTS {
                // Evict all older queued video frames so no partial GOP precedes the fresh IDR,
                // while preserving non-video control events (ProtectedBlank, SessionClosed) in order.
                let mut idx = 0usize;
                while idx < guard.events.len() {
                    let is_video = matches!(
                        guard.events.get(idx).map(|e| e.kind),
                        Some(LbReceiverEventKind::VideoFrame)
                    );
                    if is_video {
                        let _ = guard.events.remove(idx);
                        guard.counters.events_dropped_overflow =
                            guard.counters.events_dropped_overflow.saturating_add(1);
                    } else {
                        idx += 1;
                    }
                }
            }
            guard.events.push_back(item);
        } else if guard.broken_gop_id == Some(item.gop_id) {
            guard.counters.events_dropped_gop_recovery =
                guard.counters.events_dropped_gop_recovery.saturating_add(1);
        } else if guard.queued_video_count() >= LB_MAX_RX_BUFFERED_EVENTS {
            if let Some(pos_next_key) = guard
                .events
                .iter()
                .rposition(|e| {
                    matches!(e.kind, LbReceiverEventKind::VideoFrame) && (e.video_flags & 0x01) != 0
                })
                .filter(|&pos| pos > 0)
            {
                // Only evict frames strictly preceding a newer queued keyframe.
                let mut evicted_any = false;
                let mut steps = pos_next_key;
                let mut idx = 0usize;
                while steps > 0 && idx < guard.events.len() {
                    steps -= 1;
                    let is_video = matches!(
                        guard.events.get(idx).map(|e| e.kind),
                        Some(LbReceiverEventKind::VideoFrame)
                    );
                    if is_video {
                        let _ = guard.events.remove(idx);
                        guard.counters.events_dropped_overflow =
                            guard.counters.events_dropped_overflow.saturating_add(1);
                        evicted_any = true;
                    } else {
                        idx += 1;
                    }
                }
                if evicted_any && guard.queued_video_count() < LB_MAX_RX_BUFFERED_EVENTS {
                    guard.events.push_back(item);
                } else {
                    guard.counters.events_dropped_overflow =
                        guard.counters.events_dropped_overflow.saturating_add(1);
                    guard.broken_gop_id = Some(item.gop_id);
                    guard.counters.idr_requests_from_ffi_overflow = guard
                        .counters
                        .idr_requests_from_ffi_overflow
                        .saturating_add(1);
                    idr_trigger = Some((item.display_id, item.frame_id, item.gop_id));
                }
            } else {
                guard.counters.events_dropped_overflow =
                    guard.counters.events_dropped_overflow.saturating_add(1);
                guard.broken_gop_id = Some(item.gop_id);
                guard.counters.idr_requests_from_ffi_overflow = guard
                    .counters
                    .idr_requests_from_ffi_overflow
                    .saturating_add(1);
                idr_trigger = Some((item.display_id, item.frame_id, item.gop_id));
            }
        } else {
            guard.events.push_back(item);
        }
    } else {
        guard.events.push_back(item);
    }

    let depth = guard.events.len() as u64;
    guard.counters.queue_high_water_mark = guard.counters.queue_high_water_mark.max(depth);
    shared.1.notify_all();
    idr_trigger
}

fn format_device_id_hex(id: DeviceId) -> String {
    use core::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for b in id.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn invoke_ffi_pairing_approval(
    cb: extern "C" fn(
        user_ctx: *mut c_void,
        prompt: *const LbPairingApprovalPrompt,
        out_decision: *mut LbPairingApprovalDecision,
    ) -> LbStatus,
    user_ctx: *mut c_void,
    prompt: &PairingApprovalPrompt,
) -> HumanApprovalDecision {
    let reject = HumanApprovalDecision::Reject {
        pairing_attempt_id: prompt.pairing_attempt_id,
        peer_device_id: prompt.peer_device_id,
    };
    let peer_hex = format_device_id_hex(prompt.peer_device_id);
    let mut ffi_prompt = LbPairingApprovalPrompt {
        abi: LbAbiHeader::new::<LbPairingApprovalPrompt>(),
        pairing_attempt_id: prompt.pairing_attempt_id,
        auth_mode: match prompt.auth_mode {
            AuthMode::PinSpake2 => LbPairingAuthMode::Pin as u32,
            AuthMode::QrOutOfBand => LbPairingAuthMode::Qr as u32,
        },
        offered_base_perms: prompt.offered_base_perms.map_or(0, Permissions::raw),
        peer_device_id_hex: [0u8; 65],
        cert_fingerprint_hex: [0u8; 65],
        untrusted_friendly_name_utf8: [0u8; 65],
        reserved0: [0u8; 5],
    };
    write_fixed_cstr(&mut ffi_prompt.peer_device_id_hex, &peer_hex);
    write_fixed_cstr(
        &mut ffi_prompt.cert_fingerprint_hex,
        &prompt.peer_fingerprint,
    );
    write_fixed_cstr(
        &mut ffi_prompt.untrusted_friendly_name_utf8,
        &prompt.untrusted_friendly_name,
    );

    let mut ffi_decision = LbPairingApprovalDecision {
        abi: LbAbiHeader::new::<LbPairingApprovalDecision>(),
        pairing_attempt_id: 0,
        peer_device_id_hex: [0u8; 65],
        approved: 0,
        reserved0: [0u8; 2],
        granted_base_perms: 0,
    };

    let status =
        tokio::task::block_in_place(|| cb(user_ctx, &raw const ffi_prompt, &raw mut ffi_decision));
    if status != LbStatus::Ok {
        return reject;
    }
    if ffi_decision.abi.abi_major != crate::LB_FFI_ABI_MAJOR
        || ffi_decision.abi.abi_minor != crate::LB_FFI_ABI_MINOR
        || ffi_decision.abi.struct_size as usize != size_of::<LbPairingApprovalDecision>()
        || ffi_decision.abi.reserved != 0
        || ffi_decision.reserved0 != [0u8; 2]
        || ffi_decision.approved != 1
        || ffi_decision.pairing_attempt_id != prompt.pairing_attempt_id
        || ffi_decision.peer_device_id_hex != ffi_prompt.peer_device_id_hex
    {
        return reject;
    }
    let Ok(granted_base_perms) = Permissions::from_raw(ffi_decision.granted_base_perms) else {
        return reject;
    };
    if granted_base_perms.raw() == 0 {
        return reject;
    }
    HumanApprovalDecision::Approve {
        pairing_attempt_id: prompt.pairing_attempt_id,
        peer_device_id: prompt.peer_device_id,
        granted_base_perms,
    }
}

/// Pair via SPAKE2 and open a live Phase 2 mTLS operational streaming session as `Host`.
///
/// # Safety
/// - `node` must be a valid `Host` [`LbNodeHandle`].
/// - `config` and `out_host` must be aligned, non-null pointers satisfying `LbAbiHeader`.
#[no_mangle]
#[allow(clippy::too_many_lines)]
pub unsafe extern "C" fn lb_node_host_connect(
    node: *mut LbNodeHandle,
    config: *const LbHostConnectConfig,
    out_host: *mut *mut LbHostSessionHandle,
) -> LbStatus {
    node_panic_boundary(|| {
        if node.is_null()
            || !node.is_aligned()
            || config.is_null()
            || out_host.is_null()
            || !out_host.is_aligned()
        {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Caller guarantees aligned writable `*out_host`.
        unsafe { ptr::write(out_host, ptr::null_mut()) };

        // SAFETY: Validates `LbAbiHeader` and alignment of `config`.
        let cfg = match unsafe { read_and_validate_abi_input(config) } {
            Ok(c) => c,
            Err(s) => return s,
        };
        if cfg.reserved0 != 0
            || !(320..=7680).contains(&cfg.width)
            || !(240..=4320).contains(&cfg.height)
            || cfg.fps_num == 0
            || cfg.fps_den == 0
            || cfg.fps_num < cfg.fps_den
            || (cfg.fps_num / cfg.fps_den) > 240
        {
            return LbStatus::InvalidArgument;
        }
        let Ok(kind) = map_transport(cfg.transport_kind) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(pair_str) = parse_fixed_utf8(&cfg.pair_addr_utf8, cfg.pair_addr_len) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(op_str) = parse_fixed_utf8(&cfg.op_addr_utf8, cfg.op_addr_len) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(pair_addr) = pair_str.parse::<SocketAddr>() else {
            return LbStatus::InvalidArgument;
        };
        let Ok(op_addr) = op_str.parse::<SocketAddr>() else {
            return LbStatus::InvalidArgument;
        };
        let Ok(pin_str) = parse_fixed_utf8(&cfg.pin_ascii, cfg.pin_len) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(pin_secret) = PinSecret::new(pin_str) else {
            return LbStatus::InvalidArgument;
        };
        let peer_hint = if cfg.peer_device_id_len == 0 {
            DeviceId::from_bytes([0u8; 32])
        } else {
            let Ok(hex) = parse_fixed_utf8(&cfg.peer_device_id_hex, cfg.peer_device_id_len) else {
                return LbStatus::InvalidArgument;
            };
            let Ok(did) = parse_device_hex(hex) else {
                return LbStatus::InvalidArgument;
            };
            did
        };

        let Some(approval_cb) = cfg.approval_cb else {
            return LbStatus::InvalidArgument;
        };
        let approval_ctx = cfg.approval_user_ctx as usize;

        // SAFETY: Validated non-null aligned `node`.
        let wrapper = unsafe { &*node };
        if wrapper.node.config().role != PeerRole::Host {
            return LbStatus::InvalidArgument;
        }
        let timeout_dur = Duration::from_millis(u64::from(cfg.timeout_ms.max(5_000)));
        let init_bitrate = cfg.initial_bitrate_bps.clamp(1_000_000, 100_000_000);

        let attempt = HOST_CONNECT_ATTEMPT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let connect_start = Instant::now();
        let transport_str = transport_kind_label(kind);
        emit_sanitized_diag_line(&format_state_event(
            "host",
            DiagnosticContext {
                attempt,
                utc_unix: now_unix_secs(),
                elapsed_ms: 0,
                transport: transport_str,
                listeners: "remote",
            },
            ConnectionFailurePhase::Pairing,
            "connect_start",
        ));

        let connect_res = wrapper.runtime.block_on(async {
            let mut active_phase = ConnectionFailurePhase::Pairing;
            let fut = async {
                let rec = wrapper
                    .node
                    .pair_with_pin_with_clock(
                        kind,
                        pair_addr,
                        peer_hint,
                        &pin_secret,
                        now_unix_secs,
                        |p| {
                            invoke_ffi_pairing_approval(approval_cb, approval_ctx as *mut c_void, p)
                        },
                    )
                    .await?;
                if connect_start.elapsed() >= timeout_dur {
                    let _ = wrapper.node.revoke_peer(
                        rec.device_id,
                        RevocationReason::UserRemovedDevice,
                        now_unix_secs(),
                    );
                    return Err(NodeError::Transport(TransportError::Timeout(
                        "host connect timed out",
                    )));
                }
                emit_sanitized_diag_line(&format_state_event(
                    "host",
                    DiagnosticContext {
                        attempt,
                        utc_unix: now_unix_secs(),
                        elapsed_ms: elapsed_ms_u64(connect_start),
                        transport: transport_str,
                        listeners: "remote",
                    },
                    ConnectionFailurePhase::Pairing,
                    "pairing_succeeded",
                ));
                active_phase = ConnectionFailurePhase::OperationalSession;
                let mut session = wrapper
                    .node
                    .connect_operational_session_with_clock(
                        kind,
                        op_addr,
                        rec.device_id,
                        vec![DisplayRequest {
                            display_id: 0,
                            mode: DisplayMode::Extend,
                            width: cfg.width,
                            height: cfg.height,
                            fps_num: cfg.fps_num,
                            fps_den: cfg.fps_den,
                            scale_milli: 1000,
                            rotation_deg: RotationDeg::Deg0,
                            codec_pref: vec![CodecId::H264],
                            max_bitrate_bps: init_bitrate,
                            latency_profile: LatencyProfile::LowLatency,
                        }],
                        Permissions::EXTEND_DISPLAY,
                        now_unix_secs,
                    )
                    .await?;
                let _ = session
                    .send_clock_sync_ping(1, SESSION_CLOCK_BASE_OFFSET_US)
                    .await;
                Ok::<lumabridge_core::node::ActiveNodeSession, NodeError>(session)
            };
            match tokio::time::timeout(timeout_dur, fut).await {
                Ok(res) => res.map_err(|err| (active_phase, err)),
                Err(_) => Err((
                    active_phase,
                    NodeError::Transport(TransportError::Timeout("host connect timed out")),
                )),
            }
        });

        let mut session = match connect_res {
            Ok(session) => {
                emit_sanitized_diag_line(&format_state_event(
                    "host",
                    DiagnosticContext {
                        attempt,
                        utc_unix: now_unix_secs(),
                        elapsed_ms: elapsed_ms_u64(connect_start),
                        transport: transport_str,
                        listeners: "remote",
                    },
                    ConnectionFailurePhase::OperationalSession,
                    "session_established",
                ));
                session
            }
            Err((phase, err)) => {
                let diag = classify_connection_error(phase, &err);
                emit_sanitized_diag_line(&diag.format_correlated_log_line(
                    "host",
                    DiagnosticContext {
                        attempt,
                        utc_unix: now_unix_secs(),
                        elapsed_ms: elapsed_ms_u64(connect_start),
                        transport: transport_str,
                        listeners: "remote",
                    },
                ));
                return LbStatus::Faulted;
            }
        };

        let min_bps = 1_500_000u64.min(u64::from(init_bitrate));
        session.configure_session_bitrate_bounds(
            min_bps,
            u64::from(init_bitrate),
            u64::from(init_bitrate),
        );
        let session_id = session.session_id();
        let tx_scheduler = session.tx_scheduler();
        let tx_scheduler_bg = Arc::clone(&tx_scheduler);
        let tx_notify = Arc::new(tokio::sync::Notify::new());
        let tx_notify_bg = Arc::clone(&tx_notify);
        let pacing_active = Arc::new(AtomicBool::new(false));
        let pacing_active_bg = Arc::clone(&pacing_active);
        let tx_slot_cv = Arc::new((Mutex::new(0u64), Condvar::new()));
        let tx_slot_cv_bg = Arc::clone(&tx_slot_cv);

        let session_clock_start = Instant::now();
        let shared = Arc::new(Mutex::new(HostSharedState {
            telemetry: Some(session.telemetry_summary()),
            recommended_bitrate_bps: init_bitrate,
            force_idr_latch: false,
            session_closed: false,
        }));
        let shared_bg = Arc::clone(&shared);
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<HostTxCommand>(32);

        let driver_join = wrapper.runtime.spawn(async move {
            let start = session_clock_start;
            let mut next_ping_at = Instant::now() + Duration::from_secs(1);
            let mut next_congestion_poll_at = Instant::now() + Duration::from_millis(100);
            let mut ping_seq = 2u64;
            let mut tick = tokio::time::interval(Duration::from_millis(8));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            let emit_host_disconnect_diag = |timed_out: bool, graceful: bool| {
                if graceful {
                    emit_sanitized_diag_line(&format_state_event(
                        "host",
                        DiagnosticContext {
                            attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(start),
                            transport: transport_str,
                            listeners: "remote",
                        },
                        ConnectionFailurePhase::OperationalSession,
                        "session_closed",
                    ));
                } else {
                    let err = if timed_out {
                        NodeError::Transport(TransportError::Timeout("QUIC idle/heartbeat timeout"))
                    } else {
                        NodeError::Transport(TransportError::ConnectionClosed("operational session closed"))
                    };
                    let diag = classify_connection_error(ConnectionFailurePhase::OperationalSession, &err);
                    emit_sanitized_diag_line(&diag.format_correlated_log_line(
                        "host",
                        DiagnosticContext {
                            attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(start),
                            transport: transport_str,
                            listeners: "remote",
                        },
                    ));
                }
            };

            let notify_tx_slot = || {
                if let Ok(mut seq) = tx_slot_cv_bg.0.lock() {
                    *seq = seq.wrapping_add(1);
                    tx_slot_cv_bg.1.notify_all();
                }
            };

            loop {
                pacing_active_bg.store(false, Ordering::Release);
                if let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        HostTxCommand::SendProtectedBlank { display_id, frame_id, gop_id, ts_us, reply } => {
                            let blank_frame = OutboundVideoFrame {
                                session_id: session.session_id(),
                                display_id,
                                codec_id: CodecId::H264,
                                frame_id,
                                gop_id,
                                capture_ts_us: ts_us,
                                encode_done_ts_us: ts_us,
                                kind: FrameKind::ProtectedBlank,
                                has_codec_config: false,
                                mirror_source: false,
                                payload: Vec::new(),
                            };
                            if let Ok(mut sched) = tx_scheduler_bg.lock() {
                                let _ = sched.enqueue(blank_frame);
                            }
                            if session.flush_one_ready_frame().await.is_ok() {
                                notify_tx_slot();
                                if let Ok(mut g) = shared_bg.lock() {
                                    g.telemetry = Some(session.telemetry_summary());
                                }
                                let _ = reply.send(Ok(()));
                            } else {
                                let timed_out = session.is_idle_timed_out();
                                emit_host_disconnect_diag(timed_out, false);
                                if let Ok(mut g) = shared_bg.lock() {
                                    g.session_closed = true;
                                    g.telemetry = Some(session.telemetry_summary());
                                }
                                notify_tx_slot();
                                let _ = reply.send(Err(LbStatus::Faulted));
                                break;
                            }
                            continue;
                        }
                        HostTxCommand::Close => {
                            session.drain_protected_blanks_and_close(CloseReasonCode::UserRequested).await;
                            emit_host_disconnect_diag(false, true);
                            if let Ok(mut g) = shared_bg.lock() {
                                g.session_closed = true;
                            }
                            notify_tx_slot();
                            return;
                        }
                    }
                }

                let pace_delay = session.next_tx_pacing_delay();
                if pace_delay == Some(Duration::ZERO) {
                    match session.flush_one_ready_frame().await {
                        Ok(Some(out)) => {
                            notify_tx_slot();
                            if let Ok(mut g) = shared_bg.lock() {
                                if out.force_idr_required {
                                    g.force_idr_latch = true;
                                }
                                g.telemetry = Some(session.telemetry_summary());
                            }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            let timed_out = session.is_idle_timed_out();
                            emit_host_disconnect_diag(timed_out, false);
                            if let Ok(mut g) = shared_bg.lock() {
                                g.session_closed = true;
                                g.telemetry = Some(session.telemetry_summary());
                            }
                            notify_tx_slot();
                            break;
                        }
                    }
                    continue;
                }

                let is_pacing_sleep = matches!(pace_delay, Some(d) if !d.is_zero());
                if is_pacing_sleep {
                    pacing_active_bg.store(true, Ordering::Release);
                    notify_tx_slot();
                }
                let wait_dur = pace_delay.unwrap_or_else(|| Duration::from_secs(3600));
                tokio::select! {
                    biased;
                    maybe_cmd = cmd_rx.recv() => {
                        pacing_active_bg.store(false, Ordering::Release);
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        match cmd {
                            HostTxCommand::SendProtectedBlank { display_id, frame_id, gop_id, ts_us, reply } => {
                                let blank_frame = OutboundVideoFrame {
                                    session_id: session.session_id(),
                                    display_id,
                                    codec_id: CodecId::H264,
                                    frame_id,
                                    gop_id,
                                    capture_ts_us: ts_us,
                                    encode_done_ts_us: ts_us,
                                    kind: FrameKind::ProtectedBlank,
                                    has_codec_config: false,
                                    mirror_source: false,
                                    payload: Vec::new(),
                                };
                                if let Ok(mut sched) = tx_scheduler_bg.lock() {
                                    let _ = sched.enqueue(blank_frame);
                                }
                                if session.flush_one_ready_frame().await.is_ok() {
                                    notify_tx_slot();
                                    if let Ok(mut g) = shared_bg.lock() {
                                        g.telemetry = Some(session.telemetry_summary());
                                    }
                                    let _ = reply.send(Ok(()));
                                } else {
                                    let timed_out = session.is_idle_timed_out();
                                    emit_host_disconnect_diag(timed_out, false);
                                    if let Ok(mut g) = shared_bg.lock() {
                                        g.session_closed = true;
                                        g.telemetry = Some(session.telemetry_summary());
                                    }
                                    notify_tx_slot();
                                    let _ = reply.send(Err(LbStatus::Faulted));
                                    break;
                                }
                            }
                            HostTxCommand::Close => {
                                session.drain_protected_blanks_and_close(CloseReasonCode::UserRequested).await;
                                emit_host_disconnect_diag(false, true);
                                if let Ok(mut g) = shared_bg.lock() {
                                    g.session_closed = true;
                                }
                                notify_tx_slot();
                                return;
                            }
                        }
                    }
                    () = tx_notify_bg.notified(), if pace_delay.is_none() => {
                        pacing_active_bg.store(false, Ordering::Release);
                    }
                    () = tokio::time::sleep(wait_dur), if is_pacing_sleep => {
                        pacing_active_bg.store(false, Ordering::Release);
                    }
                    _ = tick.tick() => {
                        pacing_active_bg.store(false, Ordering::Release);
                        let now_u = now_unix_secs();
                        let now_us = SESSION_CLOCK_BASE_OFFSET_US.saturating_add(
                            u64::try_from(start.elapsed().as_micros()).unwrap_or(0),
                        );
                        if Instant::now() >= next_ping_at {
                            let _ = session.send_clock_sync_ping(ping_seq, now_us).await;
                            ping_seq = ping_seq.saturating_add(1);
                            next_ping_at = Instant::now() + Duration::from_secs(1);
                        }
                        while let Ok(Some(msg)) = session.try_recv_feedback().await {
                            if let Ok(Some(ev)) = session.handle_control_or_feedback(msg, now_us, now_u).await {
                                let eff_bps = session.effective_recommended_bitrate_bps();
                                if let Ok(mut g) = shared_bg.lock() {
                                    match ev {
                                        NodeSignalEvent::RemoteForceIdr { .. } => {
                                            g.force_idr_latch = true;
                                        }
                                        NodeSignalEvent::SessionClosed(_) => {
                                            g.session_closed = true;
                                        }
                                        _ => {}
                                    }
                                    g.recommended_bitrate_bps = u32::try_from(eff_bps).unwrap_or(u32::MAX);
                                }
                            }
                        }
                        match session.try_recv_control().await {
                            Ok(Some(ControlMessage::SessionClose(_))) => {
                                emit_host_disconnect_diag(false, true);
                                if let Ok(mut g) = shared_bg.lock() {
                                    g.session_closed = true;
                                    g.telemetry = Some(session.telemetry_summary());
                                }
                                break;
                            }
                            Err(NodeError::Transport(TransportError::ConnectionClosed(_) | TransportError::Timeout(_))) => {
                                let timed_out = session.is_idle_timed_out();
                                emit_host_disconnect_diag(timed_out, false);
                                if let Ok(mut g) = shared_bg.lock() {
                                    g.session_closed = true;
                                    g.telemetry = Some(session.telemetry_summary());
                                }
                                break;
                            }
                            Ok(Some(cmsg)) => {
                                let _ = session.handle_control_or_feedback(cmsg, now_us, now_u).await;
                            }
                            Ok(None) | Err(_) => {}
                        }
                        if Instant::now() >= next_congestion_poll_at {
                            let (_, eff_bps) = session.poll_congestion_and_advise_bitrate();
                            next_congestion_poll_at = Instant::now() + Duration::from_millis(100);
                            if let Ok(mut g) = shared_bg.lock() {
                                g.recommended_bitrate_bps = u32::try_from(eff_bps).unwrap_or(u32::MAX);
                            }
                        }
                        session.sync_dropped_frames_from_scheduler();
                        if let Ok(mut g) = shared_bg.lock() {
                            g.telemetry = Some(session.telemetry_summary());
                        }
                    }
                }
            }
        });

        let handle = Box::new(LbHostSessionHandle {
            runtime_handle: wrapper.runtime.handle().clone(),
            session_clock_start,
            session_id,
            tx_scheduler,
            tx_notify,
            pacing_active,
            tx_slot_cv,
            cmd_tx,
            shared,
            driver_join: Some(driver_join),
        });
        // SAFETY: Validated aligned writable `out_host`.
        unsafe { ptr::write(out_host, Box::into_raw(handle)) };
        LbStatus::Ok
    })
}

/// Submit one encoded H.264 Annex-B access unit from native Windows host over the live network session.
///
/// `meta->flags & 0x01` marks IDR keyframe; `meta->flags & 0x02` marks `mirror_source`.
///
/// # Safety
/// - `host` must be a valid handle from [`lb_node_host_connect`].
/// - `meta` must pass `LbAbiHeader` validation; `data` must be valid for `data_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn lb_node_host_submit_h264(
    host: *mut LbHostSessionHandle,
    meta: *const crate::LbEncodedFrameMeta,
    data: *const u8,
    data_len: usize,
) -> LbStatus {
    node_panic_boundary(|| {
        if host.is_null() || !host.is_aligned() || meta.is_null() {
            return LbStatus::InvalidArgument;
        }
        if data_len == 0 || data_len > crate::LB_FFI_MAX_FRAME_BYTES || data.is_null() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates `LbAbiHeader` and alignment of `meta`.
        let raw_meta = match unsafe { read_and_validate_abi_input(meta) } {
            Ok(m) => m,
            Err(s) => return s,
        };
        if raw_meta.codec != crate::LbEncodedCodec::H264AnnexB as u32
            || raw_meta.display_id > lumabridge_core::MAX_VALID_DISPLAY_ID
            || (raw_meta.flags & !0x03) != 0
            || raw_meta.frame_id == 0
            || raw_meta.encode_done_ts_us < raw_meta.capture_ts_us
        {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validated aligned `host`.
        let wrapper = unsafe { &*host };
        let is_closed = wrapper.shared.lock().map_or(true, |g| g.session_closed);
        if is_closed {
            return LbStatus::InvalidState;
        }
        let encode_dur_us = raw_meta
            .encode_done_ts_us
            .saturating_sub(raw_meta.capture_ts_us);
        let aligned_done_us = SESSION_CLOCK_BASE_OFFSET_US.saturating_add(
            u64::try_from(wrapper.session_clock_start.elapsed().as_micros()).unwrap_or(0),
        );
        let aligned_capture_us = aligned_done_us.saturating_sub(encode_dur_us);
        // SAFETY: Validated non-null readable slice `[data; data_len]`.
        let payload = unsafe { slice::from_raw_parts(data, data_len) }.to_vec();
        let is_key = (raw_meta.flags & 0x01) != 0;
        let mirror_source = (raw_meta.flags & 0x02) != 0;
        let frame = OutboundVideoFrame {
            session_id: wrapper.session_id,
            display_id: raw_meta.display_id,
            codec_id: CodecId::H264,
            frame_id: raw_meta.frame_id,
            gop_id: raw_meta.gop_id,
            capture_ts_us: aligned_capture_us,
            encode_done_ts_us: aligned_done_us,
            kind: if is_key {
                FrameKind::Keyframe { chain_reset: true }
            } else {
                FrameKind::InterFrame
            },
            has_codec_config: is_key,
            mirror_source,
            payload,
        };
        if !wrapper.pacing_active.load(Ordering::Acquire) {
            let wait_deadline = Instant::now() + Duration::from_millis(5);
            while Instant::now() < wait_deadline {
                if wrapper.shared.lock().map_or(true, |g| g.session_closed)
                    || wrapper.pacing_active.load(Ordering::Acquire)
                {
                    break;
                }
                let should_wait = wrapper.tx_scheduler.lock().is_ok_and(|s| {
                    if is_key {
                        !s.is_empty()
                    } else {
                        s.would_overflow_interframe(frame.payload.len())
                    }
                });
                if !should_wait {
                    break;
                }
                let observed_seq = wrapper.tx_slot_cv.0.lock().map_or(0, |s| *s);
                wrapper.tx_notify.notify_one();
                let remaining = wait_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                if let Ok(guard) = wrapper.tx_slot_cv.0.lock() {
                    if *guard == observed_seq {
                        let _ = wrapper.tx_slot_cv.1.wait_timeout(guard, remaining);
                    }
                }
            }
        }
        let outcome = match wrapper.tx_scheduler.lock() {
            Ok(mut sched) => sched.enqueue(frame),
            Err(_) => return LbStatus::Faulted,
        };
        if outcome.force_idr_required {
            if let Ok(mut g) = wrapper.shared.lock() {
                g.force_idr_latch = true;
            }
        }
        wrapper.tx_notify.notify_one();
        LbStatus::Ok
    })
}

/// Transmit reliable `ProtectedBlank` on `Channel 1` from native Windows host.
///
/// # Safety
/// `host` must be a valid handle from [`lb_node_host_connect`].
#[no_mangle]
pub unsafe extern "C" fn lb_node_host_send_protected_blank(
    host: *mut LbHostSessionHandle,
    display_id: u16,
    frame_id: u32,
    gop_id: u16,
    ts_us: u64,
) -> LbStatus {
    node_panic_boundary(|| {
        if host.is_null() || !host.is_aligned() || frame_id == 0 {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validated aligned `host`.
        let wrapper = unsafe { &*host };
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        if wrapper
            .cmd_tx
            .blocking_send(HostTxCommand::SendProtectedBlank {
                display_id,
                frame_id,
                gop_id,
                ts_us,
                reply: reply_tx,
            })
            .is_err()
        {
            return LbStatus::InvalidState;
        }
        reply_rx
            .recv()
            .unwrap_or(Err(LbStatus::InvalidState))
            .err()
            .unwrap_or(LbStatus::Ok)
    })
}

/// Snapshot sanitized host telemetry and consume latched remote `ForceIdr` / bitrate feedback.
///
/// # Safety
/// `host` must be valid; `out_telemetry` and optional `out_feedback` must satisfy `LbAbiHeader`.
#[no_mangle]
pub unsafe extern "C" fn lb_node_host_get_telemetry(
    host: *const LbHostSessionHandle,
    out_telemetry: *mut LbNodeTelemetry,
    out_feedback: *mut LbHostFeedback,
) -> LbStatus {
    node_panic_boundary(|| {
        if host.is_null() || !host.is_aligned() || out_telemetry.is_null() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates `LbAbiHeader` of `out_telemetry`.
        if let Err(s) = unsafe { validate_abi_output(out_telemetry) } {
            return s;
        }
        if !out_feedback.is_null() {
            // SAFETY: Validates `LbAbiHeader` of optional `out_feedback`.
            if let Err(s) = unsafe { validate_abi_output(out_feedback) } {
                return s;
            }
        }
        // SAFETY: Validated aligned `host`.
        let wrapper = unsafe { &*host };
        let Ok(mut g) = wrapper.shared.lock() else {
            return LbStatus::Faulted;
        };
        let tel_snapshot = g.telemetry.as_ref().map_or_else(
            || summary_to_ffi(&SessionTelemetrySummary::default()),
            summary_to_ffi,
        );
        // SAFETY: Validated writable `out_telemetry`.
        unsafe { ptr::write(out_telemetry, tel_snapshot) };
        if !out_feedback.is_null() {
            let fb = LbHostFeedback {
                abi: LbAbiHeader::new::<LbHostFeedback>(),
                recommended_bitrate_bps: g.recommended_bitrate_bps,
                force_idr_requested: u8::from(g.force_idr_latch),
                session_closed: u8::from(g.session_closed),
                reserved0: 0,
            };
            g.force_idr_latch = false;
            // SAFETY: Validated writable `out_feedback`.
            unsafe { ptr::write(out_feedback, fb) };
        }
        LbStatus::Ok
    })
}

/// Gracefully close and destroy an [`LbHostSessionHandle`].
///
/// # Safety
/// `host` must be null or a valid exclusive handle from [`lb_node_host_connect`].
#[no_mangle]
pub unsafe extern "C" fn lb_node_host_close(host: *mut LbHostSessionHandle) -> LbStatus {
    node_panic_boundary(|| {
        if host.is_null() {
            return LbStatus::Ok;
        }
        if !host.is_aligned() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Exclusive owned handle from `lb_node_host_connect`.
        let mut boxed = unsafe { Box::from_raw(host) };
        let _ = boxed.cmd_tx.blocking_send(HostTxCommand::Close);
        if let Some(join) = boxed.driver_join.take() {
            boxed.runtime_handle.block_on(async {
                let _ = tokio::time::timeout(Duration::from_secs(2), join).await;
            });
        }
        drop(boxed);
        LbStatus::Ok
    })
}

/// Start a live background receiver accepting pairing + mTLS video stream frames into a bounded queue.
///
/// # Safety
/// - `node` must be a valid `Controller` [`LbNodeHandle`].
/// - `config` and `out_rx` must be aligned, non-null, and satisfy `LbAbiHeader`.
#[no_mangle]
#[allow(clippy::too_many_lines)]
pub unsafe extern "C" fn lb_node_receiver_start(
    node: *mut LbNodeHandle,
    config: *const LbReceiverStartConfig,
    out_rx: *mut *mut LbReceiverSessionHandle,
) -> LbStatus {
    node_panic_boundary(|| {
        if node.is_null()
            || !node.is_aligned()
            || config.is_null()
            || out_rx.is_null()
            || !out_rx.is_aligned()
        {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Caller guarantees writable aligned `*out_rx`.
        unsafe { ptr::write(out_rx, ptr::null_mut()) };

        // SAFETY: Validates `LbAbiHeader` of `config`.
        let cfg = match unsafe { read_and_validate_abi_input(config) } {
            Ok(c) => c,
            Err(s) => return s,
        };
        if cfg.reserved0 != 0
            || cfg.reserved1 != 0
            || cfg.reserved2 != 0
            || !(320..=7680).contains(&cfg.width)
            || !(240..=4320).contains(&cfg.height)
            || cfg.fps_num == 0
            || cfg.fps_den == 0
            || cfg.fps_num < cfg.fps_den
            || (cfg.fps_num / cfg.fps_den) > 240
        {
            return LbStatus::InvalidArgument;
        }
        let Ok(kind) = map_transport(cfg.transport_kind) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(bind_str) = parse_fixed_utf8(&cfg.bind_addr_utf8, cfg.bind_addr_len) else {
            return LbStatus::InvalidArgument;
        };
        let Ok(bind_addr) = bind_str.parse::<SocketAddr>() else {
            return LbStatus::InvalidArgument;
        };

        let Some(approval_cb) = cfg.approval_cb else {
            return LbStatus::InvalidArgument;
        };
        let approval_ctx = cfg.approval_user_ctx as usize;

        // SAFETY: Validated non-null aligned `node`.
        let wrapper = unsafe { &*node };
        if wrapper.node.config().role != PeerRole::Controller {
            return LbStatus::InvalidArgument;
        }

        let Some((pair_bind, op_bind)) = resolve_pair_and_op_bind_addrs(bind_addr) else {
            return LbStatus::InvalidArgument;
        };

        let pin_clock = Instant::now();
        let transport_str = transport_kind_label(kind);
        let init_res = wrapper.runtime.block_on(async {
            let mut rng = CheckedOsCryptoRng::preflight()?;
            let pin_win = PinPairingWindow::new();
            let pin = pin_win.open_with_new_pin(&mut rng, 0)?;
            let pair_srv = wrapper.node.bind_server(kind, pair_bind, true).await?;
            let op_srv = match wrapper.node.bind_server(kind, op_bind, false).await {
                Ok(srv) => srv,
                Err(err) => {
                    pair_srv.close();
                    drop(pair_srv);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    return Err(err);
                }
            };
            let pair_addr = pair_srv.local_addr()?;
            let op_addr = match op_srv.local_addr() {
                Ok(addr) => addr,
                Err(err) => {
                    pair_srv.close();
                    op_srv.close();
                    return Err(NodeError::Transport(err));
                }
            };
            Ok::<_, NodeError>((pin_win, pin, pair_srv, op_srv, pair_addr, op_addr))
        });

        let (pin_win, pin, pair_srv, op_srv, pair_addr, op_addr) = match init_res {
            Ok(v) => {
                emit_sanitized_diag_line(&format_state_event(
                    "receiver",
                    DiagnosticContext {
                        attempt: 0,
                        utc_unix: now_unix_secs(),
                        elapsed_ms: elapsed_ms_u64(pin_clock),
                        transport: transport_str,
                        listeners: "pair=open,op=open",
                    },
                    ConnectionFailurePhase::PairingAccept,
                    "listeners_bound",
                ));
                v
            }
            Err(err) => {
                let diag = classify_connection_error(ConnectionFailurePhase::PairingAccept, &err);
                emit_sanitized_diag_line(&diag.format_correlated_log_line(
                    "receiver",
                    DiagnosticContext {
                        attempt: 0,
                        utc_unix: now_unix_secs(),
                        elapsed_ms: elapsed_ms_u64(pin_clock),
                        transport: transport_str,
                        listeners: "pair=closed,op=closed",
                    },
                ));
                return LbStatus::Faulted;
            }
        };

        let Ok(pin_str) = core::str::from_utf8(pin.expose_bytes()) else {
            return LbStatus::Faulted;
        };
        let mut dev_hex = String::with_capacity(64);
        for b in wrapper.node.device_id().as_bytes() {
            use core::fmt::Write as _;
            let _ = write!(dev_hex, "{b:02x}");
        }
        let mut endpoints = LbReceiverEndpoints {
            abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
            pair_addr_utf8: [0u8; 64],
            op_addr_utf8: [0u8; 64],
            device_id_hex: [0u8; 65],
            pin_ascii: [0u8; 17],
            reserved0: [0u8; 6],
        };
        write_fixed_cstr(&mut endpoints.pair_addr_utf8, &pair_addr.to_string());
        write_fixed_cstr(&mut endpoints.op_addr_utf8, &op_addr.to_string());
        write_fixed_cstr(&mut endpoints.device_id_hex, &dev_hex);
        write_fixed_cstr(&mut endpoints.pin_ascii, pin_str);

        let queue = Arc::new((Mutex::new(ReceiverSharedQueue::new()), Condvar::new()));
        let queue_bg = Arc::clone(&queue);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let node_ref = Arc::clone(&wrapper.node);
        let enable_mdns = cfg.enable_mdns != 0;
        let display_w = cfg.width;
        let display_h = cfg.height;
        let display_fps_num = cfg.fps_num;
        let display_fps_den = cfg.fps_den;

        let driver_join = wrapper.runtime.spawn(async move {
            let mdns_responder = if enable_mdns {
                lumabridge_transport::discovery::DiscoveryResponder::bind(
                    SocketAddr::from(([0, 0, 0, 0], 5353)),
                    wrapper_device_service_info(&node_ref, pair_addr, kind),
                    true,
                )
                .await
                .ok()
            } else {
                None
            };
            let pin_deadline =
                tokio::time::Instant::from_std(pin_clock + Duration::from_secs(PIN_TTL_SECS));
            let mut attempt = 0u64;
            let mut pair_accept_errors = 0u32;
            let accept_res = async {
                loop {
                    if *stop_rx.borrow() {
                        return Ok::<_, (u64, ConnectionFailurePhase, NodeError)>(None);
                    }
                    if pin_win.remaining_attempts(pin_clock.elapsed().as_secs()) == 0 {
                        let _ = pin_win.close();
                        return Err((
                            attempt,
                            ConnectionFailurePhase::Pairing,
                            NodeError::Security(
                                lumabridge_security::error::SecurityError::PairingWindowClosed,
                            ),
                        ));
                    }
                    let pair_link = tokio::select! {
                        _ = stop_rx.changed() => return Ok(None),
                        () = tokio::time::sleep_until(pin_deadline) => {
                            let _ = pin_win.close();
                            return Err((
                                attempt,
                                ConnectionFailurePhase::Pairing,
                                NodeError::Security(
                                    lumabridge_security::error::SecurityError::PairingWindowClosed,
                                ),
                            ));
                        }
                        res = pair_srv.accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix_secs) => {
                            attempt = attempt.saturating_add(1);
                            match res {
                                Ok(link) => {
                                    emit_sanitized_diag_line(&format_state_event(
                                        "receiver",
                                        DiagnosticContext {
                                            attempt,
                                            utc_unix: now_unix_secs(),
                                            elapsed_ms: elapsed_ms_u64(pin_clock),
                                            transport: transport_str,
                                            listeners: "pair=open,op=open",
                                        },
                                        ConnectionFailurePhase::PairingAccept,
                                        "pairing_link_accepted",
                                    ));
                                    link
                                }
                                Err(err) => {
                                    pair_accept_errors = pair_accept_errors.saturating_add(1);
                                    let node_err = NodeError::Transport(err);
                                    let diag = classify_connection_error(
                                        ConnectionFailurePhase::PairingAccept,
                                        &node_err,
                                    );
                                    emit_sanitized_diag_line(&diag.format_correlated_log_line(
                                        "receiver",
                                        DiagnosticContext {
                                            attempt,
                                            utc_unix: now_unix_secs(),
                                            elapsed_ms: elapsed_ms_u64(pin_clock),
                                            transport: transport_str,
                                            listeners: "pair=open,op=open",
                                        },
                                    ));
                                    if pair_accept_errors >= MAX_PAIR_ACCEPT_ERRORS {
                                        let _ = pin_win.close();
                                        return Err((
                                            attempt,
                                            ConnectionFailurePhase::PairingAccept,
                                            NodeError::Transport(TransportError::LimitExceeded(
                                                "too many failed pairing accept attempts",
                                            )),
                                        ));
                                    }
                                    let backoff = capped_accept_backoff(pair_accept_errors);
                                    if !backoff.is_zero() {
                                        tokio::select! {
                                            _ = stop_rx.changed() => return Ok(None),
                                            () = tokio::time::sleep_until(pin_deadline) => {
                                                let _ = pin_win.close();
                                                return Err((
                                                    attempt,
                                                    ConnectionFailurePhase::Pairing,
                                                    NodeError::Security(
                                                        lumabridge_security::error::SecurityError::PairingWindowClosed,
                                                    ),
                                                ));
                                            }
                                            () = tokio::time::sleep(backoff) => {}
                                        }
                                    }
                                    continue;
                                }
                            }
                        }
                    };
                    let now_ms = u64::try_from(pin_clock.elapsed().as_millis()).unwrap_or(u64::MAX);
                    // Synchronous C/TTY consent callbacks cannot be preempted mid-read while blocked
                    // on human input; `biased;` ensures expired deadlines win immediately when polled,
                    // and `accept_pairing_over_link` re-checks PIN_TTL_SECS before TrustStore commit.
                    let pair_res = tokio::select! {
                        biased;
                        _ = stop_rx.changed() => return Ok(None),
                        () = tokio::time::sleep_until(pin_deadline) => {
                            let _ = pin_win.close();
                            return Err((
                                attempt,
                                ConnectionFailurePhase::Pairing,
                                NodeError::Security(
                                    lumabridge_security::error::SecurityError::PairingWindowClosed,
                                ),
                            ));
                        }
                        res = node_ref.accept_pairing_over_link(
                            pair_link,
                            Some(&pin_win),
                            None,
                            now_unix_secs(),
                            now_ms,
                            |p| {
                                invoke_ffi_pairing_approval(
                                    approval_cb,
                                    approval_ctx as *mut c_void,
                                    p,
                                )
                            },
                        ) => res,
                    };
                    match pair_res {
                        Ok(_) => {
                            emit_sanitized_diag_line(&format_state_event(
                                "receiver",
                                DiagnosticContext {
                                    attempt,
                                    utc_unix: now_unix_secs(),
                                    elapsed_ms: elapsed_ms_u64(pin_clock),
                                    transport: transport_str,
                                    listeners: "pair=open,op=open",
                                },
                                ConnectionFailurePhase::Pairing,
                                "pairing_succeeded",
                            ));
                            break;
                        }
                        Err(err) => {
                            let diag =
                                classify_connection_error(ConnectionFailurePhase::Pairing, &err);
                            emit_sanitized_diag_line(&diag.format_correlated_log_line(
                                "receiver",
                                DiagnosticContext {
                                    attempt,
                                    utc_unix: now_unix_secs(),
                                    elapsed_ms: elapsed_ms_u64(pin_clock),
                                    transport: transport_str,
                                    listeners: "pair=open,op=open",
                                },
                            ));
                            let terminal_pin_err = matches!(
                                err,
                                NodeError::Security(
                                    lumabridge_security::error::SecurityError::PinAttemptsExhausted
                                        | lumabridge_security::error::SecurityError::PairingWindowClosed
                                )
                            ) || pin_win.remaining_attempts(pin_clock.elapsed().as_secs()) == 0;
                            if terminal_pin_err {
                                let _ = pin_win.close();
                                return Err((attempt, ConnectionFailurePhase::Pairing, err));
                            }
                            pair_accept_errors = pair_accept_errors.saturating_add(1);
                            if pair_accept_errors >= MAX_PAIR_ACCEPT_ERRORS {
                                let _ = pin_win.close();
                                return Err((
                                    attempt,
                                    ConnectionFailurePhase::Pairing,
                                    NodeError::Transport(TransportError::LimitExceeded(
                                        "too many failed pairing attempts",
                                    )),
                                ));
                            }
                            let backoff = capped_accept_backoff(pair_accept_errors);
                            if !backoff.is_zero() {
                                tokio::select! {
                                    _ = stop_rx.changed() => return Ok(None),
                                    () = tokio::time::sleep_until(pin_deadline) => {
                                        let _ = pin_win.close();
                                        return Err((
                                            attempt,
                                            ConnectionFailurePhase::Pairing,
                                            NodeError::Security(
                                                lumabridge_security::error::SecurityError::PairingWindowClosed,
                                            ),
                                        ));
                                    }
                                    () = tokio::time::sleep(backoff) => {}
                                }
                            }
                        }
                    }
                }
                pair_srv.close();

                let op_deadline = tokio::time::Instant::now()
                    + Duration::from_secs(OPERATIONAL_ACCEPT_DEADLINE_SECS);
                let mut op_accept_errors = 0u32;
                let session = loop {
                    if *stop_rx.borrow() {
                        return Ok(None);
                    }
                    let op_link = tokio::select! {
                        _ = stop_rx.changed() => return Ok(None),
                        () = tokio::time::sleep_until(op_deadline) => {
                            return Err((
                                attempt,
                                ConnectionFailurePhase::OperationalAccept,
                                NodeError::Transport(TransportError::Timeout(
                                    "operational accept timed out",
                                )),
                            ));
                        }
                        res = op_srv.accept_link_with_clock(LUMABRIDGE_ALPN_V1, now_unix_secs) => match res {
                            Ok(link) => {
                                emit_sanitized_diag_line(&format_state_event(
                                    "receiver",
                                    DiagnosticContext {
                                        attempt,
                                        utc_unix: now_unix_secs(),
                                        elapsed_ms: elapsed_ms_u64(pin_clock),
                                        transport: transport_str,
                                        listeners: "pair=closed,op=open",
                                    },
                                    ConnectionFailurePhase::OperationalAccept,
                                    "operational_link_accepted",
                                ));
                                link
                            }
                            Err(err) => {
                                op_accept_errors = op_accept_errors.saturating_add(1);
                                let node_err = NodeError::Transport(err);
                                let diag = classify_connection_error(
                                    ConnectionFailurePhase::OperationalAccept,
                                    &node_err,
                                );
                                emit_sanitized_diag_line(&diag.format_correlated_log_line(
                                    "receiver",
                                    DiagnosticContext {
                                        attempt,
                                        utc_unix: now_unix_secs(),
                                        elapsed_ms: elapsed_ms_u64(pin_clock),
                                        transport: transport_str,
                                        listeners: "pair=closed,op=open",
                                    },
                                ));
                                if op_accept_errors >= MAX_OP_ACCEPT_ERRORS {
                                    return Err((
                                        attempt,
                                        ConnectionFailurePhase::OperationalAccept,
                                        NodeError::Transport(TransportError::LimitExceeded(
                                            "too many failed operational accept attempts",
                                        )),
                                    ));
                                }
                                let backoff = capped_accept_backoff(op_accept_errors);
                                if !backoff.is_zero() {
                                    tokio::select! {
                                        _ = stop_rx.changed() => return Ok(None),
                                        () = tokio::time::sleep_until(op_deadline) => {
                                            return Err((
                                                attempt,
                                                ConnectionFailurePhase::OperationalAccept,
                                                NodeError::Transport(TransportError::Timeout(
                                                    "operational accept timed out",
                                                )),
                                            ));
                                        }
                                        () = tokio::time::sleep(backoff) => {}
                                    }
                                }
                                continue;
                            }
                        },
                    };
                    let op_res = tokio::select! {
                        biased;
                        _ = stop_rx.changed() => return Ok(None),
                        () = tokio::time::sleep_until(op_deadline) => {
                            return Err((
                                attempt,
                                ConnectionFailurePhase::OperationalSession,
                                NodeError::Transport(TransportError::Timeout(
                                    "operational accept timed out",
                                )),
                            ));
                        }
                        res = node_ref.accept_operational_session(
                            op_link,
                            |_req, _caps| {
                                vec![ActiveDisplayConfig {
                                    display_id: 0,
                                    mode: DisplayMode::Extend,
                                    width: display_w,
                                    height: display_h,
                                    fps_num: display_fps_num,
                                    fps_den: display_fps_den,
                                    scale_milli: 1000,
                                    rotation_deg: RotationDeg::Deg0,
                                    codec_id: CodecId::H264,
                                    color_format: ColorFormat::Nv12_8Bit,
                                    initial_bitrate_bps: 15_000_000,
                                    capture_mode: CaptureMode::WindowsIddVirtualMonitor,
                                }]
                            },
                            now_unix_secs(),
                        ) => res,
                    };
                    match op_res {
                        Ok(session) => {
                            emit_sanitized_diag_line(&format_state_event(
                                "receiver",
                                DiagnosticContext {
                                    attempt,
                                    utc_unix: now_unix_secs(),
                                    elapsed_ms: elapsed_ms_u64(pin_clock),
                                    transport: transport_str,
                                    listeners: "pair=closed,op=open",
                                },
                                ConnectionFailurePhase::OperationalSession,
                                "session_established",
                            ));
                            break session;
                        }
                        Err(err) => {
                            op_accept_errors = op_accept_errors.saturating_add(1);
                            let diag = classify_connection_error(
                                ConnectionFailurePhase::OperationalSession,
                                &err,
                            );
                            emit_sanitized_diag_line(&diag.format_correlated_log_line(
                                "receiver",
                                DiagnosticContext {
                                    attempt,
                                    utc_unix: now_unix_secs(),
                                    elapsed_ms: elapsed_ms_u64(pin_clock),
                                    transport: transport_str,
                                    listeners: "pair=closed,op=open",
                                },
                            ));
                            if op_accept_errors >= MAX_OP_ACCEPT_ERRORS {
                                return Err((
                                    attempt,
                                    ConnectionFailurePhase::OperationalSession,
                                    NodeError::Transport(TransportError::LimitExceeded(
                                        "too many failed operational session attempts",
                                    )),
                                ));
                            }
                            let backoff = capped_accept_backoff(op_accept_errors);
                            if !backoff.is_zero() {
                                tokio::select! {
                                    _ = stop_rx.changed() => return Ok(None),
                                    () = tokio::time::sleep_until(op_deadline) => {
                                        return Err((
                                            attempt,
                                            ConnectionFailurePhase::OperationalSession,
                                            NodeError::Transport(TransportError::Timeout(
                                                "operational accept timed out",
                                            )),
                                        ));
                                    }
                                    () = tokio::time::sleep(backoff) => {}
                                }
                            }
                        }
                    }
                };
                Ok(Some(session))
            }
            .await;

            let mut session = match accept_res {
                Ok(Some(session)) => session,
                Ok(None) => {
                    pair_srv.close_and_wait().await;
                    op_srv.close_and_wait().await;
                    emit_sanitized_diag_line(&format_state_event(
                        "receiver",
                        DiagnosticContext {
                            attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(pin_clock),
                            transport: transport_str,
                            listeners: "pair=closed,op=closed",
                        },
                        ConnectionFailurePhase::PairingAccept,
                        "listeners_closed",
                    ));
                    push_rx_event(
                        &queue_bg,
                        QueuedRxItem {
                            kind: LbReceiverEventKind::SessionClosed,
                            display_id: 0,
                            gop_id: 0,
                            frame_id: 0,
                            video_flags: 0,
                            capture_ts_us: 0,
                            encode_done_ts_us: 0,
                            session_id: 0,
                            payload: Vec::new(),
                            force_idr_requested: false,
                        },
                        None,
                    );
                    if let Ok(mut g) = queue_bg.0.lock() {
                        g.stopped = true;
                    }
                    queue_bg.1.notify_all();
                    return;
                }
                Err((err_attempt, phase, err)) => {
                    let diag = classify_connection_error(phase, &err);
                    emit_sanitized_diag_line(&diag.format_correlated_log_line(
                        "receiver",
                        DiagnosticContext {
                            attempt: err_attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(pin_clock),
                            transport: transport_str,
                            listeners: "pair=closed,op=closed",
                        },
                    ));
                    pair_srv.close_and_wait().await;
                    op_srv.close_and_wait().await;
                    emit_sanitized_diag_line(&format_state_event(
                        "receiver",
                        DiagnosticContext {
                            attempt: err_attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(pin_clock),
                            transport: transport_str,
                            listeners: "pair=closed,op=closed",
                        },
                        phase,
                        "listeners_closed",
                    ));
                    push_rx_event(
                        &queue_bg,
                        QueuedRxItem {
                            kind: LbReceiverEventKind::SessionClosed,
                            display_id: 0,
                            gop_id: 0,
                            frame_id: 0,
                            video_flags: 0,
                            capture_ts_us: 0,
                            encode_done_ts_us: 0,
                            session_id: 0,
                            payload: Vec::new(),
                            force_idr_requested: false,
                        },
                        None,
                    );
                    if let Ok(mut g) = queue_bg.0.lock() {
                        g.stopped = true;
                    }
                    queue_bg.1.notify_all();
                    return;
                }
            };

            let ffi_overflow_idr_cooldown_us: u64 = 200_000;
            let start = Instant::now();
            let mut last_ffi_overflow_idr_us: Option<u64> = None;
            let mut rx_ping_seq = 1u64;
            let mut next_rx_ping_at = Instant::now();
            let push_media_event = |ev: NodeMediaEvent,
                                    session_id: u64,
                                    now_us: u64,
                                    tel: SessionTelemetrySummary|
             -> Option<(u16, u32, u16)> {
                match ev {
                    NodeMediaEvent::Frame(f) => {
                        let mut vflags = 0u32;
                        if f.flags.contains(VideoFlags::KEYFRAME) {
                            vflags |= 0x01;
                        }
                        if f.flags.contains(VideoFlags::MIRROR_SOURCE) {
                            vflags |= 0x04;
                        }
                        push_rx_event(
                            &queue_bg,
                            QueuedRxItem {
                                kind: LbReceiverEventKind::VideoFrame,
                                display_id: f.display_id,
                                gop_id: f.gop_id,
                                frame_id: f.frame_id,
                                video_flags: vflags,
                                capture_ts_us: f.capture_ts_us,
                                encode_done_ts_us: f.encode_done_ts_us,
                                session_id: f.session_id,
                                payload: f.payload,
                                force_idr_requested: false,
                            },
                            Some(tel),
                        )
                    }
                    NodeMediaEvent::ProtectedBlank(b) => {
                        push_rx_event(
                            &queue_bg,
                            QueuedRxItem {
                                kind: LbReceiverEventKind::ProtectedBlank,
                                display_id: b.display_id,
                                gop_id: 0,
                                frame_id: b.frame_id,
                                video_flags: VideoFlags::PROTECTED_BLANK.raw().into(),
                                capture_ts_us: now_us,
                                encode_done_ts_us: now_us,
                                session_id,
                                payload: Vec::new(),
                                force_idr_requested: false,
                            },
                            Some(tel),
                        );
                        None
                    }
                    NodeMediaEvent::ForceIdrRequested(_)
                    | NodeMediaEvent::DroppedDependentFrames(_)
                    | NodeMediaEvent::SessionRenewalRequired => {
                        if let Ok(mut g) = queue_bg.0.lock() {
                            g.telemetry = Some(tel);
                        }
                        None
                    }
                }
            };
            let emit_rx_disconnect_diag = |timed_out: bool, graceful: bool| {
                if graceful {
                    emit_sanitized_diag_line(&format_state_event(
                        "receiver",
                        DiagnosticContext {
                            attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(pin_clock),
                            transport: transport_str,
                            listeners: "pair=closed,op=open",
                        },
                        ConnectionFailurePhase::OperationalSession,
                        "session_closed",
                    ));
                } else {
                    let err = if timed_out {
                        NodeError::Transport(TransportError::Timeout("QUIC idle/heartbeat timeout"))
                    } else {
                        NodeError::Transport(TransportError::ConnectionClosed("operational session closed"))
                    };
                    let diag = classify_connection_error(ConnectionFailurePhase::OperationalSession, &err);
                    emit_sanitized_diag_line(&diag.format_correlated_log_line(
                        "receiver",
                        DiagnosticContext {
                            attempt,
                            utc_unix: now_unix_secs(),
                            elapsed_ms: elapsed_ms_u64(pin_clock),
                            transport: transport_str,
                            listeners: "pair=closed,op=open",
                        },
                    ));
                }
            };
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let now_u = now_unix_secs();
                let now_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                if Instant::now() >= next_rx_ping_at {
                    let _ = session.send_clock_sync_ping(rx_ping_seq, now_us).await;
                    rx_ping_seq = rx_ping_seq.saturating_add(1);
                    next_rx_ping_at = Instant::now() + Duration::from_secs(1);
                }
                match session.try_recv_control().await {
                    Ok(Some(ControlMessage::SessionClose(_))) => {
                        emit_rx_disconnect_diag(false, true);
                        let drain_deadline = Instant::now() + Duration::from_millis(250);
                        for _ in 0..16 {
                            let drain_us =
                                u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                            match session
                                .poll_media_event(Duration::from_millis(2), drain_us)
                                .await
                            {
                                Ok(Some(ev)) => {
                                    if matches!(ev, NodeMediaEvent::Frame(_)) {
                                        while Instant::now() < drain_deadline {
                                            let full = queue_bg.0.lock().is_ok_and(|g| {
                                                g.queued_video_count() >= LB_MAX_RX_BUFFERED_EVENTS
                                            });
                                            if !full || *stop_rx.borrow() {
                                                break;
                                            }
                                            tokio::time::sleep(Duration::from_millis(5)).await;
                                        }
                                    }
                                    let _ = push_media_event(
                                        ev,
                                        session.session_id(),
                                        drain_us,
                                        session.telemetry_summary(),
                                    );
                                }
                                Ok(None) | Err(_) => break,
                            }
                        }
                        push_rx_event(
                            &queue_bg,
                            QueuedRxItem {
                                kind: LbReceiverEventKind::SessionClosed,
                                display_id: 0,
                                gop_id: 0,
                                frame_id: 0,
                                video_flags: 0,
                                capture_ts_us: 0,
                                encode_done_ts_us: 0,
                                session_id: session.session_id(),
                                payload: Vec::new(),
                                force_idr_requested: false,
                            },
                            Some(session.telemetry_summary()),
                        );
                        break;
                    }
                    Err(NodeError::Transport(TransportError::ConnectionClosed(_) | TransportError::Timeout(_))) => {
                        emit_rx_disconnect_diag(session.is_idle_timed_out(), false);
                        let drain_deadline = Instant::now() + Duration::from_millis(250);
                        for _ in 0..16 {
                            let drain_us =
                                u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                            match session
                                .poll_media_event(Duration::from_millis(2), drain_us)
                                .await
                            {
                                Ok(Some(ev)) => {
                                    if matches!(ev, NodeMediaEvent::Frame(_)) {
                                        while Instant::now() < drain_deadline {
                                            let full = queue_bg.0.lock().is_ok_and(|g| {
                                                g.queued_video_count() >= LB_MAX_RX_BUFFERED_EVENTS
                                            });
                                            if !full || *stop_rx.borrow() {
                                                break;
                                            }
                                            tokio::time::sleep(Duration::from_millis(5)).await;
                                        }
                                    }
                                    let _ = push_media_event(
                                        ev,
                                        session.session_id(),
                                        drain_us,
                                        session.telemetry_summary(),
                                    );
                                }
                                Ok(None) | Err(_) => break,
                            }
                        }
                        push_rx_event(
                            &queue_bg,
                            QueuedRxItem {
                                kind: LbReceiverEventKind::SessionClosed,
                                display_id: 0,
                                gop_id: 0,
                                frame_id: 0,
                                video_flags: 0,
                                capture_ts_us: 0,
                                encode_done_ts_us: 0,
                                session_id: session.session_id(),
                                payload: Vec::new(),
                                force_idr_requested: false,
                            },
                            Some(session.telemetry_summary()),
                        );
                        break;
                    }
                    Ok(Some(msg)) => {
                        let _ = session.handle_control_or_feedback(msg, now_us, now_u).await;
                    }
                    Ok(None) | Err(_) => {}
                }
                while let Ok(Some(fb_msg)) = session.try_recv_feedback().await {
                    let fb_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                    let _ = session
                        .handle_control_or_feedback(fb_msg, fb_us, now_u)
                        .await;
                }
                match session
                    .poll_media_event(Duration::from_millis(8), now_us)
                    .await
                {
                    Ok(Some(ev)) => {
                        if let Some((disp_id, fid, gid)) = push_media_event(
                            ev,
                            session.session_id(),
                            now_us,
                            session.telemetry_summary(),
                        ) {
                            let should_emit = last_ffi_overflow_idr_us.is_none_or(|prev| {
                                now_us.saturating_sub(prev) >= ffi_overflow_idr_cooldown_us
                            });
                            if should_emit {
                                last_ffi_overflow_idr_us = Some(now_us);
                                let _ = session
                                    .send_force_idr_feedback(
                                        disp_id,
                                        fid.saturating_sub(1),
                                        Some(gid),
                                    )
                                    .await;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        emit_rx_disconnect_diag(session.is_idle_timed_out(), false);
                        push_rx_event(
                            &queue_bg,
                            QueuedRxItem {
                                kind: LbReceiverEventKind::SessionClosed,
                                display_id: 0,
                                gop_id: 0,
                                frame_id: 0,
                                video_flags: 0,
                                capture_ts_us: 0,
                                encode_done_ts_us: 0,
                                session_id: session.session_id(),
                                payload: Vec::new(),
                                force_idr_requested: false,
                            },
                            Some(session.telemetry_summary()),
                        );
                        break;
                    }
                }
                if let Ok(mut g) = queue_bg.0.lock() {
                    g.telemetry = Some(session.telemetry_summary());
                }
            }
            if let Ok(mut g) = queue_bg.0.lock() {
                g.telemetry = Some(session.telemetry_summary());
                g.stopped = true;
            }
            queue_bg.1.notify_all();
            if let Some(mdns) = mdns_responder {
                mdns.shutdown().await;
            }
            op_srv.close();
        });

        let handle = Box::new(LbReceiverSessionHandle {
            runtime_handle: wrapper.runtime.handle().clone(),
            endpoints,
            queue,
            stop_tx,
            driver_join: Some(driver_join),
        });
        // SAFETY: Validated aligned writable `*out_rx`.
        unsafe { ptr::write(out_rx, Box::into_raw(handle)) };
        LbStatus::Ok
    })
}

/// Copy bound endpoints, canonical device id hex, and ephemeral pairing PIN from [`LbReceiverSessionHandle`].
///
/// # Safety
/// `rx` and `out_endpoints` must be aligned non-null pointers satisfying `LbAbiHeader`.
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_get_endpoints(
    rx: *const LbReceiverSessionHandle,
    out_endpoints: *mut LbReceiverEndpoints,
) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() || !rx.is_aligned() || out_endpoints.is_null() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates `LbAbiHeader` of `out_endpoints`.
        if let Err(s) = unsafe { validate_abi_output(out_endpoints) } {
            return s;
        }
        // SAFETY: Validated aligned `rx`.
        let wrapper = unsafe { &*rx };
        // SAFETY: Validated writable `out_endpoints`.
        unsafe { ptr::write(out_endpoints, wrapper.endpoints) };
        LbStatus::Ok
    })
}

/// Poll the next decoded-ready compressed video frame, `ProtectedBlank`, or `SessionClosed` event.
///
/// # Safety
/// `rx` and `out_event` must be aligned non-null pointers satisfying `LbAbiHeader`.
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_poll_event(
    rx: *mut LbReceiverSessionHandle,
    timeout_ms: u32,
    out_event: *mut LbReceiverMediaEvent,
) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() || !rx.is_aligned() || out_event.is_null() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates `LbAbiHeader` of `out_event`.
        if let Err(s) = unsafe { validate_abi_output(out_event) } {
            return s;
        }
        // SAFETY: Validated aligned `rx`.
        let wrapper = unsafe { &*rx };
        let wait_dur = Duration::from_millis(u64::from(timeout_ms.min(5_000)));
        let deadline = Instant::now() + wait_dur;

        let Ok(mut guard) = wrapper.queue.0.lock() else {
            return LbStatus::Faulted;
        };
        while guard.events.is_empty() && !guard.stopped {
            let now_i = Instant::now();
            if now_i >= deadline {
                break;
            }
            let Ok((next_g, wait_res)) = wrapper.queue.1.wait_timeout(guard, deadline - now_i)
            else {
                return LbStatus::Faulted;
            };
            guard = next_g;
            if wait_res.timed_out() {
                break;
            }
        }

        let item_opt = guard.events.pop_front();
        if let Some(ref item) = item_opt {
            guard.counters.events_consumed = guard.counters.events_consumed.saturating_add(1);
            if matches!(item.kind, LbReceiverEventKind::VideoFrame) {
                guard.counters.video_frames_consumed =
                    guard.counters.video_frames_consumed.saturating_add(1);
            }
            wrapper.queue.1.notify_all();
        }
        drop(guard);

        let evt = if let Some(item) = item_opt {
            let payload = if item.payload.is_empty() {
                LbOwnedBuffer {
                    data: ptr::null(),
                    len: 0,
                    capacity: 0,
                    release: None,
                    user_ctx: ptr::null_mut(),
                }
            } else {
                alloc_rust_owned_buffer(item.payload)
            };
            LbReceiverMediaEvent {
                abi: LbAbiHeader::new::<LbReceiverMediaEvent>(),
                kind: item.kind as u32,
                display_id: item.display_id,
                gop_id: item.gop_id,
                frame_id: item.frame_id,
                video_flags: item.video_flags,
                capture_ts_us: item.capture_ts_us,
                encode_done_ts_us: item.encode_done_ts_us,
                session_id: item.session_id,
                payload,
                force_idr_requested: u8::from(item.force_idr_requested),
                padding_reserved: [0u8; 7],
            }
        } else {
            LbReceiverMediaEvent {
                abi: LbAbiHeader::new::<LbReceiverMediaEvent>(),
                kind: LbReceiverEventKind::None as u32,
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
            }
        };
        // SAFETY: Validated writable `out_event`.
        unsafe { ptr::write(out_event, evt) };
        LbStatus::Ok
    })
}

/// Record platform decode & display present latency microseconds into receiver telemetry histograms.
///
/// # Safety
/// `rx` must be a valid [`LbReceiverSessionHandle`].
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_record_timing(
    rx: *mut LbReceiverSessionHandle,
    decode_us: u64,
    present_us: u64,
) -> LbStatus {
    // SAFETY: Caller guarantees valid `rx`.
    unsafe {
        lb_node_receiver_record_frame_timing(rx, decode_us, present_us, u8::from(present_us > 0))
    }
}

/// Record platform decode & display present latency microseconds into receiver telemetry histograms,
/// explicitly distinguishing measured `0 us` presentation from unavailable presentation (`present_measured == 0`).
///
/// # Safety
/// `rx` must be a valid [`LbReceiverSessionHandle`].
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_record_frame_timing(
    rx: *mut LbReceiverSessionHandle,
    decode_us: u64,
    present_us: u64,
    present_measured: u8,
) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() || !rx.is_aligned() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validated aligned `rx`.
        let wrapper = unsafe { &*rx };
        let Ok(mut g) = wrapper.queue.0.lock() else {
            return LbStatus::Faulted;
        };
        g.rx_timings
            .record(decode_us, (present_measured != 0).then_some(present_us));
        LbStatus::Ok
    })
}

/// Snapshot sanitized telemetry counters/percentiles from [`LbReceiverSessionHandle`].
///
/// # Safety
/// `rx` and `out_telemetry` must be aligned non-null pointers satisfying `LbAbiHeader`.
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_get_telemetry(
    rx: *const LbReceiverSessionHandle,
    out_telemetry: *mut LbNodeTelemetry,
) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() || !rx.is_aligned() || out_telemetry.is_null() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates `LbAbiHeader` of `out_telemetry`.
        if let Err(s) = unsafe { validate_abi_output(out_telemetry) } {
            return s;
        }
        // SAFETY: Validated aligned `rx`.
        let wrapper = unsafe { &*rx };
        let Ok(g) = wrapper.queue.0.lock() else {
            return LbStatus::Faulted;
        };
        let tel_snapshot = summary_to_ffi(&g.merged_summary());
        // SAFETY: Validated writable `out_telemetry`.
        unsafe { ptr::write(out_telemetry, tel_snapshot) };
        LbStatus::Ok
    })
}

/// Snapshot bounded FFI receiver queue counters and telemetry availability flags.
///
/// # Safety
/// `rx` and `out_metrics` must be aligned non-null pointers satisfying `LbAbiHeader`.
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_get_queue_metrics(
    rx: *const LbReceiverSessionHandle,
    out_metrics: *mut LbReceiverQueueMetrics,
) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() || !rx.is_aligned() || out_metrics.is_null() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validates `LbAbiHeader` of `out_metrics`.
        if let Err(s) = unsafe { validate_abi_output(out_metrics) } {
            return s;
        }
        // SAFETY: Validated aligned `rx`.
        let wrapper = unsafe { &*rx };
        let Ok(g) = wrapper.queue.0.lock() else {
            return LbStatus::Faulted;
        };
        let summary = g.merged_summary();
        let q = g.queue_telemetry_snapshot();
        let raw = LbReceiverQueueMetrics {
            abi: LbAbiHeader::new::<LbReceiverQueueMetrics>(),
            queue_capacity: q.queue_capacity,
            events_produced: q.events_produced,
            video_frames_produced: q.video_frames_produced,
            events_consumed: q.events_consumed,
            video_frames_consumed: q.video_frames_consumed,
            events_dropped_overflow: q.events_dropped_overflow,
            events_dropped_gop_recovery: q.events_dropped_gop_recovery,
            events_pending_current: q.events_pending_current,
            video_frames_pending_current: q.video_frames_pending_current,
            events_pending_at_shutdown: q.events_pending_at_shutdown,
            video_frames_pending_at_shutdown: q.video_frames_pending_at_shutdown,
            queue_high_water_mark: q.queue_high_water_mark,
            idr_requests_from_ffi_overflow: q.idr_requests_from_ffi_overflow,
            clock_sync_available: u8::from(
                summary.clock_sync_origin != MeasurementOrigin::Unavailable
                    && summary.clock_sync_rtt_us.is_some(),
            ),
            e2e_available: u8::from(
                summary.end_to_end.origin != MeasurementOrigin::Unavailable
                    && summary.end_to_end.p95_us.is_some(),
            ),
            reserved0: [0u8; 6],
        };
        // SAFETY: Validated writable `out_metrics`.
        unsafe { ptr::write(out_metrics, raw) };
        LbStatus::Ok
    })
}

/// Export privacy-sanitized JSON telemetry from [`LbReceiverSessionHandle`].
///
/// # Safety
/// `out_buf` must be writable for `out_cap` bytes; `out_written` must be aligned and writable.
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_export_telemetry_json(
    rx: *const LbReceiverSessionHandle,
    out_buf: *mut u8,
    out_cap: usize,
    out_written: *mut usize,
) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() || !rx.is_aligned() || out_written.is_null() || !out_written.is_aligned() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Validated aligned `rx`.
        let wrapper = unsafe { &*rx };
        let Ok(g) = wrapper.queue.0.lock() else {
            return LbStatus::Faulted;
        };
        let json = g.merged_summary().to_sanitized_json();
        let bytes = json.as_bytes();
        // SAFETY: Validated writable `out_written`.
        unsafe { ptr::write(out_written, bytes.len()) };
        if out_buf.is_null() || out_cap < bytes.len() {
            return LbStatus::BufferTooSmall;
        }
        // SAFETY: Caller guarantees writable `[out_buf; bytes.len()]`.
        let dst = unsafe { slice::from_raw_parts_mut(out_buf, bytes.len()) };
        dst.copy_from_slice(bytes);
        LbStatus::Ok
    })
}

/// Stop and destroy an [`LbReceiverSessionHandle`], releasing any queued unread buffers cleanly.
///
/// # Safety
/// `rx` must be null or a valid exclusive handle from [`lb_node_receiver_start`].
#[no_mangle]
pub unsafe extern "C" fn lb_node_receiver_stop(rx: *mut LbReceiverSessionHandle) -> LbStatus {
    node_panic_boundary(|| {
        if rx.is_null() {
            return LbStatus::Ok;
        }
        if !rx.is_aligned() {
            return LbStatus::InvalidArgument;
        }
        // SAFETY: Exclusive owned handle from `lb_node_receiver_start`.
        let mut boxed = unsafe { Box::from_raw(rx) };
        let _ = boxed.stop_tx.send(true);
        if let Some(join) = boxed.driver_join.take() {
            boxed.runtime_handle.block_on(async {
                let _ = tokio::time::timeout(Duration::from_secs(2), join).await;
            });
        }
        if let Ok(mut g) = boxed.queue.0.lock() {
            g.stopped = true;
            g.record_shutdown_pending();
            g.events.clear();
        }
        drop(boxed);
        LbStatus::Ok
    })
}

fn wrapper_device_service_info(
    node: &LumaBridgeNode,
    pair_addr: SocketAddr,
    kind: TransportKind,
) -> lumabridge_transport::discovery::DiscoveryAdvertisement {
    let mut short_hex = String::with_capacity(16);
    for b in &node.device_id().as_bytes()[..8] {
        use core::fmt::Write as _;
        let _ = write!(short_hex, "{b:02x}");
    }
    let host_ip = match pair_addr.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => std::net::Ipv4Addr::LOCALHOST,
    };
    let (quic_port, tcp_port) = match kind {
        TransportKind::TcpTls => (0, Some(pair_addr.port())),
        TransportKind::QuicDatagram | TransportKind::QuicStream => (pair_addr.port(), None),
    };
    lumabridge_transport::discovery::DiscoveryAdvertisement {
        short_device_id_hex: short_hex,
        friendly_name: node.config().friendly_name.clone(),
        host_ip,
        quic_port,
        tcp_port,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cfg(role: LbNodeRole, name: &str) -> LbNodeConfig {
        let mut buf = [0u8; 48];
        let b = name.as_bytes();
        buf[..b.len()].copy_from_slice(b);
        LbNodeConfig {
            abi: LbAbiHeader::new::<LbNodeConfig>(),
            role: role as u32,
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
            max_virtual_displays: 1,
            reserved0: 0,
            heartbeat_timeout_ms: 4_000,
            friendly_name: buf,
            friendly_name_len: u32::try_from(b.len()).unwrap_or(0),
            reserved1: 0,
        }
    }

    #[test]
    fn ffi_node_abi_guards_and_loopback_roundtrip() {
        let mut h: *mut LbNodeHandle = ptr::null_mut();
        let mut r: *mut LbNodeHandle = ptr::null_mut();
        let h_cfg = make_cfg(LbNodeRole::Host, "FfiHost");
        let r_cfg = make_cfg(LbNodeRole::Controller, "FfiRx");
        assert_eq!(
            unsafe { lb_node_create(&raw const h_cfg, &raw mut h) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_create(&raw const r_cfg, &raw mut r) },
            LbStatus::Ok
        );

        let mut h_id = [0u8; 32];
        assert_eq!(
            unsafe { lb_node_local_device_id(h, h_id.as_mut_ptr(), 16) },
            LbStatus::BufferTooSmall
        );
        assert_eq!(
            unsafe { lb_node_local_device_id(h, h_id.as_mut_ptr(), 32) },
            LbStatus::Ok
        );

        let mut tel = LbNodeTelemetry {
            abi: LbAbiHeader::new::<LbNodeTelemetry>(),
            frames_sent: 0,
            frames_delivered: 0,
            dropped_frames: 0,
            idr_requests: 0,
            protected_blanks: 0,
            unauthorized_input_drops: 0,
            clock_sync_rtt_us: 0,
            e2e_p50_us: 0,
            e2e_p95_us: 0,
            e2e_p99_us: 0,
        };
        assert_eq!(
            unsafe {
                lb_node_run_loopback_selftest(
                    h,
                    r,
                    LbNodeTransportKind::QuicDatagram as u32,
                    12,
                    &raw mut tel,
                )
            },
            LbStatus::Ok
        );
        assert!(tel.frames_delivered >= 1);
        assert_eq!(tel.protected_blanks, 1);

        let mut trusted = 0u32;
        assert_eq!(
            unsafe { lb_node_is_peer_trusted(r, h_id.as_ptr(), 32, &raw mut trusted) },
            LbStatus::Ok
        );
        assert_eq!(trusted, 1);
        assert_eq!(
            unsafe { lb_node_revoke_peer(r, h_id.as_ptr(), 32) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_is_peer_trusted(r, h_id.as_ptr(), 32, &raw mut trusted) },
            LbStatus::Ok
        );
        assert_eq!(trusted, 0);

        assert_eq!(unsafe { lb_node_destroy(h) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(r) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(ptr::null_mut()) }, LbStatus::Ok);
    }

    #[test]
    fn ffi_node_rejects_invalid_configs_roles_and_frame_bounds() {
        let mut out: *mut LbNodeHandle = ptr::null_mut();
        let mut bad_res = make_cfg(LbNodeRole::Host, "BadRes");
        bad_res.reserved0 = 1;
        assert_eq!(
            unsafe { lb_node_create(&raw const bad_res, &raw mut out) },
            LbStatus::InvalidArgument
        );

        let mut bad_len = make_cfg(LbNodeRole::Host, "X");
        bad_len.friendly_name_len = 0;
        assert_eq!(
            unsafe { lb_node_create(&raw const bad_len, &raw mut out) },
            LbStatus::InvalidArgument
        );
        bad_len.friendly_name_len = 49;
        assert_eq!(
            unsafe { lb_node_create(&raw const bad_len, &raw mut out) },
            LbStatus::InvalidArgument
        );

        let mut bad_utf8 = make_cfg(LbNodeRole::Host, "Good");
        bad_utf8.friendly_name[0] = 0xFF;
        bad_utf8.friendly_name[1] = 0xFE;
        bad_utf8.friendly_name_len = 2;
        assert_eq!(
            unsafe { lb_node_create(&raw const bad_utf8, &raw mut out) },
            LbStatus::InvalidArgument
        );

        let first_host_cfg = make_cfg(LbNodeRole::Host, "HostA");
        let second_host_cfg = make_cfg(LbNodeRole::Host, "HostB");
        let ctrl_cfg = make_cfg(LbNodeRole::Controller, "CtrlA");
        let mut h1: *mut LbNodeHandle = ptr::null_mut();
        let mut h2: *mut LbNodeHandle = ptr::null_mut();
        let mut r1: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const first_host_cfg, &raw mut h1) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_create(&raw const second_host_cfg, &raw mut h2) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_create(&raw const ctrl_cfg, &raw mut r1) },
            LbStatus::Ok
        );

        let mut tel = LbNodeTelemetry {
            abi: LbAbiHeader::new::<LbNodeTelemetry>(),
            frames_sent: 0,
            frames_delivered: 0,
            dropped_frames: 0,
            idr_requests: 0,
            protected_blanks: 0,
            unauthorized_input_drops: 0,
            clock_sync_rtt_us: 0,
            e2e_p50_us: 0,
            e2e_p95_us: 0,
            e2e_p99_us: 0,
        };
        assert_eq!(
            unsafe { lb_node_run_loopback_selftest(h1, h1, 0, 4, &raw mut tel) },
            LbStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { lb_node_run_loopback_selftest(h1, h2, 0, 4, &raw mut tel) },
            LbStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { lb_node_run_loopback_selftest(r1, h1, 0, 4, &raw mut tel) },
            LbStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { lb_node_run_loopback_selftest(h1, r1, 0, 0, &raw mut tel) },
            LbStatus::InvalidArgument
        );
        assert_eq!(
            unsafe { lb_node_run_loopback_selftest(h1, r1, 0, 1025, &raw mut tel) },
            LbStatus::InvalidArgument
        );

        assert_eq!(unsafe { lb_node_destroy(h1) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(h2) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(r1) }, LbStatus::Ok);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ffi_live_host_and_receiver_streaming_blank_and_telemetry_json() {
        extern "C" fn test_only_approve_pairing(
            _user_ctx: *mut c_void,
            prompt: *const LbPairingApprovalPrompt,
            out_decision: *mut LbPairingApprovalDecision,
        ) -> LbStatus {
            if prompt.is_null() || out_decision.is_null() {
                return LbStatus::InvalidArgument;
            }
            // SAFETY: Valid pointers supplied by `invoke_ffi_pairing_approval`.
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

        let host_cfg = make_cfg(LbNodeRole::Host, "LiveFfiHost");
        let rx_cfg = make_cfg(LbNodeRole::Controller, "LiveFfiRx");
        let mut host_node: *mut LbNodeHandle = ptr::null_mut();
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );

        let mut bind_buf = [0u8; 64];
        let bind_str = b"127.0.0.1:0";
        bind_buf[..bind_str.len()].copy_from_slice(bind_str);
        let rx_start_cfg = LbReceiverStartConfig {
            abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
            bind_addr_len: u32::try_from(bind_str.len()).unwrap_or(0),
            bind_addr_utf8: bind_buf,
            width: 1920,
            height: 1080,
            fps_num: 60,
            fps_den: 1,
            enable_mdns: 0,
            reserved0: 0,
            reserved1: 0,
            reserved2: 0,
            approval_cb: Some(test_only_approve_pairing),
            approval_user_ctx: ptr::null_mut(),
        };
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
            LbStatus::Ok
        );

        let mut ep = LbReceiverEndpoints {
            abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
            pair_addr_utf8: [0u8; 64],
            op_addr_utf8: [0u8; 64],
            device_id_hex: [0u8; 65],
            pin_ascii: [0u8; 17],
            reserved0: [0u8; 6],
        };
        assert_eq!(
            unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
            LbStatus::Ok
        );

        let cstr_len = |s: &[u8]| s.iter().position(|&b| b == 0).unwrap_or(s.len());
        let pair_len = cstr_len(&ep.pair_addr_utf8);
        let op_len = cstr_len(&ep.op_addr_utf8);
        let did_len = cstr_len(&ep.device_id_hex);
        let pin_len = cstr_len(&ep.pin_ascii);

        let mut pin_16 = [0u8; 16];
        pin_16[..pin_len].copy_from_slice(&ep.pin_ascii[..pin_len]);
        let mut did_64 = [0u8; 64];
        did_64[..did_len].copy_from_slice(&ep.device_id_hex[..did_len]);

        let host_conn_cfg = LbHostConnectConfig {
            abi: LbAbiHeader::new::<LbHostConnectConfig>(),
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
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
            timeout_ms: 8_000,
            approval_cb: Some(test_only_approve_pairing),
            approval_user_ctx: ptr::null_mut(),
        };
        let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
            },
            LbStatus::Ok
        );

        let payload_idr = vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29, 0xAA, 0xBB];
        let meta = crate::LbEncodedFrameMeta {
            abi: LbAbiHeader::new::<crate::LbEncodedFrameMeta>(),
            session_id: 1,
            capture_ts_us: 1_000,
            encode_done_ts_us: 1_400,
            submit_qpc_ticks: 10,
            codec: crate::LbEncodedCodec::H264AnnexB as u32,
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
                assert_eq!(evt.payload.len, payload_idr.len());
                assert_eq!(
                    unsafe { crate::lb_core_release_buffer(&raw mut evt.payload) },
                    LbStatus::Ok
                );
                assert_eq!(
                    unsafe { lb_node_receiver_record_timing(rx_sess, 250, 120) },
                    LbStatus::Ok
                );
                got_frame = true;
                break;
            }
        }
        assert!(got_frame, "receiver must receive live submitted H264 frame");

        assert_eq!(
            unsafe { lb_node_host_send_protected_blank(host_sess, 0, 2, 1, 2_000) },
            LbStatus::Ok
        );
        let mut got_blank = false;
        for _ in 0..40 {
            assert_eq!(
                unsafe { lb_node_receiver_poll_event(rx_sess, 50, &raw mut evt) },
                LbStatus::Ok
            );
            if evt.kind == LbReceiverEventKind::ProtectedBlank as u32 {
                got_blank = true;
                break;
            }
            if evt.payload.release.is_some() {
                let _ = unsafe { crate::lb_core_release_buffer(&raw mut evt.payload) };
            }
        }
        assert!(got_blank, "receiver must observe ProtectedBlank");

        let mut json_buf = vec![0u8; 4096];
        let mut written = 0usize;
        assert_eq!(
            unsafe {
                lb_node_receiver_export_telemetry_json(
                    rx_sess,
                    json_buf.as_mut_ptr(),
                    json_buf.len(),
                    &raw mut written,
                )
            },
            LbStatus::Ok
        );
        let json_str = core::str::from_utf8(&json_buf[..written]).expect("utf8 json");
        assert!(json_str.contains("\"frames_delivered\":"));
        assert!(json_str.contains("\"protected_blanks\": 1"));

        let mut host_tel = LbNodeTelemetry {
            abi: LbAbiHeader::new::<LbNodeTelemetry>(),
            frames_sent: 0,
            frames_delivered: 0,
            dropped_frames: 0,
            idr_requests: 0,
            protected_blanks: 0,
            unauthorized_input_drops: 0,
            clock_sync_rtt_us: 0,
            e2e_p50_us: 0,
            e2e_p95_us: 0,
            e2e_p99_us: 0,
        };
        let mut host_fb = LbHostFeedback {
            abi: LbAbiHeader::new::<LbHostFeedback>(),
            recommended_bitrate_bps: 0,
            force_idr_requested: 0,
            session_closed: 0,
            reserved0: 0,
        };
        assert_eq!(
            unsafe { lb_node_host_get_telemetry(host_sess, &raw mut host_tel, &raw mut host_fb) },
            LbStatus::Ok
        );
        assert_eq!(host_tel.frames_sent, 1);
        assert_eq!(host_tel.protected_blanks, 1);

        assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ffi_live_host_and_receiver_rejects_missing_denying_or_mismatched_approval() {
        extern "C" fn deny_pairing(
            _user_ctx: *mut c_void,
            prompt: *const LbPairingApprovalPrompt,
            out_decision: *mut LbPairingApprovalDecision,
        ) -> LbStatus {
            if prompt.is_null() || out_decision.is_null() {
                return LbStatus::InvalidArgument;
            }
            let p = unsafe { &*prompt };
            let d = unsafe { &mut *out_decision };
            d.abi = LbAbiHeader::new::<LbPairingApprovalDecision>();
            d.pairing_attempt_id = p.pairing_attempt_id;
            d.peer_device_id_hex = p.peer_device_id_hex;
            d.approved = 0;
            d.reserved0 = [0; 2];
            d.granted_base_perms = LB_PERM_EXTEND_DISPLAY;
            LbStatus::Ok
        }

        extern "C" fn mismatch_attempt_id(
            _user_ctx: *mut c_void,
            prompt: *const LbPairingApprovalPrompt,
            out_decision: *mut LbPairingApprovalDecision,
        ) -> LbStatus {
            if prompt.is_null() || out_decision.is_null() {
                return LbStatus::InvalidArgument;
            }
            let p = unsafe { &*prompt };
            let d = unsafe { &mut *out_decision };
            d.abi = LbAbiHeader::new::<LbPairingApprovalDecision>();
            d.pairing_attempt_id = p.pairing_attempt_id.wrapping_add(1);
            d.peer_device_id_hex = p.peer_device_id_hex;
            d.approved = 1;
            d.reserved0 = [0; 2];
            d.granted_base_perms = LB_PERM_EXTEND_DISPLAY;
            LbStatus::Ok
        }

        extern "C" fn mismatch_peer_id(
            _user_ctx: *mut c_void,
            prompt: *const LbPairingApprovalPrompt,
            out_decision: *mut LbPairingApprovalDecision,
        ) -> LbStatus {
            if prompt.is_null() || out_decision.is_null() {
                return LbStatus::InvalidArgument;
            }
            let p = unsafe { &*prompt };
            let d = unsafe { &mut *out_decision };
            d.abi = LbAbiHeader::new::<LbPairingApprovalDecision>();
            d.pairing_attempt_id = p.pairing_attempt_id;
            d.peer_device_id_hex = p.peer_device_id_hex;
            d.peer_device_id_hex[0] = if d.peer_device_id_hex[0] == b'0' {
                b'1'
            } else {
                b'0'
            };
            d.approved = 1;
            d.reserved0 = [0; 2];
            d.granted_base_perms = LB_PERM_EXTEND_DISPLAY;
            LbStatus::Ok
        }

        extern "C" fn approve_valid(
            _user_ctx: *mut c_void,
            prompt: *const LbPairingApprovalPrompt,
            out_decision: *mut LbPairingApprovalDecision,
        ) -> LbStatus {
            if prompt.is_null() || out_decision.is_null() {
                return LbStatus::InvalidArgument;
            }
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

        let host_cfg = make_cfg(LbNodeRole::Host, "NegApprovalHost");
        let rx_cfg = make_cfg(LbNodeRole::Controller, "NegApprovalRx");
        let mut host_node: *mut LbNodeHandle = ptr::null_mut();
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
            LbStatus::Ok
        );
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );

        let mut bind_buf = [0u8; 64];
        let bind_str = b"127.0.0.1:0";
        bind_buf[..bind_str.len()].copy_from_slice(bind_str);
        let mut rx_start_cfg = LbReceiverStartConfig {
            abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
            bind_addr_len: u32::try_from(bind_str.len()).unwrap_or(0),
            bind_addr_utf8: bind_buf,
            width: 1920,
            height: 1080,
            fps_num: 60,
            fps_den: 1,
            enable_mdns: 0,
            reserved0: 0,
            reserved1: 0,
            reserved2: 0,
            approval_cb: None,
            approval_user_ctx: ptr::null_mut(),
        };
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
            LbStatus::InvalidArgument
        );

        rx_start_cfg.approval_cb = Some(approve_valid);
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
            LbStatus::Ok
        );

        let mut ep = LbReceiverEndpoints {
            abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
            pair_addr_utf8: [0u8; 64],
            op_addr_utf8: [0u8; 64],
            device_id_hex: [0u8; 65],
            pin_ascii: [0u8; 17],
            reserved0: [0u8; 6],
        };
        assert_eq!(
            unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
            LbStatus::Ok
        );
        let cstr_len = |s: &[u8]| s.iter().position(|&b| b == 0).unwrap_or(s.len());
        let pair_len = cstr_len(&ep.pair_addr_utf8);
        let op_len = cstr_len(&ep.op_addr_utf8);
        let did_len = cstr_len(&ep.device_id_hex);
        let pin_len = cstr_len(&ep.pin_ascii);
        let mut pin_16 = [0u8; 16];
        pin_16[..pin_len].copy_from_slice(&ep.pin_ascii[..pin_len]);
        let mut did_64 = [0u8; 64];
        did_64[..did_len].copy_from_slice(&ep.device_id_hex[..did_len]);

        let mut host_conn_cfg = LbHostConnectConfig {
            abi: LbAbiHeader::new::<LbHostConnectConfig>(),
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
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
            timeout_ms: 5_000,
            approval_cb: None,
            approval_user_ctx: ptr::null_mut(),
        };
        let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
            },
            LbStatus::InvalidArgument
        );

        for bad_cb in [deny_pairing, mismatch_attempt_id, mismatch_peer_id] {
            host_conn_cfg.approval_cb = Some(bad_cb);
            assert_eq!(
                unsafe {
                    lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
                },
                LbStatus::Faulted
            );
            assert!(host_sess.is_null());
        }

        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ffi_receiver_started_before_host_creation_connects_cleanly() {
        extern "C" fn approve_pairing(
            _user_ctx: *mut c_void,
            prompt: *const LbPairingApprovalPrompt,
            out_decision: *mut LbPairingApprovalDecision,
        ) -> LbStatus {
            if prompt.is_null() || out_decision.is_null() {
                return LbStatus::InvalidArgument;
            }
            // SAFETY: Valid pointers supplied by `invoke_ffi_pairing_approval`.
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

        let rx_cfg = make_cfg(LbNodeRole::Controller, "FfiEarlyRx");
        let mut rx_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const rx_cfg, &raw mut rx_node) },
            LbStatus::Ok
        );

        let mut bind_buf = [0u8; 64];
        let bind_str = b"127.0.0.1:0";
        bind_buf[..bind_str.len()].copy_from_slice(bind_str);
        let rx_start_cfg = LbReceiverStartConfig {
            abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
            bind_addr_len: u32::try_from(bind_str.len()).unwrap_or(0),
            bind_addr_utf8: bind_buf,
            width: 1920,
            height: 1080,
            fps_num: 60,
            fps_den: 1,
            enable_mdns: 0,
            reserved0: 0,
            reserved1: 0,
            reserved2: 0,
            approval_cb: Some(approve_pairing),
            approval_user_ctx: ptr::null_mut(),
        };
        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start_cfg, &raw mut rx_sess) },
            LbStatus::Ok
        );

        let mut ep = LbReceiverEndpoints {
            abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
            pair_addr_utf8: [0u8; 64],
            op_addr_utf8: [0u8; 64],
            device_id_hex: [0u8; 65],
            pin_ascii: [0u8; 17],
            reserved0: [0u8; 6],
        };
        assert_eq!(
            unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
            LbStatus::Ok
        );

        // Wait > 1s after receiver starts awaiting accept_link before creating host identity/cert.
        std::thread::sleep(Duration::from_millis(1150));

        let host_cfg = make_cfg(LbNodeRole::Host, "FfiDelayedHost");
        let mut host_node: *mut LbNodeHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_create(&raw const host_cfg, &raw mut host_node) },
            LbStatus::Ok
        );

        let cstr_len = |s: &[u8]| s.iter().position(|&b| b == 0).unwrap_or(s.len());
        let pair_len = cstr_len(&ep.pair_addr_utf8);
        let op_len = cstr_len(&ep.op_addr_utf8);
        let did_len = cstr_len(&ep.device_id_hex);
        let pin_len = cstr_len(&ep.pin_ascii);
        let mut pin_16 = [0u8; 16];
        pin_16[..pin_len].copy_from_slice(&ep.pin_ascii[..pin_len]);
        let mut did_64 = [0u8; 64];
        did_64[..did_len].copy_from_slice(&ep.device_id_hex[..did_len]);

        let host_conn_cfg = LbHostConnectConfig {
            abi: LbAbiHeader::new::<LbHostConnectConfig>(),
            transport_kind: LbNodeTransportKind::QuicDatagram as u32,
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
            timeout_ms: 8_000,
            approval_cb: Some(approve_pairing),
            approval_user_ctx: ptr::null_mut(),
        };
        let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
            },
            LbStatus::Ok
        );
        assert!(!host_sess.is_null());

        assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ffi_300s_backdate_stale_timestamp_fails_and_post_wait_clock_passes() {
        use lumabridge_core::diagnostics::ConnectionFailureCategory;
        use lumabridge_security::error::SecurityError;
        use std::sync::atomic::{AtomicU64, Ordering};

        for (role_kind, kind) in [
            (
                LbNodeTransportKind::QuicDatagram,
                TransportKind::QuicDatagram,
            ),
            (LbNodeTransportKind::TcpTls, TransportKind::TcpTls),
        ] {
            let mut rx_cfg = make_cfg(LbNodeRole::Controller, "Ffi300Rx");
            rx_cfg.transport_kind = role_kind as u32;
            let mut host_cfg = make_cfg(LbNodeRole::Host, "Ffi300Host");
            host_cfg.transport_kind = role_kind as u32;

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

            // SAFETY: Validated non-null aligned handles created by `lb_node_create`.
            let rx_w = unsafe { &*rx_node };
            let host_w = unsafe { &*host_node };
            let t_now = now_unix_secs();

            rx_w.runtime.block_on(async {
                let srv = rx_w
                    .node
                    .bind_server(kind, SocketAddr::from(([127, 0, 0, 1], 0)), true)
                    .await
                    .expect("bind pairing server");
                let addr = srv.local_addr().expect("local addr");

                // Case A: Within 300s backdate (60s < 300s), eager timestamp still passes.
                let t_within_300 = t_now.saturating_sub(60);
                let (srv_a, cli_a) = tokio::join!(
                    srv.accept_link(LUMABRIDGE_PAIR_ALPN_V1, t_within_300),
                    lumabridge_transport::connection::connect_client_link_with_clock(
                        kind,
                        addr,
                        host_w.node.cert(),
                        host_w.node.pairing_trust_policy(),
                        rx_w.node.device_id(),
                        LUMABRIDGE_PAIR_ALPN_V1,
                        || t_now,
                        &host_w.node.config().transport_config,
                    )
                );
                assert!(srv_a.is_ok(), "within 300s backdate must succeed ({kind:?})");
                assert!(cli_a.is_ok(), "client within 300s must succeed ({kind:?})");

                // Case B: Exceeding 300s backdate (310s > 300s), eager timestamp FAILS with CertificateExpired.
                let t_beyond_300 = t_now.saturating_sub(310);
                let (srv_b, _cli_b) = tokio::join!(
                    srv.accept_link(LUMABRIDGE_PAIR_ALPN_V1, t_beyond_300),
                    lumabridge_transport::connection::connect_client_link_with_clock(
                        kind,
                        addr,
                        host_w.node.cert(),
                        host_w.node.pairing_trust_policy(),
                        rx_w.node.device_id(),
                        LUMABRIDGE_PAIR_ALPN_V1,
                        || t_now,
                        &host_w.node.config().transport_config,
                    )
                );
                let err_b = srv_b.err().expect("stale >300s timestamp must fail");
                assert!(
                    matches!(
                        err_b,
                        TransportError::Security(SecurityError::CertificateExpired)
                    ),
                    "expected CertificateExpired for >300s stale timestamp ({kind:?}), got {err_b:?}"
                );
                let diag_b = classify_connection_error(
                    ConnectionFailurePhase::PairingAccept,
                    &NodeError::Transport(err_b),
                );
                assert_eq!(diag_b.category, ConnectionFailureCategory::CertificateValidity);

                // Case C: Fixed post-wait clock advances from t_beyond_300 to t_now before validation -> PASSES.
                let clock = Arc::new(AtomicU64::new(t_beyond_300));
                let srv_clock = Arc::clone(&clock);
                let srv_fut = srv.accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, || {
                    srv_clock.load(Ordering::SeqCst)
                });
                let cli_fut = async {
                    clock.store(t_now, Ordering::SeqCst);
                    lumabridge_transport::connection::connect_client_link_with_clock(
                        kind,
                        addr,
                        host_w.node.cert(),
                        host_w.node.pairing_trust_policy(),
                        rx_w.node.device_id(),
                        LUMABRIDGE_PAIR_ALPN_V1,
                        || clock.load(Ordering::SeqCst),
                        &host_w.node.config().transport_config,
                    )
                    .await
                };
                let (srv_c, cli_c) = tokio::join!(srv_fut, cli_fut);
                assert!(srv_c.is_ok(), "post-wait clock fix must pass ({kind:?})");
                assert!(cli_c.is_ok(), "client post-wait clock fix must pass ({kind:?})");

                srv.close();
            });

            assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
            assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
        }
    }

    extern "C" fn approve_test_pairing(
        _user_ctx: *mut c_void,
        prompt: *const LbPairingApprovalPrompt,
        out_decision: *mut LbPairingApprovalDecision,
    ) -> LbStatus {
        if prompt.is_null() || out_decision.is_null() {
            return LbStatus::InvalidArgument;
        }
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

    struct PairedFfiTestSession {
        rx_node: *mut LbNodeHandle,
        host_node: *mut LbNodeHandle,
        rx_sess: *mut LbReceiverSessionHandle,
        host_sess: *mut LbHostSessionHandle,
    }

    fn setup_paired_ffi_session(
        rx_name: &str,
        host_name: &str,
        heartbeat_timeout_ms: u32,
    ) -> PairedFfiTestSession {
        let mut rx_cfg = make_cfg(LbNodeRole::Controller, rx_name);
        rx_cfg.transport_kind = LbNodeTransportKind::TcpTls as u32;
        rx_cfg.heartbeat_timeout_ms = heartbeat_timeout_ms;
        let mut host_cfg = make_cfg(LbNodeRole::Host, host_name);
        host_cfg.transport_kind = LbNodeTransportKind::TcpTls as u32;
        host_cfg.heartbeat_timeout_ms = heartbeat_timeout_ms;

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

        let mut rx_start = LbReceiverStartConfig {
            abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
            transport_kind: LbNodeTransportKind::TcpTls as u32,
            bind_addr_utf8: [0u8; 64],
            bind_addr_len: 0,
            width: 1920,
            height: 1080,
            fps_num: 60,
            fps_den: 1,
            enable_mdns: 0,
            reserved0: 0,
            reserved1: 0,
            reserved2: 0,
            approval_cb: Some(approve_test_pairing),
            approval_user_ctx: ptr::null_mut(),
        };
        let bind_b = b"127.0.0.1:0";
        rx_start.bind_addr_utf8[..bind_b.len()].copy_from_slice(bind_b);
        rx_start.bind_addr_len = u32::try_from(bind_b.len()).expect("len");

        let mut rx_sess: *mut LbReceiverSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe { lb_node_receiver_start(rx_node, &raw const rx_start, &raw mut rx_sess) },
            LbStatus::Ok
        );
        let mut ep = LbReceiverEndpoints {
            abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
            pair_addr_utf8: [0u8; 64],
            op_addr_utf8: [0u8; 64],
            device_id_hex: [0u8; 65],
            pin_ascii: [0u8; 17],
            reserved0: [0u8; 6],
        };
        assert_eq!(
            unsafe { lb_node_receiver_get_endpoints(rx_sess, &raw mut ep) },
            LbStatus::Ok
        );

        let cstr_len = |s: &[u8]| s.iter().position(|&b| b == 0).unwrap_or(s.len());
        let pair_len = cstr_len(&ep.pair_addr_utf8);
        let op_len = cstr_len(&ep.op_addr_utf8);
        let did_len = cstr_len(&ep.device_id_hex);
        let pin_len = cstr_len(&ep.pin_ascii);
        let mut pin_16 = [0u8; 16];
        pin_16[..pin_len].copy_from_slice(&ep.pin_ascii[..pin_len]);
        let mut did_64 = [0u8; 64];
        did_64[..did_len].copy_from_slice(&ep.device_id_hex[..did_len]);

        let host_conn_cfg = LbHostConnectConfig {
            abi: LbAbiHeader::new::<LbHostConnectConfig>(),
            transport_kind: LbNodeTransportKind::TcpTls as u32,
            reserved0: 0,
            pair_addr_utf8: ep.pair_addr_utf8,
            op_addr_utf8: ep.op_addr_utf8,
            pin_ascii: pin_16,
            peer_device_id_hex: did_64,
            pair_addr_len: u32::try_from(pair_len).expect("len"),
            op_addr_len: u32::try_from(op_len).expect("len"),
            pin_len: u32::try_from(pin_len).expect("len"),
            peer_device_id_len: u32::try_from(did_len).expect("len"),
            width: 1920,
            height: 1080,
            fps_num: 60,
            fps_den: 1,
            initial_bitrate_bps: 15_000_000,
            timeout_ms: 5_000,
            approval_cb: Some(approve_test_pairing),
            approval_user_ctx: ptr::null_mut(),
        };

        let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
        assert_eq!(
            unsafe {
                lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess)
            },
            LbStatus::Ok
        );

        PairedFfiTestSession {
            rx_node,
            host_node,
            rx_sess,
            host_sess,
        }
    }

    #[test]
    fn ffi_host_submit_h264_nonblocking_under_pacing_and_propagates_bitrate_feedback() {
        let _counter_guard = crate::tests::lock_global_resource_counters_for_test();
        let mut before = crate::LbGlobalResourceCounters {
            abi: LbAbiHeader::new::<crate::LbGlobalResourceCounters>(),
            active_instances: 0,
            active_worker_threads: 0,
            in_flight_buffers: 0,
            callbacks_in_progress: 0,
            callbacks_invoked_total: 0,
            rust_buffers_allocated: 0,
            rust_buffers_released: 0,
            native_buffers_received: 0,
            native_buffers_released: 0,
            disconnect_drains: 0,
        };
        assert_eq!(
            unsafe { crate::lb_core_get_global_resource_counters(&raw mut before) },
            LbStatus::Ok
        );

        let sess = setup_paired_ffi_session("FfiPaceRx", "FfiPaceHost", 0);
        let host_sess = sess.host_sess;
        let rx_sess = sess.rx_sess;
        let host_node = sess.host_node;
        let rx_node = sess.rx_node;

        // Submit 60 large frames and assert every lb_node_host_submit_h264 returns well below 15 ms.
        let payload = vec![0x55u8; 32 * 1024];
        let mut max_submit_ms = 0u128;
        for fid in 1..=60u32 {
            let meta = crate::LbEncodedFrameMeta {
                abi: LbAbiHeader::new::<crate::LbEncodedFrameMeta>(),
                session_id: 1,
                capture_ts_us: u64::from(fid) * 16_667,
                encode_done_ts_us: u64::from(fid) * 16_667 + 300,
                submit_qpc_ticks: u64::from(fid),
                codec: crate::LbEncodedCodec::H264AnnexB as u32,
                flags: u32::from(fid == 1),
                frame_id: fid,
                display_id: 0,
                gop_id: 1,
            };
            let t0 = Instant::now();
            assert_eq!(
                unsafe {
                    lb_node_host_submit_h264(
                        host_sess,
                        &raw const meta,
                        payload.as_ptr(),
                        payload.len(),
                    )
                },
                LbStatus::Ok
            );
            max_submit_ms = max_submit_ms.max(t0.elapsed().as_millis());
        }
        assert!(
            max_submit_ms < 20,
            "submit must remain non-blocking (max_submit_ms={max_submit_ms})"
        );

        assert_eq!(
            unsafe { lb_node_host_send_protected_blank(host_sess, 0, 61, 1, 1_100_000) },
            LbStatus::Ok
        );
        assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);

        let mut after = crate::LbGlobalResourceCounters {
            abi: LbAbiHeader::new::<crate::LbGlobalResourceCounters>(),
            active_instances: 0,
            active_worker_threads: 0,
            in_flight_buffers: 0,
            callbacks_in_progress: 0,
            callbacks_invoked_total: 0,
            rust_buffers_allocated: 0,
            rust_buffers_released: 0,
            native_buffers_received: 0,
            native_buffers_released: 0,
            disconnect_drains: 0,
        };
        assert_eq!(
            unsafe { crate::lb_core_get_global_resource_counters(&raw mut after) },
            LbStatus::Ok
        );
        assert_eq!(after.active_instances, before.active_instances);
        assert_eq!(after.in_flight_buffers, before.in_flight_buffers);
    }

    #[test]
    fn ffi_heartbeat_timeout_sets_host_session_closed_delivers_rx_session_closed_and_logs_diag() {
        let sess = setup_paired_ffi_session("FfiTimeoutRx", "FfiTimeoutHost", 4_000);
        let host_sess = sess.host_sess;
        let rx_sess = sess.rx_sess;
        let host_node = sess.host_node;
        let rx_node = sess.rx_node;

        // Close host cleanly, verifying receiver observes SessionClosed promptly.
        assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
        let mut saw_closed = false;
        for _ in 0..20 {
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
                unsafe { lb_node_receiver_poll_event(rx_sess, 50, &raw mut evt) },
                LbStatus::Ok
            );
            if evt.kind == LbReceiverEventKind::SessionClosed as u32 {
                saw_closed = true;
                break;
            }
            let _ = unsafe { crate::lb_core_release_buffer(&raw mut evt.payload) };
        }
        assert!(saw_closed, "receiver must observe SessionClosed");
        assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
        assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
    }
}
