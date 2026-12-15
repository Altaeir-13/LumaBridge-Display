//! `UniFFI` Kotlin/Android bindings over `lumabridge-core` and `lumabridge-ffi` (`M1.1` `PoC` + `M3.4` live receiver).

use std::collections::HashMap;
use std::ffi::c_void;
use std::fmt;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use lumabridge_core::{
    CoreConfig, CoreError, CoreObserver, CoreSession, CoreState, EncodedCodec, EncodedFrameMeta,
};

use crate::node_ffi::{
    lb_node_create, lb_node_destroy, lb_node_receiver_export_telemetry_json,
    lb_node_receiver_get_endpoints, lb_node_receiver_poll_event,
    lb_node_receiver_record_frame_timing, lb_node_receiver_start, lb_node_receiver_stop,
    LbNodeConfig, LbNodeHandle, LbNodeRole, LbNodeTransportKind, LbPairingApprovalDecision,
    LbPairingApprovalPrompt, LbReceiverEndpoints, LbReceiverEventKind, LbReceiverMediaEvent,
    LbReceiverSessionHandle, LbReceiverStartConfig, LB_PERM_EXTEND_DISPLAY,
};
use crate::{lb_core_release_buffer, LbAbiHeader, LbStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPocCodec {
    H264AnnexB,
    HevcAnnexB,
    Av1Obu,
}

impl From<FfiPocCodec> for EncodedCodec {
    fn from(value: FfiPocCodec) -> Self {
        match value {
            FfiPocCodec::H264AnnexB => Self::H264AnnexB,
            FfiPocCodec::HevcAnnexB => Self::HevcAnnexB,
            FfiPocCodec::Av1Obu => Self::Av1Obu,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPocState {
    Created,
    Running,
    Stopping,
    Stopped,
    Faulted,
}

impl From<CoreState> for FfiPocState {
    fn from(value: CoreState) -> Self {
        match value {
            CoreState::Created => Self::Created,
            CoreState::Running => Self::Running,
            CoreState::Stopping => Self::Stopping,
            CoreState::Stopped => Self::Stopped,
            CoreState::Faulted => Self::Faulted,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum FfiPocError {
    InvalidArgument { reason: String },
    InvalidState,
    Backpressure,
    Faulted,
    InternalPanic,
    NotSupported,
}

impl fmt::Display for FfiPocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument { reason } => write!(f, "InvalidArgument: {reason}"),
            Self::InvalidState => write!(f, "InvalidState"),
            Self::Backpressure => write!(f, "Backpressure"),
            Self::Faulted => write!(f, "Faulted"),
            Self::InternalPanic => write!(f, "InternalPanic"),
            Self::NotSupported => write!(f, "NotSupported"),
        }
    }
}

impl std::error::Error for FfiPocError {}

impl From<CoreError> for FfiPocError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::InvalidArgument(msg) => Self::InvalidArgument {
                reason: msg.to_owned(),
            },
            CoreError::InvalidState(_) => Self::InvalidState,
            CoreError::Backpressure => Self::Backpressure,
            CoreError::Faulted => Self::Faulted,
            CoreError::InternalPanic => Self::InternalPanic,
            CoreError::NotSupported => Self::NotSupported,
        }
    }
}

impl From<LbStatus> for FfiPocError {
    fn from(st: LbStatus) -> Self {
        match st {
            LbStatus::InvalidArgument => Self::InvalidArgument {
                reason: "invalid argument".to_owned(),
            },
            LbStatus::InvalidState => Self::InvalidState,
            LbStatus::Backpressure => Self::Backpressure,
            LbStatus::InternalPanic => Self::InternalPanic,
            LbStatus::AbiVersionMismatch | LbStatus::InvalidStructSize | LbStatus::NotSupported => {
                Self::NotSupported
            }
            _ => Self::Faulted,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiPocMetrics {
    pub state: FfiPocState,
    pub queue_depth: u32,
    pub queue_peak_depth: u32,
    pub packets_submitted: u64,
    pub packets_processed: u64,
    pub bytes_processed: u64,
    pub backpressure_events: u64,
}

struct UniffiObserver;
impl CoreObserver for UniffiObserver {
    fn on_output_packet(&self, _meta: &EncodedFrameMeta, _payload: Vec<u8>) {}
    fn on_state_changed(&self, _new_state: CoreState, _status: Result<(), CoreError>) {}
}

#[derive(uniffi::Object)]
pub struct FfiPocSession {
    session: CoreSession,
}

#[must_use]
#[uniffi::export]
pub fn ffi_poc_abi_version_string() -> String {
    format!("{}.{}", crate::LB_FFI_ABI_MAJOR, crate::LB_FFI_ABI_MINOR)
}

#[uniffi::export]
impl FfiPocSession {
    #[uniffi::constructor]
    pub fn new(
        queue_capacity: u32,
        expected_frame_bytes_hint: u32,
    ) -> Result<Arc<Self>, FfiPocError> {
        let session = CoreSession::create(
            CoreConfig {
                queue_capacity: queue_capacity as usize,
                expected_frame_bytes_hint: expected_frame_bytes_hint as usize,
            },
            Arc::new(UniffiObserver),
        )?;
        Ok(Arc::new(Self { session }))
    }

    pub fn start(&self) -> Result<(), FfiPocError> {
        self.session.start().map_err(Into::into)
    }

    #[allow(clippy::needless_pass_by_value)]
    pub fn submit_synthetic_encoded_frame(
        &self,
        session_id: u64,
        frame_id: u32,
        gop_id: u16,
        codec: FfiPocCodec,
        payload: Vec<u8>,
    ) -> Result<(), FfiPocError> {
        let meta = EncodedFrameMeta {
            session_id,
            display_id: 0,
            codec: codec.into(),
            flags: u32::from(frame_id == 1),
            frame_id,
            gop_id,
            capture_ts_us: u64::from(frame_id) * 16_667,
            encode_done_ts_us: u64::from(frame_id) * 16_667 + 50,
            submit_qpc_ticks: u64::from(frame_id),
        };
        self.session
            .submit_borrowed(&meta, &payload)
            .map_err(Into::into)
    }

    pub fn stop(&self) -> Result<(), FfiPocError> {
        self.session.stop().map_err(Into::into)
    }

    #[must_use]
    pub fn metrics(&self) -> FfiPocMetrics {
        let m = self.session.metrics();
        let state = match m.state {
            0 => FfiPocState::Created,
            1 => FfiPocState::Running,
            2 => FfiPocState::Stopping,
            3 => FfiPocState::Stopped,
            _ => FfiPocState::Faulted,
        };
        FfiPocMetrics {
            state,
            queue_depth: m.queue_depth,
            queue_peak_depth: m.queue_peak_depth,
            packets_submitted: m.packets_submitted,
            packets_processed: m.packets_processed,
            bytes_processed: m.bytes_processed,
            backpressure_events: m.backpressure_events,
        }
    }
}

/// Privacy-sanitized operational node telemetry record exposed over `UniFFI` (`M1.5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiNodeTelemetry {
    pub frames_sent: u64,
    pub frames_delivered: u64,
    pub dropped_frames: u64,
    pub protected_blanks: u64,
}

/// Supported wire protocol version advertised through `UniFFI`.
#[must_use]
#[uniffi::export]
pub fn ffi_node_protocol_version() -> String {
    format!(
        "{}.{}",
        lumabridge_protocol::version::LBWP_PROTOCOL_MAJOR,
        lumabridge_protocol::version::LBWP_PROTOCOL_MINOR
    )
}

// ---------------------------------------------------------------------------
// M3.4 Live Android Receiver UniFFI Surface (wraps LumaBridgeNode directly)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AndroidTransportKind {
    QuicDatagram,
    QuicStream,
    TcpTls,
}

impl From<AndroidTransportKind> for LbNodeTransportKind {
    fn from(value: AndroidTransportKind) -> Self {
        match value {
            AndroidTransportKind::QuicDatagram => Self::QuicDatagram,
            AndroidTransportKind::QuicStream => Self::QuicStream,
            AndroidTransportKind::TcpTls => Self::TcpTls,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AndroidPairingPrompt {
    pub pairing_attempt_id: u64,
    pub peer_device_id_hex: String,
    pub cert_fingerprint_hex: String,
    pub untrusted_friendly_name: String,
    pub auth_mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AndroidPairingDecision {
    pub pairing_attempt_id: u64,
    pub peer_device_id_hex: String,
    pub approved: bool,
    pub grant_view_only: bool,
}

#[uniffi::export(callback_interface)]
pub trait AndroidPairingApprovalHandler: Send + Sync {
    fn request_approval(&self, prompt: AndroidPairingPrompt) -> AndroidPairingDecision;
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AndroidReceiverConfig {
    pub friendly_name: String,
    pub transport: AndroidTransportKind,
    pub bind_addr: String,
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub enable_mdns: bool,
    pub heartbeat_timeout_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AndroidReceiverEndpoints {
    pub pair_addr: String,
    pub op_addr: String,
    pub device_id_hex: String,
    pub pin_ascii: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AndroidMediaEventKind {
    None,
    VideoFrame,
    ProtectedBlank,
    SessionClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AndroidMediaEvent {
    pub kind: AndroidMediaEventKind,
    pub display_id: u16,
    pub frame_id: u32,
    pub gop_id: u16,
    pub codec: FfiPocCodec,
    pub is_keyframe: bool,
    pub capture_ts_us: u64,
    pub encode_done_ts_us: u64,
    pub payload: Vec<u8>,
}

fn cstr_from_bytes(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

static ANDROID_APPROVAL_SEQ: AtomicUsize = AtomicUsize::new(1);

fn android_approval_registry(
) -> &'static Mutex<HashMap<usize, Arc<dyn AndroidPairingApprovalHandler>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<usize, Arc<dyn AndroidPairingApprovalHandler>>>> =
        OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

extern "C" fn android_pairing_approval_trampoline(
    user_ctx: *mut c_void,
    prompt: *const LbPairingApprovalPrompt,
    out_decision: *mut LbPairingApprovalDecision,
) -> LbStatus {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if prompt.is_null() || out_decision.is_null() {
            return LbStatus::InvalidArgument;
        }
        let p = unsafe { &*prompt };
        let d = unsafe { &mut *out_decision };

        *d = LbPairingApprovalDecision {
            abi: LbAbiHeader::new::<LbPairingApprovalDecision>(),
            pairing_attempt_id: p.pairing_attempt_id,
            peer_device_id_hex: p.peer_device_id_hex,
            approved: 0,
            reserved0: [0; 2],
            // Remote input is ALWAYS denied during pairing (ADR-0005).
            granted_base_perms: 0,
        };

        let token = user_ctx as usize;
        let handler = android_approval_registry()
            .lock()
            .ok()
            .and_then(|map| map.get(&token).cloned());
        let Some(handler) = handler else {
            return LbStatus::Ok;
        };

        let kotlin_prompt = AndroidPairingPrompt {
            pairing_attempt_id: p.pairing_attempt_id,
            peer_device_id_hex: cstr_from_bytes(&p.peer_device_id_hex),
            cert_fingerprint_hex: cstr_from_bytes(&p.cert_fingerprint_hex),
            untrusted_friendly_name: cstr_from_bytes(&p.untrusted_friendly_name_utf8),
            auth_mode: p.auth_mode,
        };

        let resp = handler.request_approval(kotlin_prompt);
        if resp.approved && resp.pairing_attempt_id == p.pairing_attempt_id {
            d.approved = 1;
            d.granted_base_perms = if resp.grant_view_only {
                LB_PERM_EXTEND_DISPLAY
            } else {
                0
            };
        }
        LbStatus::Ok
    }));
    result.unwrap_or(LbStatus::InternalPanic)
}

struct AndroidReceiverInner {
    node: *mut LbNodeHandle,
    rx: *mut LbReceiverSessionHandle,
    approval_token: usize,
    stopping: bool,
    in_flight_polls: usize,
}

// SAFETY: `LbNodeHandle` and `LbReceiverSessionHandle` are thread-safe FFI handles
// guarded by `Mutex<AndroidReceiverInner>` + `Condvar` (`in_flight_polls == 0` before destroy).
unsafe impl Send for AndroidReceiverInner {}
unsafe impl Sync for AndroidReceiverInner {}

fn shutdown_android_receiver_inner(state: &Arc<(Mutex<AndroidReceiverInner>, Condvar)>) {
    let (node, rx, token) = {
        let mut guard = state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.stopping = true;
        while guard.in_flight_polls > 0 {
            guard = state
                .1
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let node = guard.node;
        let rx = guard.rx;
        let token = guard.approval_token;
        guard.node = ptr::null_mut();
        guard.rx = ptr::null_mut();
        guard.approval_token = 0;
        (node, rx, token)
    };
    if token != 0 {
        if let Ok(mut reg) = android_approval_registry().lock() {
            reg.remove(&token);
        }
    }
    if !rx.is_null() {
        // SAFETY: All `poll_event` callers have exited (`in_flight_polls == 0`).
        let _ = unsafe { lb_node_receiver_stop(rx) };
    }
    if !node.is_null() {
        // SAFETY: Exclusive owned handle created by `lb_node_create`.
        let _ = unsafe { lb_node_destroy(node) };
    }
}

#[derive(uniffi::Object)]
pub struct AndroidReceiverSession {
    state: Arc<(Mutex<AndroidReceiverInner>, Condvar)>,
}

impl Drop for AndroidReceiverSession {
    fn drop(&mut self) {
        shutdown_android_receiver_inner(&self.state);
    }
}

#[uniffi::export]
impl AndroidReceiverSession {
    #[uniffi::constructor]
    #[allow(clippy::needless_pass_by_value)]
    pub fn new(
        config: AndroidReceiverConfig,
        approval_handler: Box<dyn AndroidPairingApprovalHandler>,
    ) -> Result<Arc<Self>, FfiPocError> {
        let name_bytes = config.friendly_name.as_bytes();
        let bind_bytes = config.bind_addr.as_bytes();
        if name_bytes.is_empty()
            || name_bytes.len() > 48
            || bind_bytes.is_empty()
            || bind_bytes.len() > 64
        {
            return Err(FfiPocError::InvalidArgument {
                reason: "friendly_name (1..48) or bind_addr (1..64) out of bounds".to_owned(),
            });
        }

        let mut friendly_name = [0u8; 48];
        friendly_name[..name_bytes.len()].copy_from_slice(name_bytes);
        let transport_u32 = LbNodeTransportKind::from(config.transport) as u32;

        let node_cfg = LbNodeConfig {
            abi: LbAbiHeader::new::<LbNodeConfig>(),
            role: LbNodeRole::Controller as u32,
            transport_kind: transport_u32,
            max_virtual_displays: 1,
            reserved0: 0,
            heartbeat_timeout_ms: config.heartbeat_timeout_ms,
            friendly_name,
            friendly_name_len: u32::try_from(name_bytes.len()).unwrap_or(0),
            reserved1: 0,
        };

        let mut node: *mut LbNodeHandle = ptr::null_mut();
        let create_st = unsafe { lb_node_create(&raw const node_cfg, &raw mut node) };
        if create_st != LbStatus::Ok || node.is_null() {
            return Err(create_st.into());
        }

        let handler_arc: Arc<dyn AndroidPairingApprovalHandler> = Arc::from(approval_handler);
        let approval_token = ANDROID_APPROVAL_SEQ.fetch_add(1, Ordering::Relaxed);
        android_approval_registry()
            .lock()
            .map_err(|_| FfiPocError::Faulted)?
            .insert(approval_token, handler_arc);

        let mut bind_addr_utf8 = [0u8; 64];
        bind_addr_utf8[..bind_bytes.len()].copy_from_slice(bind_bytes);

        let rx_cfg = LbReceiverStartConfig {
            abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
            transport_kind: transport_u32,
            bind_addr_len: u32::try_from(bind_bytes.len()).unwrap_or(0),
            bind_addr_utf8,
            width: config.width,
            height: config.height,
            fps_num: config.fps,
            fps_den: 1,
            enable_mdns: u8::from(config.enable_mdns),
            reserved0: 0,
            reserved1: 0,
            reserved2: 0,
            approval_cb: Some(android_pairing_approval_trampoline),
            approval_user_ctx: approval_token as *mut c_void,
        };

        let mut rx: *mut LbReceiverSessionHandle = ptr::null_mut();
        let start_st = unsafe { lb_node_receiver_start(node, &raw const rx_cfg, &raw mut rx) };
        if start_st != LbStatus::Ok || rx.is_null() {
            if let Ok(mut reg) = android_approval_registry().lock() {
                reg.remove(&approval_token);
            }
            let _ = unsafe { lb_node_destroy(node) };
            return Err(start_st.into());
        }

        Ok(Arc::new(Self {
            state: Arc::new((
                Mutex::new(AndroidReceiverInner {
                    node,
                    rx,
                    approval_token,
                    stopping: false,
                    in_flight_polls: 0,
                }),
                Condvar::new(),
            )),
        }))
    }

    pub fn endpoints(&self) -> Result<AndroidReceiverEndpoints, FfiPocError> {
        let rx_ptr = {
            let mut guard = self.state.0.lock().map_err(|_| FfiPocError::Faulted)?;
            if guard.stopping || guard.rx.is_null() {
                return Err(FfiPocError::InvalidState);
            }
            guard.in_flight_polls += 1;
            guard.rx
        };
        let mut ep = LbReceiverEndpoints {
            abi: LbAbiHeader::new::<LbReceiverEndpoints>(),
            pair_addr_utf8: [0; 64],
            op_addr_utf8: [0; 64],
            device_id_hex: [0; 65],
            pin_ascii: [0; 17],
            reserved0: [0; 6],
        };
        let st = unsafe { lb_node_receiver_get_endpoints(rx_ptr, &raw mut ep) };
        if let Ok(mut guard) = self.state.0.lock() {
            guard.in_flight_polls -= 1;
            if guard.in_flight_polls == 0 {
                self.state.1.notify_all();
            }
        }
        if st != LbStatus::Ok {
            return Err(st.into());
        }
        Ok(AndroidReceiverEndpoints {
            pair_addr: cstr_from_bytes(&ep.pair_addr_utf8),
            op_addr: cstr_from_bytes(&ep.op_addr_utf8),
            device_id_hex: cstr_from_bytes(&ep.device_id_hex),
            pin_ascii: cstr_from_bytes(&ep.pin_ascii),
        })
    }

    pub fn poll_event(&self, timeout_ms: u32) -> Result<AndroidMediaEvent, FfiPocError> {
        let rx_ptr = {
            let mut guard = self.state.0.lock().map_err(|_| FfiPocError::Faulted)?;
            if guard.stopping || guard.rx.is_null() {
                return Err(FfiPocError::InvalidState);
            }
            guard.in_flight_polls += 1;
            guard.rx
        };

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
            payload: crate::LbOwnedBuffer {
                data: ptr::null_mut(),
                len: 0,
                capacity: 0,
                release: None,
                user_ctx: ptr::null_mut(),
            },
            force_idr_requested: 0,
            padding_reserved: [0; 7],
        };

        let st = unsafe { lb_node_receiver_poll_event(rx_ptr, timeout_ms.min(50), &raw mut evt) };
        if let Ok(mut guard) = self.state.0.lock() {
            guard.in_flight_polls -= 1;
            if guard.in_flight_polls == 0 {
                self.state.1.notify_all();
            }
        }
        if st != LbStatus::Ok {
            return Err(st.into());
        }

        let kind = match evt.kind {
            x if x == LbReceiverEventKind::VideoFrame as u32 => AndroidMediaEventKind::VideoFrame,
            x if x == LbReceiverEventKind::ProtectedBlank as u32 => {
                AndroidMediaEventKind::ProtectedBlank
            }
            x if x == LbReceiverEventKind::SessionClosed as u32 => {
                AndroidMediaEventKind::SessionClosed
            }
            _ => AndroidMediaEventKind::None,
        };

        let mut payload = Vec::new();
        if !evt.payload.data.is_null() && evt.payload.len > 0 {
            // SAFETY: Valid slice returned by `lb_node_receiver_poll_event`.
            let slice = unsafe { std::slice::from_raw_parts(evt.payload.data, evt.payload.len) };
            payload.extend_from_slice(slice);
        }
        if evt.payload.release.is_some() {
            let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
        }

        let codec = FfiPocCodec::H264AnnexB;

        Ok(AndroidMediaEvent {
            kind,
            display_id: evt.display_id,
            frame_id: evt.frame_id,
            gop_id: evt.gop_id,
            codec,
            is_keyframe: (evt.video_flags & 0x01) != 0,
            capture_ts_us: evt.capture_ts_us,
            encode_done_ts_us: evt.encode_done_ts_us,
            payload,
        })
    }

    pub fn record_frame_timing(
        &self,
        decode_us: u64,
        present_us: u64,
        present_measured: bool,
    ) -> Result<(), FfiPocError> {
        let rx_ptr = {
            let mut guard = self.state.0.lock().map_err(|_| FfiPocError::Faulted)?;
            if guard.stopping || guard.rx.is_null() {
                return Err(FfiPocError::InvalidState);
            }
            guard.in_flight_polls += 1;
            guard.rx
        };
        let st = unsafe {
            lb_node_receiver_record_frame_timing(
                rx_ptr,
                decode_us,
                present_us,
                u8::from(present_measured),
            )
        };
        if let Ok(mut guard) = self.state.0.lock() {
            guard.in_flight_polls -= 1;
            if guard.in_flight_polls == 0 {
                self.state.1.notify_all();
            }
        }
        if st == LbStatus::Ok {
            Ok(())
        } else {
            Err(st.into())
        }
    }

    pub fn export_telemetry_json(&self) -> Result<String, FfiPocError> {
        let rx_ptr = {
            let mut guard = self.state.0.lock().map_err(|_| FfiPocError::Faulted)?;
            if guard.stopping || guard.rx.is_null() {
                return Err(FfiPocError::InvalidState);
            }
            guard.in_flight_polls += 1;
            guard.rx
        };
        let mut buf = vec![0u8; 8192];
        let mut written: usize = 0;
        let st = unsafe {
            lb_node_receiver_export_telemetry_json(
                rx_ptr,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut written,
            )
        };
        if let Ok(mut guard) = self.state.0.lock() {
            guard.in_flight_polls -= 1;
            if guard.in_flight_polls == 0 {
                self.state.1.notify_all();
            }
        }
        if st != LbStatus::Ok {
            return Err(st.into());
        }
        let len = written.min(buf.len());
        Ok(String::from_utf8_lossy(&buf[..len]).into_owned())
    }

    pub fn stop(&self) -> Result<(), FfiPocError> {
        shutdown_android_receiver_inner(&self.state);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestApprovalHandler;
    impl AndroidPairingApprovalHandler for TestApprovalHandler {
        fn request_approval(&self, prompt: AndroidPairingPrompt) -> AndroidPairingDecision {
            AndroidPairingDecision {
                pairing_attempt_id: prompt.pairing_attempt_id,
                peer_device_id_hex: prompt.peer_device_id_hex,
                approved: true,
                grant_view_only: true,
            }
        }
    }

    #[test]
    fn uniffi_session_roundtrip() {
        let _counter_guard = crate::tests::lock_global_resource_counters_for_test();
        assert_eq!(ffi_poc_abi_version_string(), "1.0");
        assert_eq!(ffi_node_protocol_version(), "1.0");
        let session = FfiPocSession::new(8, 1024).expect("create");
        session.start().expect("start");
        session
            .submit_synthetic_encoded_frame(
                1,
                1,
                1,
                FfiPocCodec::H264AnnexB,
                vec![0, 0, 0, 1, 0x65],
            )
            .expect("submit");
        for _ in 0..100 {
            if session.metrics().packets_processed >= 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        session.stop().expect("stop");
        assert_eq!(session.metrics().packets_processed, 1);
    }

    #[test]
    fn android_receiver_session_start_endpoints_and_stop() {
        let cfg = AndroidReceiverConfig {
            friendly_name: "AndroidUnitRx".to_owned(),
            transport: AndroidTransportKind::QuicDatagram,
            bind_addr: "127.0.0.1:0".to_owned(),
            width: 1920,
            height: 1080,
            fps: 60,
            enable_mdns: false,
            heartbeat_timeout_ms: 4000,
        };
        let rx = AndroidReceiverSession::new(cfg, Box::new(TestApprovalHandler)).expect("new");
        let ep = rx.endpoints().expect("endpoints");
        assert_ne!(ep.pair_addr, "");
        assert_ne!(ep.op_addr, "");
        assert_eq!(ep.device_id_hex.len(), 64);
        assert_eq!(ep.pin_ascii.len(), 8);
        let tel = rx.export_telemetry_json().expect("telemetry");
        assert!(tel.contains("\"frames_delivered\":"));
        rx.stop().expect("stop");
        rx.stop().expect("idempotent stop");
    }
}
