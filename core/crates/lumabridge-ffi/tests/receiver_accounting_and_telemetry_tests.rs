// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

use lumabridge_core::telemetry::{LatencyPercentileTracker, MeasurementOrigin};
use lumabridge_ffi::{
    lb_core_release_buffer, lb_node_create, lb_node_destroy, lb_node_host_close,
    lb_node_host_connect, lb_node_host_submit_h264, lb_node_receiver_export_telemetry_json,
    lb_node_receiver_get_endpoints, lb_node_receiver_get_queue_metrics,
    lb_node_receiver_poll_event, lb_node_receiver_record_frame_timing,
    lb_node_receiver_record_timing, lb_node_receiver_start, lb_node_receiver_stop, LbAbiHeader,
    LbEncodedCodec, LbEncodedFrameMeta, LbHostConnectConfig, LbHostSessionHandle, LbNodeConfig,
    LbNodeHandle, LbNodeRole, LbNodeTransportKind, LbOwnedBuffer, LbPairingApprovalDecision,
    LbPairingApprovalPrompt, LbReceiverEndpoints, LbReceiverEventKind, LbReceiverMediaEvent,
    LbReceiverQueueMetrics, LbReceiverSessionHandle, LbReceiverStartConfig, LbStatus,
    LB_MAX_RX_BUFFERED_EVENTS, LB_PERM_EXTEND_DISPLAY,
};
use std::ffi::c_void;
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

fn empty_media_event() -> LbReceiverMediaEvent {
    LbReceiverMediaEvent {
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
    }
}

fn setup_loopback_pair(
    kind: LbNodeTransportKind,
) -> (
    *mut LbNodeHandle,
    *mut LbNodeHandle,
    *mut LbReceiverSessionHandle,
    *mut LbHostSessionHandle,
) {
    let rx_cfg = make_node_cfg(LbNodeRole::Controller, kind, "ReproRx");
    let host_cfg = make_node_cfg(LbNodeRole::Host, kind, "ReproHost");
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

    let mut bind_buf = [0u8; 64];
    let bind_str = b"127.0.0.1:0";
    bind_buf[..bind_str.len()].copy_from_slice(bind_str);
    let rx_start_cfg = LbReceiverStartConfig {
        abi: LbAbiHeader::new::<LbReceiverStartConfig>(),
        transport_kind: kind as u32,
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
        approval_cb: Some(approve_pairing_cb),
        approval_user_ctx: ptr::null_mut(),
    };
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
        timeout_ms: 8_000,
        approval_cb: Some(approve_pairing_cb),
        approval_user_ctx: ptr::null_mut(),
    };
    let mut host_sess: *mut LbHostSessionHandle = ptr::null_mut();
    assert_eq!(
        unsafe { lb_node_host_connect(host_node, &raw const host_conn_cfg, &raw mut host_sess) },
        LbStatus::Ok
    );

    (rx_node, host_node, rx_sess, host_sess)
}

fn export_rx_json(rx_sess: *mut LbReceiverSessionHandle) -> String {
    let mut buf = vec![0u8; 16384];
    let mut written = 0usize;
    assert_eq!(
        unsafe {
            lb_node_receiver_export_telemetry_json(
                rx_sess,
                buf.as_mut_ptr(),
                buf.len(),
                &raw mut written,
            )
        },
        LbStatus::Ok
    );
    String::from_utf8(buf[..written].to_vec()).expect("utf8 json")
}

#[test]
fn repro_a_ffi_queue_overflow_drops_idr_silently() {
    let (rx_node, host_node, rx_sess, host_sess) = setup_loopback_pair(LbNodeTransportKind::TcpTls);

    let idr_payload = [0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29];
    let p_payload = [0x00u8, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x01, 0x02];

    for fid in 1u32..=12u32 {
        let is_idr = fid == 1;
        let payload = if is_idr { &idr_payload } else { &p_payload };
        let meta = LbEncodedFrameMeta {
            abi: LbAbiHeader::new::<LbEncodedFrameMeta>(),
            session_id: 1,
            capture_ts_us: u64::from(fid) * 16_667,
            encode_done_ts_us: u64::from(fid) * 16_667 + 400,
            submit_qpc_ticks: u64::from(fid) * 100,
            codec: LbEncodedCodec::H264AnnexB as u32,
            flags: u32::from(is_idr),
            frame_id: fid,
            display_id: 0,
            gop_id: 1,
        };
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
    }

    // Let background receiver task ingest all 12 frames into the bounded 8-slot FFI queue before polling.
    std::thread::sleep(Duration::from_millis(250));

    let mut popped_ids = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let mut evt = empty_media_event();
        assert_eq!(
            unsafe { lb_node_receiver_poll_event(rx_sess, 25, &raw mut evt) },
            LbStatus::Ok
        );
        if evt.kind == LbReceiverEventKind::VideoFrame as u32 {
            popped_ids.push(evt.frame_id);
            let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
        } else if evt.kind == LbReceiverEventKind::None as u32 && !popped_ids.is_empty() {
            break;
        }
    }

    let json = export_rx_json(rx_sess);
    eprintln!("[REPRO-A] popped_ids={popped_ids:?}\njson={json}");

    // On 0f8bfc6d, frame #1 (IDR) was silently evicted from the front!
    // After fix, frame #1 (IDR) MUST be preserved in the queue.
    assert!(
        popped_ids.contains(&1),
        "Repro A: IDR frame 1 was evicted! popped_ids={popped_ids:?}"
    );
    assert!(
        json.contains("\"ffi_queue\""),
        "Repro A: FFI queue telemetry missing from JSON: {json}"
    );
    assert!(
        json.contains("\"idr_requests_from_ffi_overflow\": 1"),
        "Repro A: expected ForceIdr feedback from FFI overflow: {json}"
    );

    assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}

#[test]
fn repro_b_timing_samples_lost_after_session_close_on_shutdown() {
    let (rx_node, host_node, rx_sess, host_sess) = setup_loopback_pair(LbNodeTransportKind::TcpTls);

    let idr_payload = [0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29];
    let p_payload = [0x00u8, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x01, 0x02];

    for fid in 1u32..=6u32 {
        let is_idr = fid == 1;
        let payload = if is_idr { &idr_payload } else { &p_payload };
        let meta = LbEncodedFrameMeta {
            abi: LbAbiHeader::new::<LbEncodedFrameMeta>(),
            session_id: 1,
            capture_ts_us: u64::from(fid) * 16_667,
            encode_done_ts_us: u64::from(fid) * 16_667 + 400,
            submit_qpc_ticks: u64::from(fid) * 100,
            codec: LbEncodedCodec::H264AnnexB as u32,
            flags: u32::from(is_idr),
            frame_id: fid,
            display_id: 0,
            gop_id: 1,
        };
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
    }

    // Close host BEFORE consumer polls the queued frames, causing receiver background loop to exit.
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
    std::thread::sleep(Duration::from_millis(150));

    let mut consumed = 0usize;
    loop {
        let mut evt = empty_media_event();
        assert_eq!(
            unsafe { lb_node_receiver_poll_event(rx_sess, 50, &raw mut evt) },
            LbStatus::Ok
        );
        if evt.kind == LbReceiverEventKind::VideoFrame as u32 {
            consumed += 1;
            let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
            assert_eq!(
                unsafe { lb_node_receiver_record_timing(rx_sess, 500, 200) },
                LbStatus::Ok
            );
        } else if evt.kind == LbReceiverEventKind::SessionClosed as u32
            || evt.kind == LbReceiverEventKind::None as u32
        {
            break;
        }
    }

    let json = export_rx_json(rx_sess);
    eprintln!("[REPRO-B] consumed={consumed}\njson={json}");
    assert_eq!(consumed, 6, "all 6 frames should be consumed");
    assert!(
        json.contains("\"decode\": { \"origin\": \"measured\", \"samples\": 6,"),
        "Repro B: decode samples dropped after SessionClose! json={json}"
    );
    assert!(
        json.contains("\"present\": { \"origin\": \"measured\", \"samples\": 6,"),
        "Repro B: present samples dropped after SessionClose! json={json}"
    );

    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}

#[test]
fn repro_c_telemetry_unavailable_is_null_and_incomplete_e2e_is_unavailable() {
    let mut tracker = LatencyPercentileTracker::new("quic-datagram");
    tracker.record_rx_transport_latencies(1_200, MeasurementOrigin::Measured, Some(4_500), 1);
    let summary = tracker.summary();
    let json = summary.to_sanitized_json();
    eprintln!("[REPRO-C] json={json}");

    assert!(
        json.contains("\"clock_sync_rtt_us\": null"),
        "Repro C: unavailable clock_sync_rtt_us must be null, got: {json}"
    );
    assert!(
        json.contains("\"capture\": { \"origin\": \"unavailable\", \"samples\": 0, \"p50\": null, \"p95\": null, \"p99\": null }"),
        "Repro C: unavailable capture percentiles must be null, got: {json}"
    );
    assert!(
        json.contains("\"end_to_end\": { \"origin\": \"unavailable\", \"samples\": 0, \"p50\": null, \"p95\": null, \"p99\": null }"),
        "Repro C: incomplete end_to_end must remain unavailable/null, got: {json}"
    );
}

#[test]
fn ffi_queue_metrics_measured_zero_present_and_clock_alignment() {
    let (rx_node, host_node, rx_sess, host_sess) = setup_loopback_pair(LbNodeTransportKind::TcpTls);

    let idr_payload = [0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29];
    for fid in 1u32..=3u32 {
        let meta = LbEncodedFrameMeta {
            abi: LbAbiHeader::new::<LbEncodedFrameMeta>(),
            session_id: 1,
            capture_ts_us: u64::from(fid) * 16_667,
            encode_done_ts_us: u64::from(fid) * 16_667 + 350,
            submit_qpc_ticks: u64::from(fid) * 100,
            codec: LbEncodedCodec::H264AnnexB as u32,
            flags: u32::from(fid == 1),
            frame_id: fid,
            display_id: 0,
            gop_id: 1,
        };
        assert_eq!(
            unsafe {
                lb_node_host_submit_h264(
                    host_sess,
                    &raw const meta,
                    idr_payload.as_ptr(),
                    idr_payload.len(),
                )
            },
            LbStatus::Ok
        );
    }

    let mut consumed = 0usize;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && consumed < 3 {
        let mut evt = empty_media_event();
        assert_eq!(
            unsafe { lb_node_receiver_poll_event(rx_sess, 50, &raw mut evt) },
            LbStatus::Ok
        );
        if evt.kind == LbReceiverEventKind::VideoFrame as u32 {
            consumed += 1;
            let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
            // Record a genuine measured 0 us present (distinct from unavailable!).
            assert_eq!(
                unsafe { lb_node_receiver_record_frame_timing(rx_sess, 300, 0, 1) },
                LbStatus::Ok
            );
        }
    }
    assert_eq!(consumed, 3);

    let mut qm = LbReceiverQueueMetrics {
        abi: LbAbiHeader::new::<LbReceiverQueueMetrics>(),
        queue_capacity: 0,
        events_produced: 0,
        video_frames_produced: 0,
        events_consumed: 0,
        video_frames_consumed: 0,
        events_dropped_overflow: 0,
        events_dropped_gop_recovery: 0,
        events_pending_current: 0,
        video_frames_pending_current: 0,
        events_pending_at_shutdown: 0,
        video_frames_pending_at_shutdown: 0,
        queue_high_water_mark: 0,
        idr_requests_from_ffi_overflow: 0,
        clock_sync_available: 0,
        e2e_available: 0,
        reserved0: [0; 6],
    };
    assert_eq!(
        unsafe { lb_node_receiver_get_queue_metrics(rx_sess, &raw mut qm) },
        LbStatus::Ok
    );
    assert_eq!(qm.queue_capacity, LB_MAX_RX_BUFFERED_EVENTS as u64);
    assert_eq!(qm.video_frames_produced, 3);
    assert_eq!(qm.video_frames_consumed, 3);
    assert_eq!(qm.events_dropped_overflow, 0);
    assert_eq!(qm.e2e_available, 0);

    let json = export_rx_json(rx_sess);
    assert!(
        json.contains("\"present\": { \"origin\": \"measured\", \"samples\": 3, \"p50\": 0, \"p95\": 0, \"p99\": 0 }"),
        "measured 0 us present must be preserved: {json}"
    );
    assert!(
        json.contains("\"end_to_end\": { \"origin\": \"unavailable\", \"samples\": 0, \"p50\": null, \"p95\": null, \"p99\": null }"),
        "incomplete end_to_end must remain unavailable/null: {json}"
    );

    assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}

#[test]
fn ffi_queue_evicts_superseded_gop_before_newer_keyframe_when_full() {
    let (rx_node, host_node, rx_sess, host_sess) = setup_loopback_pair(LbNodeTransportKind::TcpTls);

    let idr_payload = [0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29];
    let p_payload = [0x00u8, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x01, 0x02];

    // Send GOP1 (I1, P2, P3) followed by GOP2 (I4, P5..P9) without polling so queue overflows on P9.
    for fid in 1u32..=9u32 {
        let is_idr = fid == 1 || fid == 4;
        let gop_id = if fid < 4 { 1 } else { 2 };
        let payload = if is_idr { &idr_payload } else { &p_payload };
        let meta = LbEncodedFrameMeta {
            abi: LbAbiHeader::new::<LbEncodedFrameMeta>(),
            session_id: 1,
            capture_ts_us: u64::from(fid) * 16_667,
            encode_done_ts_us: u64::from(fid) * 16_667 + 350,
            submit_qpc_ticks: u64::from(fid) * 100,
            codec: LbEncodedCodec::H264AnnexB as u32,
            flags: u32::from(is_idr),
            frame_id: fid,
            display_id: 0,
            gop_id,
        };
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
    }

    std::thread::sleep(Duration::from_millis(200));
    let mut popped_ids = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let mut evt = empty_media_event();
        assert_eq!(
            unsafe { lb_node_receiver_poll_event(rx_sess, 25, &raw mut evt) },
            LbStatus::Ok
        );
        if evt.kind == LbReceiverEventKind::VideoFrame as u32 {
            popped_ids.push(evt.frame_id);
            let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
        } else if evt.kind == LbReceiverEventKind::None as u32 && !popped_ids.is_empty() {
            break;
        }
    }

    // GOP1 (1, 2, 3) was cleanly evicted before I4, preserving complete GOP2 (4..9).
    assert_eq!(popped_ids, vec![4, 5, 6, 7, 8, 9]);

    assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}

#[test]
fn ffi_queue_60fps_burst_pressure_gop_drop_and_idr_recovery() {
    let (rx_node, host_node, rx_sess, host_sess) = setup_loopback_pair(LbNodeTransportKind::TcpTls);

    let idr_payload = [0x00u8, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x29];
    let p_payload = [0x00u8, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x01, 0x02];

    let submit_gop = |gop_id: u16, start_fid: u32, count: u32| {
        for offset in 0..count {
            let fid = start_fid + offset;
            let is_idr = offset == 0;
            let payload = if is_idr { &idr_payload } else { &p_payload };
            let meta = LbEncodedFrameMeta {
                abi: LbAbiHeader::new::<LbEncodedFrameMeta>(),
                session_id: 1,
                capture_ts_us: u64::from(fid) * 16_667,
                encode_done_ts_us: u64::from(fid) * 16_667 + 350,
                submit_qpc_ticks: u64::from(fid) * 100,
                codec: LbEncodedCodec::H264AnnexB as u32,
                flags: u32::from(is_idr),
                frame_id: fid,
                display_id: 0,
                gop_id,
            };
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
        }
    };

    // Burst 1 & 2 at nominal 60 FPS timestamps (30 frames each) while consumer is stalled.
    submit_gop(1, 1, 30);
    submit_gop(2, 31, 30);
    std::thread::sleep(Duration::from_millis(250));

    let mut seen_idr_for_gop = [false; 4];
    let mut popped = Vec::new();
    let drain_burst = |popped: &mut Vec<(u16, u32, bool)>, seen_idr: &mut [bool; 4]| {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let mut evt = empty_media_event();
            assert_eq!(
                unsafe { lb_node_receiver_poll_event(rx_sess, 25, &raw mut evt) },
                LbStatus::Ok
            );
            if evt.kind == LbReceiverEventKind::VideoFrame as u32 {
                let is_key = (evt.video_flags & 0x01) != 0;
                if is_key && usize::from(evt.gop_id) < seen_idr.len() {
                    seen_idr[usize::from(evt.gop_id)] = true;
                }
                assert!(
                    is_key || seen_idr[usize::from(evt.gop_id)],
                    "orphaned P-frame frame_id={} gop_id={} popped without prior IDR",
                    evt.frame_id,
                    evt.gop_id
                );
                popped.push((evt.gop_id, evt.frame_id, is_key));
                let _ = unsafe { lb_core_release_buffer(&raw mut evt.payload) };
            } else if evt.kind == LbReceiverEventKind::None as u32 {
                break;
            }
        }
    };
    drain_burst(&mut popped, &mut seen_idr_for_gop);

    // Recovery GOP 3 (within 8-slot queue capacity) must recover cleanly and deliver all 6 frames.
    submit_gop(3, 61, 6);
    std::thread::sleep(Duration::from_millis(120));
    drain_burst(&mut popped, &mut seen_idr_for_gop);

    let gop3_frames: Vec<u32> = popped
        .iter()
        .filter(|(g, _, _)| *g == 3)
        .map(|(_, f, _)| *f)
        .collect();
    assert_eq!(gop3_frames, vec![61, 62, 63, 64, 65, 66]);

    let mut qm = LbReceiverQueueMetrics {
        abi: LbAbiHeader::new::<LbReceiverQueueMetrics>(),
        queue_capacity: 0,
        events_produced: 0,
        video_frames_produced: 0,
        events_consumed: 0,
        video_frames_consumed: 0,
        events_dropped_overflow: 0,
        events_dropped_gop_recovery: 0,
        events_pending_current: 0,
        video_frames_pending_current: 0,
        events_pending_at_shutdown: 0,
        video_frames_pending_at_shutdown: 0,
        queue_high_water_mark: 0,
        idr_requests_from_ffi_overflow: 0,
        clock_sync_available: 0,
        e2e_available: 0,
        reserved0: [0; 6],
    };
    assert_eq!(
        unsafe { lb_node_receiver_get_queue_metrics(rx_sess, &raw mut qm) },
        LbStatus::Ok
    );
    assert_eq!(qm.queue_capacity, LB_MAX_RX_BUFFERED_EVENTS as u64);
    assert_eq!(qm.queue_high_water_mark, LB_MAX_RX_BUFFERED_EVENTS as u64);
    assert!(qm.events_dropped_overflow > 0);
    assert!(qm.idr_requests_from_ffi_overflow >= 1);

    assert_eq!(unsafe { lb_node_host_close(host_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_receiver_stop(rx_sess) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(host_node) }, LbStatus::Ok);
    assert_eq!(unsafe { lb_node_destroy(rx_node) }, LbStatus::Ok);
}
