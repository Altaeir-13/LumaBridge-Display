// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

use lumabridge_security::certificate::generate_self_signed_device_cert;
use lumabridge_security::error::SecurityError;
use lumabridge_security::identity::IdentityKeyPair;
use lumabridge_security::secret::CheckedOsCryptoRng;
use lumabridge_security::tls::{TlsPeerTrustPolicy, LUMABRIDGE_PAIR_ALPN_V1};
use lumabridge_security::trust_store::InMemoryTrustStore;
use lumabridge_transport::config::{TransportConfig, TransportKind};
use lumabridge_transport::connection::{connect_client_link_with_clock, TransportServer};
use lumabridge_transport::error::TransportError;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
}

async fn run_stale_timestamp_mechanism_check(kind: TransportKind) {
    let t_now = now_unix();
    let t_server_start = t_now.saturating_sub(10);

    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let srv_kp = IdentityKeyPair::generate(&mut rng).expect("srv keygen");
    let srv_cert = generate_self_signed_device_cert(&srv_kp, t_server_start, t_server_start + 3600)
        .expect("srv cert");
    let srv_store = Arc::new(InMemoryTrustStore::new());
    let cfg = TransportConfig {
        kind,
        ..TransportConfig::default()
    };

    let srv = TransportServer::bind(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &srv_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: srv_store,
        },
        cfg.clone(),
    )
    .await
    .expect("bind server");
    let addr = srv.local_addr().expect("local addr");
    let srv_device_id = srv_kp.device_id();

    let srv_task = tokio::spawn(async move {
        let res = srv
            .accept_link(LUMABRIDGE_PAIR_ALPN_V1, t_server_start)
            .await;
        srv.close();
        res
    });

    let t_client_gen = t_now;
    let cli_kp = IdentityKeyPair::generate(&mut rng).expect("cli keygen");
    let cli_cert = generate_self_signed_device_cert(&cli_kp, t_client_gen, t_client_gen + 3600)
        .expect("cli cert");
    let cli_store = Arc::new(InMemoryTrustStore::new());

    let cli_res = connect_client_link_with_clock(
        kind,
        addr,
        &cli_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: cli_store,
        },
        srv_device_id,
        LUMABRIDGE_PAIR_ALPN_V1,
        || t_client_gen,
        &cfg,
    )
    .await;
    assert!(
        cli_res.is_ok(),
        "client connect failed: {:?}",
        cli_res.err()
    );

    let srv_res = srv_task.await.expect("server task join");
    assert!(
        matches!(
            srv_res,
            Err(TransportError::Security(SecurityError::CertificateExpired))
        ),
        "expected CertificateExpired when eager stale timestamp is passed ({kind:?}), got {:?}",
        srv_res.err()
    );
}

async fn run_post_wait_injectable_clock_fix_check(kind: TransportKind) {
    let t_now = now_unix();
    let t_server_start = t_now.saturating_sub(10);
    let clock = Arc::new(AtomicU64::new(t_server_start));

    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let srv_kp = IdentityKeyPair::generate(&mut rng).expect("srv keygen");
    let srv_cert = generate_self_signed_device_cert(&srv_kp, t_server_start, t_server_start + 3600)
        .expect("srv cert");
    let srv_store = Arc::new(InMemoryTrustStore::new());
    let cfg = TransportConfig {
        kind,
        ..TransportConfig::default()
    };

    let srv = TransportServer::bind(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &srv_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: srv_store,
        },
        cfg.clone(),
    )
    .await
    .expect("bind server");
    let addr = srv.local_addr().expect("local addr");
    let srv_device_id = srv_kp.device_id();

    let srv_clock = Arc::clone(&clock);
    let srv_task = tokio::spawn(async move {
        let res = srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, || srv_clock.load(Ordering::SeqCst))
            .await;
        srv.close();
        res
    });

    // Advance clock AFTER server started awaiting, then generate client cert at t_client_gen.
    let t_client_gen = t_now;
    clock.store(t_client_gen, Ordering::SeqCst);

    let cli_kp = IdentityKeyPair::generate(&mut rng).expect("cli keygen");
    let cli_cert = generate_self_signed_device_cert(&cli_kp, t_client_gen, t_client_gen + 3600)
        .expect("cli cert");
    let cli_store = Arc::new(InMemoryTrustStore::new());

    let cli_res = connect_client_link_with_clock(
        kind,
        addr,
        &cli_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: cli_store,
        },
        srv_device_id,
        LUMABRIDGE_PAIR_ALPN_V1,
        || clock.load(Ordering::SeqCst),
        &cfg,
    )
    .await;
    assert!(
        cli_res.is_ok(),
        "client connect failed: {:?}",
        cli_res.err()
    );

    let srv_res = srv_task.await.expect("server task join");
    assert!(
        srv_res.is_ok(),
        "post-wait clock evaluation must succeed ({kind:?}): {:?}",
        srv_res.err()
    );
}

async fn run_real_wall_clock_delayed_client_check(kind: TransportKind) {
    let t_server_start = now_unix();
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let srv_kp = IdentityKeyPair::generate(&mut rng).expect("srv keygen");
    let srv_cert = generate_self_signed_device_cert(&srv_kp, t_server_start, t_server_start + 3600)
        .expect("srv cert");
    let srv_store = Arc::new(InMemoryTrustStore::new());
    let cfg = TransportConfig {
        kind,
        ..TransportConfig::default()
    };

    let srv = TransportServer::bind(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &srv_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: srv_store,
        },
        cfg.clone(),
    )
    .await
    .expect("bind server");
    let addr = srv.local_addr().expect("local addr");
    let srv_device_id = srv_kp.device_id();

    let srv_task = tokio::spawn(async move {
        let res = srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await;
        srv.close();
        res
    });

    // Wait > 1s so real wall-clock Unix seconds advance strictly past t_server_start.
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let t_client_gen = now_unix();
    assert!(t_client_gen > t_server_start);

    let cli_kp = IdentityKeyPair::generate(&mut rng).expect("cli keygen");
    let cli_cert = generate_self_signed_device_cert(&cli_kp, t_client_gen, t_client_gen + 3600)
        .expect("cli cert");
    let cli_store = Arc::new(InMemoryTrustStore::new());

    let cli_res = connect_client_link_with_clock(
        kind,
        addr,
        &cli_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: cli_store,
        },
        srv_device_id,
        LUMABRIDGE_PAIR_ALPN_V1,
        now_unix,
        &cfg,
    )
    .await;
    assert!(
        cli_res.is_ok(),
        "client connect failed: {:?}",
        cli_res.err()
    );

    let srv_res = srv_task.await.expect("server task join");
    assert!(
        srv_res.is_ok(),
        "real wall-clock post-wait accept failed ({kind:?}): {:?}",
        srv_res.err()
    );
}

async fn run_strict_temporal_enforcement_retained(kind: TransportKind) {
    let t_now = now_unix();
    let mut rng = CheckedOsCryptoRng::preflight().expect("rng");
    let srv_kp = IdentityKeyPair::generate(&mut rng).expect("srv keygen");
    let srv_cert =
        generate_self_signed_device_cert(&srv_kp, t_now, t_now + 3600).expect("srv cert");
    let srv_store = Arc::new(InMemoryTrustStore::new());
    let cfg = TransportConfig {
        kind,
        ..TransportConfig::default()
    };

    let srv = TransportServer::bind(
        kind,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        &srv_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: srv_store,
        },
        cfg.clone(),
    )
    .await
    .expect("bind server");
    let addr = srv.local_addr().expect("local addr");
    let srv_device_id = srv_kp.device_id();

    let srv_task = tokio::spawn(async move {
        let r1 = srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await;
        let r2 = srv
            .accept_link_with_clock(LUMABRIDGE_PAIR_ALPN_V1, now_unix)
            .await;
        srv.close();
        (r1, r2)
    });

    // 1. Truly expired certificate (`not_after < t_now`) MUST still fail on server validation.
    let exp_kp = IdentityKeyPair::generate(&mut rng).expect("exp keygen");
    let exp_cert = generate_self_signed_device_cert(
        &exp_kp,
        t_now.saturating_sub(7200),
        t_now.saturating_sub(60),
    )
    .expect("exp cert");
    let _exp_res = connect_client_link_with_clock(
        kind,
        addr,
        &exp_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: Arc::new(InMemoryTrustStore::new()),
        },
        srv_device_id,
        LUMABRIDGE_PAIR_ALPN_V1,
        now_unix,
        &cfg,
    )
    .await;

    // 2. Future certificate (`not_before > t_now + 60`) MUST still fail on server validation.
    let fut_kp = IdentityKeyPair::generate(&mut rng).expect("fut keygen");
    let fut_cert =
        generate_self_signed_device_cert(&fut_kp, t_now + 120, t_now + 3720).expect("fut cert");
    let _fut_res = connect_client_link_with_clock(
        kind,
        addr,
        &fut_cert,
        TlsPeerTrustPolicy::Pairing {
            trust_store: Arc::new(InMemoryTrustStore::new()),
        },
        srv_device_id,
        LUMABRIDGE_PAIR_ALPN_V1,
        now_unix,
        &cfg,
    )
    .await;

    let (r1, r2) = srv_task.await.expect("srv task join");
    assert!(
        matches!(
            r1,
            Err(TransportError::Security(SecurityError::CertificateExpired))
        ),
        "expired client cert must fail with CertificateExpired ({kind:?}), got {:?}",
        r1.err()
    );
    assert!(
        matches!(
            r2,
            Err(TransportError::Security(SecurityError::CertificateExpired))
        ),
        "future client cert must fail with CertificateExpired ({kind:?}), got {:?}",
        r2.err()
    );
}

#[tokio::test]
async fn quic_stale_timestamp_fails_and_post_wait_clock_passes() {
    run_stale_timestamp_mechanism_check(TransportKind::QuicDatagram).await;
    run_post_wait_injectable_clock_fix_check(TransportKind::QuicDatagram).await;
}

#[tokio::test]
async fn tcp_tls_stale_timestamp_fails_and_post_wait_clock_passes() {
    run_stale_timestamp_mechanism_check(TransportKind::TcpTls).await;
    run_post_wait_injectable_clock_fix_check(TransportKind::TcpTls).await;
}

#[tokio::test]
async fn quic_and_tcp_tls_real_wall_clock_delayed_client_passes() {
    run_real_wall_clock_delayed_client_check(TransportKind::QuicDatagram).await;
    run_real_wall_clock_delayed_client_check(TransportKind::TcpTls).await;
}

#[tokio::test]
async fn quic_and_tcp_tls_strict_temporal_validation_remains_enforced() {
    run_strict_temporal_enforcement_retained(TransportKind::QuicDatagram).await;
    run_strict_temporal_enforcement_retained(TransportKind::TcpTls).await;
}
