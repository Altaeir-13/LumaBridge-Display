// Copyright 2026 LumaBridge Display Contributors
// SPDX-License-Identifier: Apache-2.0

//! Sanitized, structured connection/pairing failure diagnostics.
//!
//! Guarantees zero leakage of PINs, tokens, private keys, or peer-supplied
//! untrusted strings: every field is a fixed `&'static str`.

use crate::node::NodeError;
use lumabridge_security::error::SecurityError;
use lumabridge_transport::error::TransportError;

/// Execution phase in which a connection or pairing failure occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionFailurePhase {
    PairingAccept,
    Pairing,
    OperationalAccept,
    OperationalSession,
}

impl ConnectionFailurePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PairingAccept => "pairing_accept",
            Self::Pairing => "pairing",
            Self::OperationalAccept => "operational_accept",
            Self::OperationalSession => "operational_session",
        }
    }
}

/// High-level diagnostic category distinguishing each security/transport gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionFailureCategory {
    NetworkTimeout,
    NetworkUnreachableOrRefused,
    PinExpired,
    TlsTransportHandshake,
    CertificateValidity,
    SpkiPinning,
    Spake2,
    BilateralConsent,
    OperationalSession,
}

impl ConnectionFailureCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkTimeout => "network_timeout",
            Self::NetworkUnreachableOrRefused => "network_unreachable_or_refused",
            Self::PinExpired => "pin_expired",
            Self::TlsTransportHandshake => "tls_transport_handshake",
            Self::CertificateValidity => "certificate_validity",
            Self::SpkiPinning => "spki_pinning",
            Self::Spake2 => "spake2",
            Self::BilateralConsent => "bilateral_consent",
            Self::OperationalSession => "operational_session",
        }
    }
}

/// Sanitize a cross-host correlation identifier from operator/harness input.
///
/// Requires 3..=48 ASCII characters starting with `[A-Za-z]` and containing only
/// `[A-Za-z0-9_.-]`. Rejects bare numeric PIN-like strings, whitespace, and
/// delimiter/control characters.
#[must_use]
pub fn sanitize_correlation_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if !(3..=48).contains(&bytes.len()) || !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        Some(trimmed)
    } else {
        None
    }
}

/// Resolve the sanitized cross-host correlation ID from `LUMABRIDGE_CORRELATION_ID`,
/// returning `"none"` when unset or invalid.
#[must_use]
pub fn resolve_correlation_id() -> String {
    std::env::var("LUMABRIDGE_CORRELATION_ID")
        .ok()
        .and_then(|v| sanitize_correlation_id(&v).map(str::to_owned))
        .unwrap_or_else(|| String::from("none"))
}

/// Correlated metadata attached to lifecycle state transitions and failure diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticContext {
    pub attempt: u64,
    pub utc_unix: u64,
    pub elapsed_ms: u64,
    pub transport: &'static str,
    pub listeners: &'static str,
}

/// Sanitized diagnostic record suitable for structured stderr/log emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SanitizedConnectionDiagnostic {
    pub phase: ConnectionFailurePhase,
    pub category: ConnectionFailureCategory,
    pub code: &'static str,
    pub detail: &'static str,
}

impl SanitizedConnectionDiagnostic {
    #[must_use]
    pub fn format_log_line(&self, role: &'static str) -> String {
        format!(
            "[LB-FFI][DIAG] role={role} phase={} category={} code={} detail=\"{}\"",
            self.phase.as_str(),
            self.category.as_str(),
            self.code,
            self.detail
        )
    }

    #[must_use]
    pub fn format_correlated_log_line(&self, role: &'static str, ctx: DiagnosticContext) -> String {
        let corr = resolve_correlation_id();
        format!(
            "[LB-FFI][DIAG] role={role} corr={corr} attempt={} utc={} elapsed_ms={} transport={} listeners={} phase={} category={} code={} detail=\"{}\"",
            ctx.attempt,
            ctx.utc_unix,
            ctx.elapsed_ms,
            ctx.transport,
            ctx.listeners,
            self.phase.as_str(),
            self.category.as_str(),
            self.code,
            self.detail
        )
    }
}

/// Format a sanitized correlated lifecycle state event (`[LB-FFI][STATE]`).
#[must_use]
pub fn format_state_event(
    role: &'static str,
    ctx: DiagnosticContext,
    phase: ConnectionFailurePhase,
    event: &'static str,
) -> String {
    let corr = resolve_correlation_id();
    format!(
        "[LB-FFI][STATE] role={role} corr={corr} attempt={} utc={} elapsed_ms={} transport={} listeners={} phase={} event={event}",
        ctx.attempt,
        ctx.utc_unix,
        ctx.elapsed_ms,
        ctx.transport,
        ctx.listeners,
        phase.as_str()
    )
}

/// Emit a sanitized diagnostic or state line to `stderr` and optionally append to
/// `LUMABRIDGE_DIAG_LOG_PATH` without failing or panicking on I/O errors.
pub fn emit_sanitized_diag_line(line: &str) {
    eprintln!("{line}");
    let Ok(path) = std::env::var("LUMABRIDGE_DIAG_LOG_PATH") else {
        return;
    };
    if path.trim().is_empty() {
        return;
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write as _;
        let _ = writeln!(file, "{line}");
    }
}

/// Classify a [`NodeError`] and [`ConnectionFailurePhase`] into a sanitized diagnostic
/// without exposing secrets, PINs, tokens, or raw peer strings.
#[must_use]
pub fn classify_connection_error(
    phase: ConnectionFailurePhase,
    err: &NodeError,
) -> SanitizedConnectionDiagnostic {
    match err {
        NodeError::Security(sec) => classify_security_error(phase, sec),
        NodeError::Transport(tr) => classify_transport_error(phase, tr),
        NodeError::InvalidConfig(msg) => SanitizedConnectionDiagnostic {
            phase,
            category: match phase {
                ConnectionFailurePhase::OperationalAccept
                | ConnectionFailurePhase::OperationalSession => {
                    ConnectionFailureCategory::OperationalSession
                }
                ConnectionFailurePhase::PairingAccept | ConnectionFailurePhase::Pairing => {
                    ConnectionFailureCategory::TlsTransportHandshake
                }
            },
            code: "invalid_config",
            detail: msg,
        },
        NodeError::Protocol(msg) => SanitizedConnectionDiagnostic {
            phase,
            category: match phase {
                ConnectionFailurePhase::OperationalAccept
                | ConnectionFailurePhase::OperationalSession => {
                    ConnectionFailureCategory::OperationalSession
                }
                ConnectionFailurePhase::PairingAccept | ConnectionFailurePhase::Pairing => {
                    ConnectionFailureCategory::Spake2
                }
            },
            code: "protocol_error",
            detail: msg,
        },
    }
}

fn classify_security_error(
    phase: ConnectionFailurePhase,
    err: &SecurityError,
) -> SanitizedConnectionDiagnostic {
    let (category, code, detail) = classify_cert_or_pairing_spec(err)
        .unwrap_or_else(|| classify_session_or_tls_spec(phase, err));
    SanitizedConnectionDiagnostic {
        phase,
        category,
        code,
        detail,
    }
}

fn classify_cert_or_pairing_spec(
    err: &SecurityError,
) -> Option<(ConnectionFailureCategory, &'static str, &'static str)> {
    use ConnectionFailureCategory as Cat;
    Some(match err {
        SecurityError::CertificateExpired => (
            Cat::CertificateValidity,
            "cert_not_before_or_expired",
            "peer certificate not yet valid (not_before) or expired (not_after)",
        ),
        SecurityError::CertificateValidation(msg) => {
            (Cat::CertificateValidity, "cert_validation_failed", *msg)
        }
        SecurityError::InvalidTimestamp(msg) => {
            (Cat::CertificateValidity, "invalid_timestamp", *msg)
        }
        SecurityError::IdentityMismatch(msg) => (Cat::SpkiPinning, "spki_identity_mismatch", *msg),
        SecurityError::InvalidSpki(msg) => (Cat::SpkiPinning, "invalid_spki", *msg),
        SecurityError::UntrustedDevice => (
            Cat::SpkiPinning,
            "untrusted_device",
            "peer identity is not in trust store",
        ),
        SecurityError::RevokedDevice => (
            Cat::SpkiPinning,
            "revoked_device",
            "peer device trust has been revoked",
        ),
        SecurityError::RoleConfusion => (
            Cat::SpkiPinning,
            "role_confusion",
            "peer role does not match expected trust policy",
        ),
        SecurityError::InvalidSignature => (
            Cat::SpkiPinning,
            "invalid_signature",
            "cryptographic signature verification failed",
        ),
        SecurityError::Spake2Failed => (
            Cat::Spake2,
            "spake2_failed",
            "SPAKE2 key exchange or confirmation failed",
        ),
        SecurityError::PinAttemptsExhausted => (
            Cat::PinExpired,
            "pin_attempts_exhausted",
            "pairing PIN invalidated after 3 failed attempts",
        ),
        SecurityError::PairingWindowClosed => (
            Cat::PinExpired,
            "pairing_window_closed",
            "pairing window closed or 90s PIN TTL expired",
        ),
        SecurityError::PairingState(msg) => (Cat::Spake2, "pairing_state_error", *msg),
        SecurityError::InvalidPinFormat(msg) => (Cat::Spake2, "invalid_pin_format", *msg),
        SecurityError::QrPairingInvalid(msg) => (Cat::Spake2, "qr_pairing_invalid", *msg),
        SecurityError::QrTokenReusedOrUnknown => (
            Cat::Spake2,
            "qr_token_reused_or_unknown",
            "QR one-time pairing token unknown or already consumed",
        ),
        SecurityError::RateLimited { .. } => (
            Cat::Spake2,
            "auth_rate_limited",
            "pairing authentication attempts rate-limited",
        ),
        SecurityError::ApprovalRequired => (
            Cat::BilateralConsent,
            "bilateral_consent_denied_or_required",
            "explicit local or peer bilateral consent denied or missing",
        ),
        _ => return None,
    })
}

fn classify_session_or_tls_spec(
    phase: ConnectionFailurePhase,
    err: &SecurityError,
) -> (ConnectionFailureCategory, &'static str, &'static str) {
    use ConnectionFailureCategory as Cat;
    match err {
        SecurityError::AuthorizationDenied(msg) => {
            (Cat::OperationalSession, "authorization_denied", *msg)
        }
        SecurityError::SessionTokenInvalid(msg) => {
            (Cat::OperationalSession, "session_token_invalid", *msg)
        }
        SecurityError::SessionTokenReused => (
            Cat::OperationalSession,
            "session_token_reused",
            "resume token has already been consumed",
        ),
        SecurityError::ReplayDetected => (
            Cat::OperationalSession,
            "replay_detected",
            "replayed message or token rejected",
        ),
        SecurityError::TlsHandshakeFailed(msg) => {
            (Cat::TlsTransportHandshake, "tls_handshake_failed", *msg)
        }
        SecurityError::AlpnMismatch => (
            Cat::TlsTransportHandshake,
            "alpn_mismatch",
            "negotiated ALPN protocol mismatch",
        ),
        SecurityError::ChannelBindingMismatch => (
            Cat::TlsTransportHandshake,
            "channel_binding_mismatch",
            "TLS 1.3 channel binding mismatch or unavailable",
        ),
        SecurityError::TlsConfiguration(msg) => {
            (Cat::TlsTransportHandshake, "tls_config_error", *msg)
        }
        SecurityError::ProtocolViolation(msg) => {
            let cat = match phase {
                ConnectionFailurePhase::OperationalAccept
                | ConnectionFailurePhase::OperationalSession => Cat::OperationalSession,
                ConnectionFailurePhase::PairingAccept | ConnectionFailurePhase::Pairing => {
                    Cat::TlsTransportHandshake
                }
            };
            (cat, "security_protocol_violation", *msg)
        }
        _ => (
            Cat::TlsTransportHandshake,
            "security_internal_error",
            "local cryptographic or security state failure",
        ),
    }
}

fn classify_transport_error(
    phase: ConnectionFailurePhase,
    err: &TransportError,
) -> SanitizedConnectionDiagnostic {
    use ConnectionFailureCategory as Cat;
    if let TransportError::Security(sec) = err {
        return classify_security_error(phase, sec);
    }
    let op_or_tls = match phase {
        ConnectionFailurePhase::OperationalAccept | ConnectionFailurePhase::OperationalSession => {
            Cat::OperationalSession
        }
        ConnectionFailurePhase::PairingAccept | ConnectionFailurePhase::Pairing => {
            Cat::TlsTransportHandshake
        }
    };
    let (category, code, detail) = match err {
        TransportError::Security(_) => unreachable!(),
        TransportError::Revoked => (
            Cat::SpkiPinning,
            "revoked_device",
            "peer trust revoked; connection terminated",
        ),
        TransportError::HandshakeFailed(msg) => {
            let is_tls_or_transport = matches!(
                *msg,
                "QUIC handshake rejected"
                    | "QUIC server handshake rejected"
                    | "TCP TLS client handshake rejected"
                    | "TCP TLS server handshake rejected"
                    | "invalid QUIC connect parameters"
                    | "invalid QUIC client TLS config"
                    | "invalid QUIC server TLS config"
                    | "failed to accept QUIC incoming"
            );
            let cat = if is_tls_or_transport {
                Cat::TlsTransportHandshake
            } else if phase == ConnectionFailurePhase::OperationalSession {
                Cat::OperationalSession
            } else {
                Cat::TlsTransportHandshake
            };
            (cat, "transport_handshake_failed", *msg)
        }
        TransportError::Timeout(msg) => match *msg {
            "TCP connect timed out" => (Cat::NetworkTimeout, "tcp_connect_timeout", *msg),
            "QUIC handshake timed out" | "QUIC server handshake timed out" => {
                (Cat::NetworkTimeout, "quic_handshake_timeout", *msg)
            }
            "TCP TLS client handshake timed out" | "TCP TLS server handshake timed out" => (
                Cat::TlsTransportHandshake,
                "tcp_tls_handshake_timeout",
                *msg,
            ),
            _ => (Cat::NetworkTimeout, "transport_timeout", *msg),
        },
        TransportError::ConnectionClosed(msg) => {
            if *msg == "connection refused" {
                (
                    Cat::NetworkUnreachableOrRefused,
                    "connection_refused_rst",
                    *msg,
                )
            } else {
                let cat = if phase == ConnectionFailurePhase::OperationalSession {
                    Cat::OperationalSession
                } else {
                    Cat::TlsTransportHandshake
                };
                (cat, "connection_closed", *msg)
            }
        }
        TransportError::RemoteErrorNotice { .. } => (
            Cat::OperationalSession,
            "remote_error_notice",
            "remote peer reported protocol error notice",
        ),
        TransportError::Io(msg) => (Cat::NetworkUnreachableOrRefused, "transport_io_error", *msg),
        TransportError::InvalidConfig(msg)
        | TransportError::QueueFull(msg)
        | TransportError::LimitExceeded(msg)
        | TransportError::Discovery(msg) => (Cat::TlsTransportHandshake, "transport_error", *msg),
        TransportError::LimitConfig(_)
        | TransportError::ProtocolFrame(_)
        | TransportError::ProtocolCbor(_)
        | TransportError::ProtocolValidation(_)
        | TransportError::Fragmentation(_) => (
            op_or_tls,
            "transport_protocol_error",
            "transport framing or protocol validation failed",
        ),
    };
    SanitizedConnectionDiagnostic {
        phase,
        category,
        code,
        detail,
    }
}
