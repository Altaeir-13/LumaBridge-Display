# SPDX-License-Identifier: Apache-2.0
# Integrated M2 Linux Receiver Diagnostic & Firewalld Harness (Fish shell)
# - Prepares route/ARP/UTC/port/Firewalld checks BEFORE starting the receiver (0s of 90s PIN window consumed).
# - Installs temporary runtime-only Firewalld rich rules for <peer-ip>/32 on pair_port & op_port (never --permanent).
# - Verifies rules via firewall-cmd --list-rich-rules before launching lumabridge-linux-receiver.
# - Sets LUMABRIDGE_DIAG_LOG_PATH so [LB-FFI][STATE]/[DIAG] are recorded without ever logging PINs or secrets.
# - Automatically removes the two temporary Firewalld rules on exit and summarizes correlated diagnostics.

set -l peer_ip ""
set -l bind_ip ""
set -l pair_port 42421
set -l transport "quic-datagram"
set -l zone "public"
set -l receiver_bin "./build-rx-release/lumabridge-linux-receiver"
set -l out_dir ""
set -l dry_run 0

set -l i 1
set -l argc (count $argv)
while test $i -le $argc
    switch $argv[$i]
        case --peer-ip
            set i (math $i + 1)
            set peer_ip $argv[$i]
        case --bind-ip
            set i (math $i + 1)
            set bind_ip $argv[$i]
        case --pair-port
            set i (math $i + 1)
            set pair_port $argv[$i]
        case --transport
            set i (math $i + 1)
            set transport $argv[$i]
        case --zone
            set i (math $i + 1)
            set zone $argv[$i]
        case --receiver-bin
            set i (math $i + 1)
            set receiver_bin $argv[$i]
        case --out-dir
            set i (math $i + 1)
            set out_dir $argv[$i]
        case --dry-run
            set dry_run 1
        case -h --help
            echo "Usage: fish scripts/m2/Invoke-M2LinuxReceiverHarness.fish --peer-ip <WIN_IP> [--bind-ip <RX_IP>] [--pair-port 42421] [--transport quic-datagram|quic-stream|tcp-tls] [--zone public] [--receiver-bin <path>] [--out-dir <dir>] [--dry-run]"
            exit 0
        case '*'
            echo "[M2-RX-HARNESS] Unknown argument: $argv[$i]" >&2
            exit 2
    end
    set i (math $i + 1)
end

if test -z "$peer_ip"
    echo "[M2-RX-HARNESS] --peer-ip is required (Windows host IPv4)." >&2
    exit 2
end

if test "$transport" != "quic-datagram" -a "$transport" != "quic-stream" -a "$transport" != "tcp-tls"
    echo "[M2-RX-HARNESS] Invalid --transport '$transport'." >&2
    exit 2
end

if test $pair_port -lt 1024 -o $pair_port -ge 65535
    echo "[M2-RX-HARNESS] --pair-port must be in 1024..65534 (op_port = pair_port + 1)." >&2
    exit 2
end

set -l op_port (math $pair_port + 1)
set -l fw_proto "udp"
if test "$transport" = "tcp-tls"
    set fw_proto "tcp"
end

if test -z "$bind_ip"
    set bind_ip (ip -4 route get "$peer_ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
end
if test -z "$bind_ip"
    echo "[M2-RX-HARNESS] Could not auto-detect --bind-ip for route to $peer_ip. Pass --bind-ip explicitly." >&2
    exit 1
end

if test $dry_run -eq 0 -a ! -x "$receiver_bin"
    echo "[M2-RX-HARNESS] Receiver binary not found or not executable: $receiver_bin" >&2
    exit 1
end

if test -z "$out_dir"
    set -l utc_tag (date -u +"%Y%m%dT%H%M%SZ")
    set out_dir "/tmp/lumabridge-m2-diag-$utc_tag"
end
mkdir -p "$out_dir"

set -l diag_log "$out_dir/rx-diag.log"
set -l rx_json "$out_dir/rx-report.json"
set -l preflight_txt "$out_dir/rx-preflight.txt"
set -l rule_pair "rule family=\"ipv4\" source address=\"$peer_ip/32\" port port=\"$pair_port\" protocol=\"$fw_proto\" accept"
set -l rule_op "rule family=\"ipv4\" source address=\"$peer_ip/32\" port port=\"$op_port\" protocol=\"$fw_proto\" accept"

echo "[M2-RX-HARNESS] Pre-flight UTC: "(date -u +"%Y-%m-%dT%H:%M:%SZ | Unix=%s")
echo "[M2-RX-HARNESS] Bind=$bind_ip PairPort=$pair_port OpPort=$op_port Proto=$fw_proto Transport=$transport Peer=$peer_ip/32 Zone=$zone"
echo "[M2-RX-HARNESS] OutDir=$out_dir"

begin
    echo "utc="(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "utc_unix="(date -u +%s)
    echo "kernel="(uname -r)
    echo "bind_ip=$bind_ip"
    echo "peer_ip=$peer_ip"
    echo "pair_port=$pair_port"
    echo "op_port=$op_port"
    echo "proto=$fw_proto"
    ip -4 route get "$peer_ip" 2>&1
    ip neigh show "$peer_ip" 2>&1
    firewall-cmd --state 2>&1
end > "$preflight_txt"

if ss -H -l -n 2>/dev/null | grep -Eq "(:$pair_port|:$op_port)\b"
    echo "[M2-RX-HARNESS] Port $pair_port or $op_port is already in use on this host." >&2
    exit 1
end

if test $dry_run -eq 1
    echo "[M2-RX-HARNESS] DRY-RUN validated preflight without modifying Firewalld or launching receiver."
    cat "$preflight_txt"
    exit 0
end

set -l added_rules 0
function __lb_cleanup_fw --no-scope-shadowing
    if test $added_rules -eq 1
        echo "[M2-RX-HARNESS] Removing temporary Firewalld rules for $peer_ip/32 ($pair_port, $op_port/$fw_proto)..."
        sudo firewall-cmd --zone="$zone" --remove-rich-rule="$rule_pair" >/dev/null 2>&1
        sudo firewall-cmd --zone="$zone" --remove-rich-rule="$rule_op" >/dev/null 2>&1
        set -l rem (sudo firewall-cmd --zone="$zone" --list-rich-rules 2>/dev/null | grep -E "port=\"($pair_port|$op_port)\"")
        if test -n "$rem"
            echo "[M2-RX-HARNESS] WARNING: Residual rules still present: $rem" >&2
        else
            echo "[M2-RX-HARNESS] Temporary Firewalld rules verified removed."
        end
    end
end

trap '__lb_cleanup_fw; exit 130' INT TERM

echo "[M2-RX-HARNESS] Installing temporary runtime Firewalld rules (not permanent)..."
sudo firewall-cmd --zone="$zone" --add-rich-rule="$rule_pair"
or exit 1
sudo firewall-cmd --zone="$zone" --add-rich-rule="$rule_op"
or begin
    sudo firewall-cmd --zone="$zone" --remove-rich-rule="$rule_pair" >/dev/null 2>&1
    exit 1
end
set added_rules 1

set -l active_rules (sudo firewall-cmd --zone="$zone" --list-rich-rules)
if not string match -q "*port=\"$pair_port\"*" -- "$active_rules"
    echo "[M2-RX-HARNESS] Firewalld rule confirmation failed for pair_port=$pair_port." >&2
    __lb_cleanup_fw
    exit 1
end
if not string match -q "*port=\"$op_port\"*" -- "$active_rules"
    echo "[M2-RX-HARNESS] Firewalld rule confirmation failed for op_port=$op_port." >&2
    __lb_cleanup_fw
    exit 1
end
echo "[M2-RX-HARNESS] Firewalld rules confirmed active for $peer_ip/32 on $pair_port/$fw_proto and $op_port/$fw_proto."

echo "[M2-RX-HARNESS] Launching receiver (90s PIN window starts now; PIN stays on TTY only)..."
env LUMABRIDGE_DIAG_LOG_PATH="$diag_log" "$receiver_bin" \
    --transport "$transport" \
    --bind "$bind_ip:$pair_port" \
    --windowed \
    --overlay \
    --json-report "$rx_json"
set -l rx_rc $status

__lb_cleanup_fw

echo "[M2-RX-HARNESS] Receiver ExitCode=$rx_rc"
if test -f "$diag_log"
    echo "=== [LB-FFI] Correlated Receiver Diagnostics ==="
    cat "$diag_log"
end
exit $rx_rc
