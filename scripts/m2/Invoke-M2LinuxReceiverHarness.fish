# SPDX-License-Identifier: Apache-2.0
# Integrated M2 Linux Receiver Diagnostic & Firewalld Harness (Fish shell)
# - Prepares route/ARP/UTC/port/TTY/artifact-SHA-256/Firewalld checks BEFORE starting the receiver (0s of 90s PIN window consumed).
# - Verifies optional expected SHA-256 hashes for lumabridge-linux-receiver and liblumabridge_ffi.so before mutating Firewalld.
# - Auto-detects effective Firewalld zone of egress interface and rejects zone mismatches.
# - Installs temporary runtime-only Firewalld rich rules for <peer-ip>/32 on pair_port & op_port with --timeout (never --permanent).
# - Tracks per-rule ownership and uses tri-state query checking (present / confirmed-absent / query-error) so query errors are
#   never misclassified as rule absence or verified removal; automatic --timeout acts as residual protection.
# - Sets LUMABRIDGE_CORRELATION_ID and LUMABRIDGE_DIAG_LOG_PATH so [LB-FFI][STATE]/[DIAG] are recorded without PINs/secrets.

set -l peer_ip ""
set -l bind_ip ""
set -l pair_port 42421
set -l transport "quic-datagram"
set -l zone ""
set -l fw_timeout 300
set -l corr_id ""
set -l receiver_bin "./build-rx-release/lumabridge-linux-receiver"
set -l ffi_lib ""
set -l expected_rx_sha ""
set -l expected_ffi_sha ""
set -l expected_commit ""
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
        case --fw-timeout
            set i (math $i + 1)
            set fw_timeout $argv[$i]
        case --correlation-id
            set i (math $i + 1)
            set corr_id $argv[$i]
        case --receiver-bin
            set i (math $i + 1)
            set receiver_bin $argv[$i]
        case --ffi-lib
            set i (math $i + 1)
            set ffi_lib $argv[$i]
        case --expected-receiver-sha256
            set i (math $i + 1)
            set expected_rx_sha $argv[$i]
        case --expected-ffi-sha256
            set i (math $i + 1)
            set expected_ffi_sha $argv[$i]
        case --expected-commit-sha
            set i (math $i + 1)
            set expected_commit $argv[$i]
        case --out-dir
            set i (math $i + 1)
            set out_dir $argv[$i]
        case --dry-run
            set dry_run 1
        case -h --help
            echo "Usage: fish scripts/m2/Invoke-M2LinuxReceiverHarness.fish --peer-ip <WIN_IP> [--bind-ip <RX_IP>] [--pair-port 42421] [--transport quic-datagram|quic-stream|tcp-tls] [--zone <fw_zone>] [--fw-timeout 300] [--correlation-id <id>] [--receiver-bin <path>] [--ffi-lib <path>] [--expected-receiver-sha256 <64hex>] [--expected-ffi-sha256 <64hex>] [--expected-commit-sha <40hex>] [--out-dir <dir>] [--dry-run]"
            exit 0
        case '*'
            echo "[M2-RX-HARNESS] Unknown argument: $argv[$i]" >&2
            exit 2
    end
    set i (math $i + 1)
end

if test -z "$peer_ip"
    echo "[M2-RX-HARNESS] --peer-ip is required (single Windows host IPv4, no CIDR)." >&2
    exit 2
end

if not string match -rq '^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$' -- "$peer_ip"
    echo "[M2-RX-HARNESS] Invalid --peer-ip '$peer_ip': expected single IPv4 address without CIDR." >&2
    exit 2
end

if test "$transport" != "quic-datagram" -a "$transport" != "quic-stream" -a "$transport" != "tcp-tls"
    echo "[M2-RX-HARNESS] Invalid --transport '$transport'." >&2
    exit 2
end

if not string match -rq '^[0-9]+$' -- "$pair_port"; or test $pair_port -lt 1024 -o $pair_port -ge 65535
    echo "[M2-RX-HARNESS] --pair-port must be in 1024..65534 (op_port = pair_port + 1)." >&2
    exit 2
end

if not string match -rq '^[0-9]+$' -- "$fw_timeout"; or test $fw_timeout -lt 60 -o $fw_timeout -gt 1800
    echo "[M2-RX-HARNESS] --fw-timeout must be in 60..1800 seconds." >&2
    exit 2
end

if test -n "$expected_rx_sha"; and not string match -rq '^[0-9a-fA-F]{64}$' -- "$expected_rx_sha"
    echo "[M2-RX-HARNESS] --expected-receiver-sha256 must be 64 hex chars." >&2
    exit 2
end

if test -n "$expected_ffi_sha"; and not string match -rq '^[0-9a-fA-F]{64}$' -- "$expected_ffi_sha"
    echo "[M2-RX-HARNESS] --expected-ffi-sha256 must be 64 hex chars." >&2
    exit 2
end

if test -n "$expected_commit"; and not string match -rq '^[0-9a-fA-F]{40}$' -- "$expected_commit"
    echo "[M2-RX-HARNESS] --expected-commit-sha must be 40 hex chars." >&2
    exit 2
end

if test -z "$corr_id"
    set -l utc_compact (date -u +"%Y%m%dT%H%M%SZ")
    set -l rand_hex (od -An -tx1 -N4 /dev/urandom 2>/dev/null | tr -d ' \n')
    if test -z "$rand_hex"
        set rand_hex (printf "%08x" (random))
    end
    set corr_id "m2-$utc_compact-$rand_hex"
end

if not string match -rq '^[A-Za-z][A-Za-z0-9_.-]{2,47}$' -- "$corr_id"
    echo "[M2-RX-HARNESS] Invalid --correlation-id '$corr_id'." >&2
    exit 2
end

if test $dry_run -eq 0 -a ! -t 0
    echo "[M2-RX-HARNESS] Interactive TTY stdin is required for bilateral consent prompt ([y/N])." >&2
    exit 2
end

set -l op_port (math $pair_port + 1)
set -l fw_proto "udp"
set -l ss_flag "-u"
if test "$transport" = "tcp-tls"
    set fw_proto "tcp"
    set ss_flag "-t"
end

set -l route_out (ip -4 route get "$peer_ip" 2>/dev/null)
set -l iface (printf '%s\n' "$route_out" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
if test -z "$bind_ip"
    set bind_ip (printf '%s\n' "$route_out" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
end
if test -z "$bind_ip" -o -z "$iface"
    echo "[M2-RX-HARNESS] Could not resolve egress interface/bind-ip for route to $peer_ip." >&2
    exit 1
end

if test $dry_run -eq 0 -a ! -x "$receiver_bin"
    echo "[M2-RX-HARNESS] Receiver binary not found or not executable: $receiver_bin" >&2
    exit 1
end

# F16: Resolve and validate artifact SHA-256 hashes BEFORE mutating Firewalld
set -l rx_sha256 ""
set -l ffi_sha256 ""
set -l artifact_verified "false"
if test -x "$receiver_bin"
    set rx_sha256 (sha256sum "$receiver_bin" 2>/dev/null | awk '{print tolower($1)}')
    if test -z "$rx_sha256"
        echo "[M2-RX-HARNESS] Failed computing SHA-256 for receiver binary '$receiver_bin'." >&2
        exit 1
    end
    if test -z "$ffi_lib"; and command -q ldd
        set ffi_lib (ldd "$receiver_bin" 2>/dev/null | awk '/liblumabridge_ffi\.so/ {for(i=1;i<=NF;i++) if($i ~ /^\//){print $i; exit}}')
    end
end
if test -n "$ffi_lib"
    if not test -f "$ffi_lib"
        echo "[M2-RX-HARNESS] FFI library not found: '$ffi_lib'." >&2
        exit 1
    end
    set ffi_sha256 (sha256sum "$ffi_lib" 2>/dev/null | awk '{print tolower($1)}')
    if test -z "$ffi_sha256"
        echo "[M2-RX-HARNESS] Failed computing SHA-256 for FFI library '$ffi_lib'." >&2
        exit 1
    end
end
if test -n "$expected_rx_sha"
    set -l exp_rx_lower (string lower -- "$expected_rx_sha")
    if test "$rx_sha256" != "$exp_rx_lower"
        echo "[M2-RX-HARNESS] Receiver SHA-256 mismatch: expected=$exp_rx_lower actual=$rx_sha256" >&2
        exit 1
    end
    set artifact_verified "true"
end
if test -n "$expected_ffi_sha"
    set -l exp_ffi_lower (string lower -- "$expected_ffi_sha")
    if test -z "$ffi_sha256" -o "$ffi_sha256" != "$exp_ffi_lower"
        echo "[M2-RX-HARNESS] liblumabridge_ffi.so SHA-256 mismatch: expected=$exp_ffi_lower actual=$ffi_sha256" >&2
        exit 1
    end
    set artifact_verified "true"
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

set -l fw_state (sudo firewall-cmd --state 2>&1)
if test $status -ne 0 -o "$fw_state" != "running"
    echo "[M2-RX-HARNESS] firewalld is not running (state='$fw_state')." >&2
    exit 1
end

set -l effective_zone (sudo firewall-cmd --get-zone-of-interface="$iface" 2>/dev/null | string trim)
if test -z "$effective_zone" -o "$effective_zone" = "no zone"
    set effective_zone (sudo firewall-cmd --get-default-zone 2>/dev/null | string trim)
end
if test -z "$effective_zone"
    echo "[M2-RX-HARNESS] Could not determine effective Firewalld zone for interface '$iface'." >&2
    exit 1
end
if test -n "$zone" -a "$zone" != "$effective_zone"
    echo "[M2-RX-HARNESS] Zone mismatch: requested --zone '$zone' but interface '$iface' is in effective zone '$effective_zone'." >&2
    exit 1
end

echo "[M2-RX-HARNESS] Corr=$corr_id Pre-flight UTC: "(date -u +"%Y-%m-%dT%H:%M:%SZ | Unix=%s")
echo "[M2-RX-HARNESS] Iface=$iface Zone=$effective_zone Bind=$bind_ip PairPort=$pair_port OpPort=$op_port Proto=$fw_proto Transport=$transport Peer=$peer_ip/32 FwTimeout=$fw_timeout"s" ArtifactVerified=$artifact_verified"
echo "[M2-RX-HARNESS] OutDir=$out_dir"

begin
    echo "correlation_id=$corr_id"
    echo "utc="(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "utc_unix="(date -u +%s)
    echo "kernel="(uname -r)
    echo "iface=$iface"
    echo "effective_zone=$effective_zone"
    echo "bind_ip=$bind_ip"
    echo "peer_ip=$peer_ip"
    echo "pair_port=$pair_port"
    echo "op_port=$op_port"
    echo "proto=$fw_proto"
    echo "fw_timeout=$fw_timeout"
    echo "expected_commit_sha=$expected_commit"
    echo "receiver_bin=$receiver_bin"
    echo "receiver_sha256=$rx_sha256"
    echo "expected_receiver_sha256=$expected_rx_sha"
    echo "ffi_lib_path=$ffi_lib"
    echo "ffi_sha256=$ffi_sha256"
    echo "expected_ffi_sha256=$expected_ffi_sha"
    echo "artifact_hashes_verified=$artifact_verified"
    printf '%s\n' "$route_out"
    ip neigh show "$peer_ip" 2>&1
    echo "firewalld_state=$fw_state"
end > "$preflight_txt"

if ss -H -l -n "$ss_flag" 2>/dev/null | grep -Eq "(:$pair_port|:$op_port)"'([^0-9]|$)'
    echo "[M2-RX-HARNESS] Port $pair_port or $op_port ($fw_proto) is already in use on this host." >&2
    exit 1
end

if test $dry_run -eq 1
    echo "[M2-RX-HARNESS] DRY-RUN validated preflight without modifying Firewalld or launching receiver."
    cat "$preflight_txt"
    exit 0
end

set -g __lb_fw_zone "$effective_zone"
set -g __lb_fw_peer "$peer_ip"
set -g __lb_fw_proto "$fw_proto"
set -g __lb_fw_pair_port "$pair_port"
set -g __lb_fw_op_port "$op_port"
set -g __lb_fw_timeout "$fw_timeout"
set -g __lb_out_dir "$out_dir"
set -g __lb_rule_pair "$rule_pair"
set -g __lb_rule_op "$rule_op"
set -g __lb_owns_pair 0
set -g __lb_owns_op 0
set -g __lb_cleanup_done 0
set -g __lb_sig_aborted 0

# Tri-state Firewalld rich-rule query (F15):
#   0 = rule confirmed present (exit 0, stdout == "yes", empty stderr)
#   1 = rule confirmed absent (exit 1, stdout == "no", empty stderr)
#   2 = query failed / unknown state (any other exit code, unexpected stdout, or non-empty stderr)
function __lb_query_rich_rule --argument-names q_zone q_rule
    set -l out_f "$__lb_out_dir/.fw_query.out"
    set -l err_f "$__lb_out_dir/.fw_query.err"
    sudo firewall-cmd --zone="$q_zone" --query-rich-rule="$q_rule" >"$out_f" 2>"$err_f"
    set -l rc $status
    set -l q_out (cat "$out_f" 2>/dev/null | string trim)
    set -l q_err (cat "$err_f" 2>/dev/null | string trim)
    rm -f "$out_f" "$err_f"
    if test -n "$q_err"
        return 2
    end
    if test $rc -eq 0 -a "$q_out" = "yes"
        return 0
    end
    if test $rc -eq 1 -a "$q_out" = "no"
        return 1
    end
    return 2
end

function __lb_cleanup_fw --no-scope-shadowing
    if test $__lb_cleanup_done -eq 1
        return 0
    end
    set __lb_cleanup_done 1
    if test $__lb_owns_pair -eq 0 -a $__lb_owns_op -eq 0
        return 0
    end
    echo "[M2-RX-HARNESS] Removing harness-owned temporary Firewalld rules in zone '$__lb_fw_zone'..."
    if test $__lb_owns_pair -eq 1
        sudo firewall-cmd --zone="$__lb_fw_zone" --remove-rich-rule="$__lb_rule_pair" >/dev/null 2>&1
    end
    if test $__lb_owns_op -eq 1
        sudo firewall-cmd --zone="$__lb_fw_zone" --remove-rich-rule="$__lb_rule_op" >/dev/null 2>&1
    end
    set -l residual 0
    set -l unknown 0
    if test $__lb_owns_pair -eq 1
        __lb_query_rich_rule "$__lb_fw_zone" "$__lb_rule_pair"
        set -l qrc $status
        if test $qrc -eq 0
            echo "[M2-RX-HARNESS] WARNING: firewall_cleanup_residual_rule pair_port=$__lb_fw_pair_port/$__lb_fw_proto (automatic --timeout=$__lb_fw_timeout"s" residual protection active)." >&2
            set residual 1
        else if test $qrc -eq 2
            echo "[M2-RX-HARNESS] WARNING: firewall_cleanup_state_unknown pair_port=$__lb_fw_pair_port/$__lb_fw_proto (query failed; automatic --timeout=$__lb_fw_timeout"s" residual protection active)." >&2
            set unknown 1
        end
    end
    if test $__lb_owns_op -eq 1
        __lb_query_rich_rule "$__lb_fw_zone" "$__lb_rule_op"
        set -l qrc $status
        if test $qrc -eq 0
            echo "[M2-RX-HARNESS] WARNING: firewall_cleanup_residual_rule op_port=$__lb_fw_op_port/$__lb_fw_proto (automatic --timeout=$__lb_fw_timeout"s" residual protection active)." >&2
            set residual 1
        else if test $qrc -eq 2
            echo "[M2-RX-HARNESS] WARNING: firewall_cleanup_state_unknown op_port=$__lb_fw_op_port/$__lb_fw_proto (query failed; automatic --timeout=$__lb_fw_timeout"s" residual protection active)." >&2
            set unknown 1
        end
    end
    if test $residual -eq 0 -a $unknown -eq 0
        echo "[M2-RX-HARNESS] Owned temporary Firewalld rules verified removed."
    end
end

function __lb_on_exit --on-event fish_exit
    __lb_cleanup_fw
end

function __lb_on_sig --on-signal INT --on-signal TERM --on-signal HUP --on-signal QUIT
    set -g __lb_sig_aborted 143
    __lb_cleanup_fw
    functions -e __lb_on_sig
    command kill -TERM $fish_pid
    exit 143
end

# Query pre-existing rules so we never remove rules owned by prior admin setup.
__lb_query_rich_rule "$effective_zone" "$rule_pair"
set -l pre_pair $status
if test $pre_pair -eq 2
    echo "[M2-RX-HARNESS] harness_classification=firewall_query_failed (pre-existing check failed for pair_port=$pair_port)." >&2
    exit 1
else if test $pre_pair -eq 0
    echo "[M2-RX-HARNESS] Pre-existing pair_port rule detected (ownership preserved, will NOT be removed on exit)."
else
    echo "[M2-RX-HARNESS] Installing temporary runtime rule for pair_port=$pair_port/$fw_proto (timeout="$fw_timeout"s)..."
    sudo firewall-cmd --zone="$effective_zone" --add-rich-rule="$rule_pair" --timeout="$fw_timeout"s
    if test $status -ne 0
        echo "[M2-RX-HARNESS] Failed installing pair_port Firewalld rule." >&2
        exit 1
    end
    set __lb_owns_pair 1
end

__lb_query_rich_rule "$effective_zone" "$rule_op"
set -l pre_op $status
if test $pre_op -eq 2
    echo "[M2-RX-HARNESS] harness_classification=firewall_query_failed (pre-existing check failed for op_port=$op_port)." >&2
    __lb_cleanup_fw
    exit 1
else if test $pre_op -eq 0
    echo "[M2-RX-HARNESS] Pre-existing op_port rule detected (ownership preserved, will NOT be removed on exit)."
else
    echo "[M2-RX-HARNESS] Installing temporary runtime rule for op_port=$op_port/$fw_proto (timeout="$fw_timeout"s)..."
    sudo firewall-cmd --zone="$effective_zone" --add-rich-rule="$rule_op" --timeout="$fw_timeout"s
    if test $status -ne 0
        echo "[M2-RX-HARNESS] Failed installing op_port Firewalld rule; rolling back owned rules." >&2
        __lb_cleanup_fw
        exit 1
    end
    set __lb_owns_op 1
end

# Effective firewall verification via both tri-state --query-rich-rule and --list-rich-rules
set -l list_err_f "$out_dir/.fw_list.err"
set -l active_rules (sudo firewall-cmd --zone="$effective_zone" --list-rich-rules 2>"$list_err_f")
set -l list_rc $status
set -l list_err (cat "$list_err_f" 2>/dev/null | string trim)
rm -f "$list_err_f"

__lb_query_rich_rule "$effective_zone" "$rule_pair"
set -l q_pair $status
__lb_query_rich_rule "$effective_zone" "$rule_op"
set -l q_op $status

if test $list_rc -ne 0 -o -n "$list_err" -o $q_pair -eq 2 -o $q_op -eq 2
    echo "[M2-RX-HARNESS] harness_classification=firewall_query_failed (effective Firewalld verification query failed)." >&2
    __lb_cleanup_fw
    exit 1
end
if test $q_pair -ne 0 -o $q_op -ne 0; or not string match -q "*port=\"$pair_port\"*" -- "$active_rules"; or not string match -q "*port=\"$op_port\"*" -- "$active_rules"
    echo "[M2-RX-HARNESS] harness_classification=firewall_rule_absent_confirmed (effective Firewalld rules confirmed absent)." >&2
    __lb_cleanup_fw
    exit 1
end
echo "[M2-RX-HARNESS] Firewalld rules confirmed active in zone '$effective_zone' for $peer_ip/32 on $pair_port/$fw_proto and $op_port/$fw_proto."

echo "[M2-RX-HARNESS] Pass -CorrelationId '$corr_id' to Invoke-M2WindowsHostHarness.ps1 for cross-host log correlation."
echo "[M2-RX-HARNESS] Launching receiver (90s PIN window starts now; PIN stays on TTY only)..."
env LUMABRIDGE_CORRELATION_ID="$corr_id" LUMABRIDGE_DIAG_LOG_PATH="$diag_log" "$receiver_bin" \
    --transport "$transport" \
    --bind "$bind_ip:$pair_port" \
    --windowed \
    --overlay \
    --json-report "$rx_json"
set -l rx_rc $status
if test $__lb_sig_aborted -ne 0
    set rx_rc $__lb_sig_aborted
end

__lb_cleanup_fw

echo "[M2-RX-HARNESS] Receiver ExitCode=$rx_rc"
if test -f "$diag_log"
    echo "=== [LB-FFI] Correlated Receiver Diagnostics ==="
    cat "$diag_log"
    if grep -q "category=network_timeout" "$diag_log"
        echo "[M2-RX-HARNESS] harness_classification=network_timeout_unconfirmed_cause (Firewalld rules were confirmed active; verify route/ARP/Windows host)."
    end
end
exit $rx_rc
