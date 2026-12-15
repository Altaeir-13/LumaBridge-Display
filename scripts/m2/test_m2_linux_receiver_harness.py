#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Isolated PTY regression suite for scripts/m2/Invoke-M2LinuxReceiverHarness.fish."""

from __future__ import annotations

import hashlib
import json
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HARNESS_PATH = REPO_ROOT / "scripts" / "m2" / "Invoke-M2LinuxReceiverHarness.fish"


def make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def setup_mock_env(
    tmpdir: Path,
    *,
    preexisting_rules: list[str] | None = None,
    fail_on_add_index: int = 0,
    omit_in_list: bool = False,
    fail_query_phase: str = "",
    busy_ports: list[str] | None = None,
    iface_zone: str = "public",
    rx_sleep_secs: float = 0.0,
) -> tuple[dict[str, str], Path, str, str]:
    bin_dir = tmpdir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    fw_state = tmpdir / "fw_state.json"
    fw_state.write_text(
        json.dumps(
            {
                "rules": list(preexisting_rules or []),
                "permanent_calls": 0,
                "add_calls": 0,
                "timeouts": [],
                "remove_calls": 0,
                "query_calls": 0,
                "fail_on_add_index": fail_on_add_index,
                "omit_in_list": omit_in_list,
                "fail_query_phase": fail_query_phase,
                "iface_zone": iface_zone,
            }
        ),
        encoding="utf-8",
    )

    ffi_so = tmpdir / "liblumabridge_ffi.so"
    ffi_so.write_bytes(b"mock-lumabridge-ffi-so-bytes")
    ffi_sha = hashlib.sha256(ffi_so.read_bytes()).hexdigest()

    make_executable(
        bin_dir / "sudo",
        "#!/usr/bin/env bash\nexec \"$@\"\n",
    )
    make_executable(
        bin_dir / "ldd",
        f"#!/usr/bin/env bash\necho \"\\tliblumabridge_ffi.so => {ffi_so} (0x00007f0000000000)\"\n",
    )
    make_executable(
        bin_dir / "ip",
        """#!/usr/bin/env bash
if [ "$1" = "-4" ] && [ "$2" = "route" ] && [ "$3" = "get" ]; then
  echo "192.168.18.31 dev wlan0 src 192.168.18.13 uid 1000"
  exit 0
fi
if [ "$1" = "neigh" ] && [ "$2" = "show" ]; then
  echo "192.168.18.31 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
  exit 0
fi
exit 0
""",
    )
    busy_lines = "\n".join(busy_ports or [])
    make_executable(
        bin_dir / "ss",
        f"""#!/usr/bin/env bash
cat <<'EOF'
{busy_lines}
EOF
exit 0
""",
    )
    make_executable(
        bin_dir / "firewall-cmd",
        f"""#!/usr/bin/env python3
import json, sys
from pathlib import Path

state_path = Path({str(fw_state)!r})
state = json.loads(state_path.read_text(encoding="utf-8"))
args = sys.argv[1:]

def save():
    state_path.write_text(json.dumps(state), encoding="utf-8")

if "--permanent" in args:
    state["permanent_calls"] += 1
    save()
    sys.exit(99)

if "--state" in args:
    print("running")
    sys.exit(0)

for a in args:
    if a.startswith("--get-zone-of-interface="):
        print(state["iface_zone"])
        sys.exit(0)
    if a == "--get-default-zone":
        print(state["iface_zone"])
        sys.exit(0)
    if a.startswith("--query-rich-rule="):
        rule = a.split("=", 1)[1]
        state["query_calls"] += 1
        phase = state.get("fail_query_phase", "")
        if phase == "preexisting" and state["add_calls"] == 0:
            save()
            print("FirewallD is not running", file=sys.stderr)
            sys.exit(252)
        if phase == "verify" and state["add_calls"] >= 2 and state["remove_calls"] == 0:
            save()
            print("FirewallD dbus error", file=sys.stderr)
            sys.exit(252)
        if phase == "cleanup" and state["remove_calls"] >= 1:
            save()
            print("FirewallD query timeout", file=sys.stderr)
            sys.exit(252)
        save()
        if state["omit_in_list"]:
            print("no")
            sys.exit(1)
        if rule in state["rules"]:
            print("yes")
            sys.exit(0)
        else:
            print("no")
            sys.exit(1)
    if a.startswith("--add-rich-rule="):
        rule = a.split("=", 1)[1]
        state["add_calls"] += 1
        if state["fail_on_add_index"] and state["add_calls"] == state["fail_on_add_index"]:
            save()
            sys.exit(1)
        for t in args:
            if t.startswith("--timeout="):
                state["timeouts"].append(t.split("=", 1)[1])
        if rule not in state["rules"]:
            state["rules"].append(rule)
        save()
        sys.exit(0)
    if a.startswith("--remove-rich-rule="):
        rule = a.split("=", 1)[1]
        state["remove_calls"] += 1
        state["rules"] = [r for r in state["rules"] if r != rule]
        save()
        sys.exit(0)
    if a == "--list-rich-rules":
        if not state["omit_in_list"]:
            for r in state["rules"]:
                print(r)
        sys.exit(0)

sys.exit(0)
""",
    )

    rx_bin = tmpdir / "mock-receiver"
    make_executable(
        rx_bin,
        f"""#!/usr/bin/env bash
set -euo pipefail
corr="${{LUMABRIDGE_CORRELATION_ID:-}}"
diag="${{LUMABRIDGE_DIAG_LOG_PATH:-}}"
if [ -n "$diag" ]; then
  echo "[LB-FFI][STATE] role=receiver corr=$corr attempt=0 utc=1796170000 elapsed_ms=1 transport=quic-datagram listeners=pair=open,op=open phase=pairing_accept event=listeners_bound" >> "$diag"
fi
if [ "{rx_sleep_secs}" != "0.0" ] && [ "{rx_sleep_secs}" != "0" ]; then
  echo "[MOCK-RX] SLEEP_READY"
  sleep "{rx_sleep_secs}"
fi
exit 0
""",
    )
    rx_sha = hashlib.sha256(rx_bin.read_bytes()).hexdigest()

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    return env, fw_state, rx_sha, ffi_sha


def run_fish_in_pty(
    cmd: list[str],
    env: dict[str, str],
    send_signal: int | None = None,
    wait_for_text: str | None = None,
) -> tuple[int, str]:
    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        start_new_session=True,
        close_fds=True,
    )
    os.close(slave_fd)
    chunks: list[bytes] = []
    sent_sig = False
    t0 = time.monotonic()
    while True:
        if send_signal is not None and not sent_sig:
            elapsed = time.monotonic() - t0
            ready_by_text = wait_for_text is not None and wait_for_text.encode("utf-8") in b"".join(chunks)
            ready_by_time = (wait_for_text is None and elapsed > 0.35) or (elapsed > 3.0)
            if ready_by_text or ready_by_time:
                os.killpg(proc.pid, send_signal)
                sent_sig = True
        rlist, _, _ = select.select([master_fd], [], [], 0.05)
        if master_fd in rlist:
            try:
                data = os.read(master_fd, 4096)
                if not data:
                    break
                chunks.append(data)
            except OSError:
                break
        if proc.poll() is not None:
            while True:
                rlist2, _, _ = select.select([master_fd], [], [], 0.02)
                if master_fd not in rlist2:
                    break
                try:
                    data = os.read(master_fd, 4096)
                    if not data:
                        break
                    chunks.append(data)
                except OSError:
                    break
            break
    os.close(master_fd)
    rc = proc.wait(timeout=5)
    return rc, b"".join(chunks).decode("utf-8", errors="replace")


def main() -> int:
    if shutil.which("fish") is None:
        print("fish shell not found on PATH", file=sys.stderr)
        return 1

    syntax = subprocess.run(["fish", "-n", str(HARNESS_PATH)], capture_output=True, text=True)
    assert syntax.returncode == 0, f"fish -n failed: {syntax.stderr}"
    print("[PASS] 1. fish -n syntax validation")

    # 2. Happy path (quic-datagram & tcp-tls) + cleanup + F16 hash verification + zero --permanent
    for trans, proto in [("quic-datagram", "udp"), ("tcp-tls", "tcp")]:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            out_dir = tmp / "out"
            env, fw_state, rx_sha, ffi_sha = setup_mock_env(tmp)
            rc, out = run_fish_in_pty(
                [
                    "fish",
                    str(HARNESS_PATH),
                    "--peer-ip",
                    "192.168.18.31",
                    "--pair-port",
                    "42421",
                    "--transport",
                    trans,
                    "--correlation-id",
                    "m2-test-happy",
                    "--expected-receiver-sha256",
                    rx_sha,
                    "--expected-ffi-sha256",
                    ffi_sha,
                    "--expected-commit-sha",
                    "7f2089836f16317929ab59e04d3971d473281d90",
                    "--receiver-bin",
                    str(tmp / "mock-receiver"),
                    "--out-dir",
                    str(out_dir),
                ],
                env,
            )
            assert rc == 0, f"happy path {trans} failed ({rc}): {out}"
            state = json.loads(fw_state.read_text(encoding="utf-8"))
            assert state["permanent_calls"] == 0, "must never use --permanent"
            assert state["add_calls"] == 2
            assert state["remove_calls"] == 2
            assert state["rules"] == [], f"residual rules left: {state['rules']}"
            assert state["timeouts"] == ["300s", "300s"], state["timeouts"]
            preflight_txt = (out_dir / "rx-preflight.txt").read_text(encoding="utf-8")
            assert "artifact_hashes_verified=true" in preflight_txt
            diag_txt = (out_dir / "rx-diag.log").read_text(encoding="utf-8")
            assert "corr=m2-test-happy" in diag_txt
            assert f"Proto={proto}" in out
    print("[PASS] 2. Happy path (quic-datagram & tcp-tls) with F16 hash verification & cleanup")

    # 3. F16 hash mismatch fails closed BEFORE Firewalld mutation
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, ffi_sha = setup_mock_env(tmp)
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--expected-receiver-sha256",
                "0" * 64,
                "--expected-ffi-sha256",
                ffi_sha,
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc != 0 and "SHA-256 mismatch" in out
        assert json.loads(fw_state.read_text(encoding="utf-8"))["add_calls"] == 0
    print("[PASS] 3. F16 SHA-256 mismatch fails closed before Firewalld mutation")

    # 4. Pre-existing rule preservation
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        pre_rule = 'rule family="ipv4" source address="192.168.18.31/32" port port="42421" protocol="udp" accept'
        env, fw_state, _, _ = setup_mock_env(tmp, preexisting_rules=[pre_rule])
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--pair-port",
                "42421",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc == 0, f"pre-existing rule test failed: {out}"
        state = json.loads(fw_state.read_text(encoding="utf-8"))
        assert state["add_calls"] == 1
        assert state["remove_calls"] == 1
        assert state["rules"] == [pre_rule], f"pre-existing rule was wrongly removed: {state['rules']}"
    print("[PASS] 4. Pre-existing firewall rule preserved on cleanup (F05)")

    # 5. Partial add failure rolls back first rule
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, fail_on_add_index=2)
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--pair-port",
                "42421",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc != 0
        state = json.loads(fw_state.read_text(encoding="utf-8"))
        assert state["rules"] == [], f"partial failure left residual rule: {state['rules']}"
    print("[PASS] 5. Partial firewall add failure rolls back cleanly (F05)")

    # 6. F15: Zone mismatch, confirmed absence, query failure during verify, and unknown cleanup state
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, iface_zone="public")
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--zone",
                "work",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc != 0 and "Zone mismatch" in out
        assert json.loads(fw_state.read_text(encoding="utf-8"))["add_calls"] == 0

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, omit_in_list=True)
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc != 0 and "firewall_rule_absent_confirmed" in out
        assert json.loads(fw_state.read_text(encoding="utf-8"))["rules"] == []

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, fail_query_phase="verify")
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc != 0 and "firewall_query_failed" in out
        assert "firewall_rule_absent_confirmed" not in out

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, fail_query_phase="cleanup")
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
        )
        assert rc == 0
        assert "firewall_cleanup_state_unknown" in out
        assert "--timeout=300s" in out
        assert "verified removed" not in out
    print("[PASS] 6. F15 tri-state query differentiation (confirmed absent vs query failed vs unknown cleanup)")

    # 7. Signal cleanup (SIGTERM)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, rx_sleep_secs=5.0)
        rc, out = run_fish_in_pty(
            [
                "fish",
                str(HARNESS_PATH),
                "--peer-ip",
                "192.168.18.31",
                "--receiver-bin",
                str(tmp / "mock-receiver"),
                "--out-dir",
                str(tmp / "out"),
            ],
            env,
            send_signal=signal.SIGTERM,
            wait_for_text="[MOCK-RX] SLEEP_READY",
        )
        assert rc != 0, f"Expected non-zero rc on SIGTERM, got rc={rc}; out={out!r}"
        state = json.loads(fw_state.read_text(encoding="utf-8"))
        assert state["rules"] == [], f"SIGTERM left residual rules: {state['rules']}"
    print("[PASS] 7. Signal cleanup (SIGTERM) removes owned rules (F05)")

    # 8. Boundary, busy port, non-TTY, and --dry-run checks
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        env, fw_state, _, _ = setup_mock_env(tmp, busy_ports=["UNCONN 0 0 192.168.18.13:42422 0.0.0.0:*"])
        non_tty = subprocess.run(
            ["fish", str(HARNESS_PATH), "--peer-ip", "192.168.18.31", "--receiver-bin", str(tmp / "mock-receiver")],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            env=env,
        )
        assert non_tty.returncode != 0 and "TTY stdin" in non_tty.stderr

        rc_port, _ = run_fish_in_pty(
            ["fish", str(HARNESS_PATH), "--peer-ip", "192.168.18.31", "--pair-port", "65535", "--dry-run"],
            env,
        )
        assert rc_port != 0

        rc_busy, out_busy = run_fish_in_pty(
            ["fish", str(HARNESS_PATH), "--peer-ip", "192.168.18.31", "--pair-port", "42421", "--dry-run", "--out-dir", str(tmp / "out1")],
            env,
        )
        assert rc_busy != 0 and "already in use" in out_busy

        env2, fw_state2, _, _ = setup_mock_env(tmp)
        rc_dry, _ = run_fish_in_pty(
            ["fish", str(HARNESS_PATH), "--peer-ip", "192.168.18.31", "--pair-port", "42421", "--dry-run", "--out-dir", str(tmp / "out2")],
            env2,
        )
        assert rc_dry == 0
        assert json.loads(fw_state2.read_text(encoding="utf-8"))["add_calls"] == 0
    print("[PASS] 8. Boundary, busy port, non-TTY, and --dry-run checks (F04, F05, F07)")

    print("[PASS] test_m2_linux_receiver_harness (8/8)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
