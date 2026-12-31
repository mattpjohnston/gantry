"""Unit and end-to-end tests for scripts/bench."""

from __future__ import annotations

import argparse
import importlib.machinery
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BENCH_PATH = REPO_ROOT / "scripts" / "bench"


def load_bench_module() -> ModuleType:
    """Load scripts/bench as a module using only its public interface."""
    name = "gantry_bench_module"
    if name in sys.modules:
        return sys.modules[name]
    prev_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        loader = importlib.machinery.SourceFileLoader(name, str(BENCH_PATH))
        spec = importlib.util.spec_from_loader(name, loader)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {BENCH_PATH}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.dont_write_bytecode = prev_bytecode


BENCH = load_bench_module()


FAKE_GANTRY_SCRIPT = r"""#!/usr/bin/env python3
from __future__ import annotations

import argparse
import difflib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

VMM_WORKER = r'''
import os, signal, sys, time

running = True

def handle_term(signum, frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_term)
signal.signal(signal.SIGINT, handle_term)

# Allocate and touch ~16 MiB so RSS / memory.peak increases measurably.
buf = bytearray(16 * 1024 * 1024)
for offset in range(0, len(buf), 4096):
    buf[offset] = (offset // 4096) & 0xFF

# Burn ~25 ms of CPU so CPU telemetry is deterministically positive.
t0 = time.process_time()
acc = 0
while time.process_time() - t0 < 0.025:
    acc = (acc * 1664525 + 1013904223) & 0xFFFFFFFF

sys.stdout.write(f"READY {os.getpid()} {acc}\n")
sys.stdout.flush()

while running:
    time.sleep(0.05)
'''


def record_pid(pid: int) -> None:
    log_path = os.environ.get("FAKE_GANTRY_PID_LOG")
    if not log_path:
        return
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(f"{pid}\n")


def generate_git_diff(baseline_dir: Path, guest_dir: Path) -> str:
    if os.environ.get("FAKE_GANTRY_EMPTY_DIFF") == "1":
        return ""
    drop_mode_diff = os.environ.get("FAKE_GANTRY_DROP_MODE_DIFF") == "1"
    base_files = {
        p.relative_to(baseline_dir).as_posix(): p
        for p in sorted(baseline_dir.rglob("*"))
        if p.is_file()
    }
    guest_files = {
        p.relative_to(guest_dir).as_posix(): p
        for p in sorted(guest_dir.rglob("*"))
        if p.is_file()
    }
    chunks: list[str] = []
    for rel in sorted(set(base_files) | set(guest_files)):
        old_p = base_files.get(rel)
        new_p = guest_files.get(rel)
        old_mode = (
            ("100755" if (old_p.stat().st_mode & 0o111) else "100644")
            if old_p is not None
            else None
        )
        new_mode = (
            ("100755" if (new_p.stat().st_mode & 0o111) else "100644")
            if new_p is not None
            else None
        )
        old_lines = (
            old_p.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if old_p is not None
            else []
        )
        new_lines = (
            new_p.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            if new_p is not None
            else []
        )
        mode_changed = (
            not drop_mode_diff
            and old_mode is not None
            and new_mode is not None
            and old_mode != new_mode
        )
        if old_lines == new_lines and not mode_changed:
            continue
        chunks.append(f"diff --git a/{rel} b/{rel}\n")
        if old_mode is None and new_mode is not None:
            chunks.append(f"new file mode {new_mode}\n")
        elif new_mode is None and old_mode is not None:
            chunks.append(f"deleted file mode {old_mode}\n")
        elif mode_changed:
            chunks.append(f"old mode {old_mode}\n")
            chunks.append(f"new mode {new_mode}\n")
        if old_lines != new_lines:
            diff_lines = list(
                difflib.unified_diff(
                    old_lines,
                    new_lines,
                    fromfile=f"a/{rel}" if old_p is not None else "/dev/null",
                    tofile=f"b/{rel}" if new_p is not None else "/dev/null",
                )
            )
            chunks.extend(diff_lines)
    return "".join(chunks)


def run_daemon_serve(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    sock_path = Path(args.socket)
    state_dir.mkdir(parents=True, exist_ok=True)
    leases_dir = state_dir / "leases"
    leases_dir.mkdir(parents=True, exist_ok=True)
    guest_root = state_dir / "guest_ws"
    guest_root.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    record_pid(os.getpid())

    leases: dict[str, dict] = {}
    vmm_procs: dict[str, subprocess.Popen] = {}
    shutdown_flag = False

    def handle_sig(signum, frame):
        nonlocal shutdown_flag
        shutdown_flag = True

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(16)
    server.settimeout(0.2)
    sys.stderr.write(f"fake-gantry daemon listening on {sock_path}\n")
    sys.stderr.flush()

    try:
        while not shutdown_flag:
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                if not data:
                    continue
                req = json.loads(data.decode("utf-8"))
                op = req.get("op")
                resp: dict
                if op == "ping":
                    resp = {
                        "exit_code": 0,
                        "payload": {
                            "type": "pong",
                            "schema": "gantry.daemon/v1",
                            "version": "0.1.0-fake",
                            "admission": args.admission,
                        },
                    }
                elif op == "create":
                    delay_ms = float(os.environ.get("FAKE_GANTRY_BOOT_DELAY_MS", "0"))
                    if delay_ms > 0:
                        time.sleep(delay_ms / 1000.0)
                    if os.environ.get("FAKE_GANTRY_FAIL_BOOT") == "1":
                        leave_state = os.environ.get("FAKE_GANTRY_LEAVE_LEASE_STATE")
                        if leave_state:
                            left_id = os.environ.get(
                                "FAKE_GANTRY_LEAVE_LEASE_ID", "l_dead"
                            )
                            (leases_dir / f"{left_id}.json").write_text(
                                json.dumps(
                                    {
                                        "lease_id": left_id,
                                        "owner": req.get("owner", "unknown"),
                                        "state": leave_state,
                                    }
                                ),
                                encoding="utf-8",
                            )
                        fail_code = int(
                            os.environ.get("FAKE_GANTRY_FAIL_BOOT_CODE", "70")
                        )
                        fail_err = os.environ.get(
                            "FAKE_GANTRY_FAIL_BOOT_ERROR", "simulated boot failure"
                        )
                        resp = {"exit_code": fail_code, "error": fail_err}
                    else:
                        lease_id = f"lease-{uuid.uuid4().hex[:8]}"
                        vmm = subprocess.Popen(
                            [sys.executable, "-c", VMM_WORKER],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,
                            text=True,
                        )
                        assert vmm.stdout is not None
                        ready_line = vmm.stdout.readline().strip()
                        if not ready_line.startswith("READY "):
                            vmm.kill()
                            vmm.wait()
                            resp = {"exit_code": 70, "error": "vmm failed to start"}
                        else:
                            record_pid(vmm.pid)
                            vmm_procs[lease_id] = vmm
                            cede_job_id = os.environ.get("FAKE_GANTRY_CEDE_JOB_ID") or None
                            if cede_job_id:
                                vmm_pid_file = os.environ.get("FAKE_CEDE_VMM_PID_FILE")
                                if vmm_pid_file:
                                    Path(vmm_pid_file).write_text(
                                        f"{vmm.pid}\n", encoding="utf-8"
                                    )
                            record = {
                                "lease_id": lease_id,
                                "owner": req["owner"],
                                "os": req["os"],
                                "backend": "cloud-hypervisor",
                                "state": "ready",
                                "memory_mib": req["memory_mib"],
                                "vcpus": req["vcpus"],
                                "pid": vmm.pid,
                                "aux_pid": None,
                                "cede_job_id": cede_job_id,
                            }
                            leases[lease_id] = record
                            (leases_dir / f"{lease_id}.json").write_text(
                                json.dumps(record, indent=2), encoding="utf-8"
                            )
                            resp = {
                                "exit_code": 0,
                                "payload": {
                                    "type": "lease_created",
                                    "lease": record,
                                    "created": True,
                                },
                            }
                elif op == "inspect":
                    lid = req["lease"]
                    rec = leases.get(lid)
                    if rec is None:
                        resp = {"exit_code": 2, "error": f"unknown lease {lid}"}
                    else:
                        resp = {
                            "exit_code": 0,
                            "payload": {
                                "type": "lease",
                                "lease": rec,
                                "vm_state": "running",
                                "cede_pause": {
                                    "paused": False,
                                    "pause_count": 0,
                                    "pause_total_ms": 0,
                                },
                            },
                        }
                elif op == "sync_in":
                    lid = req["lease"]
                    src = Path(req["from_dir"])
                    dst = guest_root / lid
                    if dst.exists():
                        shutil.rmtree(dst)
                    shutil.copytree(src, dst)
                    resp = {
                        "exit_code": 0,
                        "payload": {"type": "synced", "archive_bytes": 1024},
                    }
                elif op == "exec":
                    lid = req["lease"]
                    argv = req["argv"]
                    ws_dir = guest_root / lid
                    rewritten = [
                        part.replace("/tmp/gantry-bench-ws", str(ws_dir))
                        for part in argv
                    ]
                    proc = subprocess.run(
                        rewritten,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    stdout_text = proc.stdout
                    rc = proc.returncode
                    if os.environ.get("FAKE_GANTRY_BAD_EXEC") == "1" and "gantry-bench-ws" not in " ".join(argv):
                        stdout_text = "unexpected-wrong-output"
                    if os.environ.get("FAKE_GANTRY_EXEC_EXIT_1") == "1" and "gantry-bench-ws" not in " ".join(argv):
                        rc = 1
                    resp = {
                        "exit_code": 0 if rc == 0 else 1,
                        "payload": {
                            "exit_code": "Ok" if rc == 0 else "GuestNonZero",
                            "guest_exit_code": rc,
                            "signal": None,
                            "timed_out": False,
                            "truncated": False,
                            "stdout": stdout_text,
                            "stderr": proc.stderr,
                            "detail": "ok" if rc == 0 else "guest exited non-zero",
                        },
                    }
                elif op == "diff":
                    lid = req["lease"]
                    baseline = Path(req["baseline"])
                    output = Path(req["output"])
                    ws_dir = guest_root / lid
                    diff_text = generate_git_diff(baseline, ws_dir)
                    output.parent.mkdir(parents=True, exist_ok=True)
                    output.write_text(diff_text, encoding="utf-8")
                    resp = {
                        "exit_code": 0,
                        "payload": {
                            "type": "diff_ready",
                            "diff_path": str(output),
                            "diff_bytes": len(diff_text.encode("utf-8")),
                        },
                    }
                elif op == "destroy":
                    lid = req["lease"]
                    if os.environ.get("FAKE_GANTRY_FAIL_DESTROY") == "1":
                        resp = {
                            "exit_code": 70,
                            "error": "simulated destroy failure",
                        }
                    else:
                        proc = vmm_procs.pop(lid, None)
                        if proc is not None and proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=5.0)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                proc.wait(timeout=5.0)
                        rec = leases.get(lid, {"lease_id": lid, "state": "released"})
                        rec["state"] = "released"
                        (leases_dir / f"{lid}.json").write_text(
                            json.dumps(rec, indent=2), encoding="utf-8"
                        )
                        ws_dir = guest_root / lid
                        if ws_dir.exists():
                            shutil.rmtree(ws_dir, ignore_errors=True)
                        resp = {
                            "exit_code": 0,
                            "payload": {"type": "lease_destroyed", "lease": rec},
                        }
                elif op == "stop":
                    shutdown_flag = True
                    resp = {"exit_code": 0, "payload": {"type": "shutting_down"}}
                else:
                    resp = {"exit_code": 2, "error": f"unknown op {op}"}
                try:
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                except (BrokenPipeError, ConnectionResetError):
                    pass
    finally:
        for proc in vmm_procs.values():
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)
        server.close()
        if sock_path.exists():
            try:
                sock_path.unlink()
            except OSError:
                pass
    return 0


def send_rpc(sock_path: str, req: dict) -> dict:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    try:
        sock.connect(sock_path)
        sock.sendall((json.dumps(req) + "\n").encode("utf-8"))
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        return json.loads(data.decode("utf-8"))
    finally:
        sock.close()


def main() -> int:
    parser = argparse.ArgumentParser(prog="fake-gantry")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_daemon = sub.add_parser("daemon")
    dsub = p_daemon.add_subparsers(dest="dcmd", required=True)

    p_serve = dsub.add_parser("serve")
    p_serve.add_argument("--state-dir", required=True)
    p_serve.add_argument("--socket", required=True)
    p_serve.add_argument("--templates-dir", required=True)
    p_serve.add_argument("--admission", default="fallback-host")
    p_serve.add_argument("--cede-bin", default="cede")

    for name in ("ping", "stop"):
        p_d = dsub.add_parser(name)
        p_d.add_argument("--state-dir", required=True)
        p_d.add_argument("--socket", required=True)
        p_d.add_argument("--json", action="store_true")

    p_create = sub.add_parser("create")
    p_create.add_argument("--owner", required=True)
    p_create.add_argument("--os", required=True)
    p_create.add_argument("--template", default=None)
    p_create.add_argument("--boot-json", default=None)
    p_create.add_argument("--vcpus", type=int, default=2)
    p_create.add_argument("--memory-mib", type=int, default=2048)
    p_create.add_argument("--clone-policy", default="reflink-only")
    p_create.add_argument("--ttl-secs", type=int, default=300)
    p_create.add_argument("--state-dir", required=True)
    p_create.add_argument("--socket", required=True)
    p_create.add_argument("--json", action="store_true")

    p_inspect = sub.add_parser("inspect")
    p_inspect.add_argument("--lease", required=True)
    p_inspect.add_argument("--owner", default=None)
    p_inspect.add_argument("--state-dir", required=True)
    p_inspect.add_argument("--socket", required=True)
    p_inspect.add_argument("--json", action="store_true")

    p_sync = sub.add_parser("sync")
    ssub = p_sync.add_subparsers(dest="scmd", required=True)
    p_sync_in = ssub.add_parser("in")
    p_sync_in.add_argument("--lease", required=True)
    p_sync_in.add_argument("--owner", required=True)
    p_sync_in.add_argument("--from", dest="from_dir", required=True)
    p_sync_in.add_argument("--to", dest="to_dir", required=True)
    p_sync_in.add_argument("--state-dir", required=True)
    p_sync_in.add_argument("--socket", required=True)
    p_sync_in.add_argument("--json", action="store_true")

    p_exec = sub.add_parser("exec")
    p_exec.add_argument("--lease", required=True)
    p_exec.add_argument("--owner", required=True)
    p_exec.add_argument("--state-dir", required=True)
    p_exec.add_argument("--socket", required=True)
    p_exec.add_argument("--json", action="store_true")
    p_exec.add_argument("argv", nargs=argparse.REMAINDER)

    p_diff = sub.add_parser("diff")
    p_diff.add_argument("--lease", required=True)
    p_diff.add_argument("--owner", required=True)
    p_diff.add_argument("--baseline", required=True)
    p_diff.add_argument("--guest-dir", required=True)
    p_diff.add_argument("--output", required=True)
    p_diff.add_argument("--state-dir", required=True)
    p_diff.add_argument("--socket", required=True)
    p_diff.add_argument("--json", action="store_true")

    p_destroy = sub.add_parser("destroy")
    p_destroy.add_argument("--lease", required=True)
    p_destroy.add_argument("--owner", required=True)
    p_destroy.add_argument("--force", action="store_true")
    p_destroy.add_argument("--state-dir", required=True)
    p_destroy.add_argument("--socket", required=True)
    p_destroy.add_argument("--json", action="store_true")

    args = parser.parse_args()
    if args.cmd == "daemon" and args.dcmd == "serve":
        return run_daemon_serve(args)

    try:
        if args.cmd == "daemon" and args.dcmd == "ping":
            resp = send_rpc(args.socket, {"op": "ping"})
        elif args.cmd == "daemon" and args.dcmd == "stop":
            resp = send_rpc(args.socket, {"op": "stop"})
        elif args.cmd == "create":
            resp = send_rpc(
                args.socket,
                {
                    "op": "create",
                    "owner": args.owner,
                    "os": args.os,
                    "vcpus": args.vcpus,
                    "memory_mib": args.memory_mib,
                },
            )
        elif args.cmd == "inspect":
            resp = send_rpc(args.socket, {"op": "inspect", "lease": args.lease})
        elif args.cmd == "sync" and args.scmd == "in":
            resp = send_rpc(
                args.socket,
                {
                    "op": "sync_in",
                    "lease": args.lease,
                    "from_dir": args.from_dir,
                    "to_dir": args.to_dir,
                },
            )
        elif args.cmd == "exec":
            argv = list(args.argv)
            if argv and argv[0] == "--":
                argv = argv[1:]
            resp = send_rpc(
                args.socket,
                {"op": "exec", "lease": args.lease, "argv": argv},
            )
        elif args.cmd == "diff":
            resp = send_rpc(
                args.socket,
                {
                    "op": "diff",
                    "lease": args.lease,
                    "baseline": args.baseline,
                    "output": args.output,
                },
            )
        elif args.cmd == "destroy":
            resp = send_rpc(args.socket, {"op": "destroy", "lease": args.lease})
        else:
            sys.stderr.write("unsupported command\n")
            return 2
    except OSError as err:
        sys.stderr.write(f"socket error: {err}\n")
        return 70

    if "payload" in resp:
        sys.stdout.write(json.dumps(resp["payload"]) + "\n")
    elif "error" in resp:
        sys.stderr.write(str(resp["error"]) + "\n")
    return int(resp.get("exit_code", 1))


if __name__ == "__main__":
    raise SystemExit(main())
"""


FAKE_CEDE_SCRIPT = r"""#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "inspect":
    job_id = args[1]
    cgroup_dir = os.environ["FAKE_CEDE_CGROUP_DIR"]
    pid_file = Path(os.environ["FAKE_CEDE_VMM_PID_FILE"])
    vmm_pid = int(pid_file.read_text(encoding="utf-8").strip())
    payload = {
        "id": job_id,
        "boundary": {
            "kind": "created_scope",
            "cgroup": cgroup_dir,
        },
        "process": {
            "pid": vmm_pid,
        },
        "view": {
            "pid": vmm_pid,
            "state": "running",
        },
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    raise SystemExit(0)

sys.stderr.write(f"unexpected cede args: {args!r}\n")
raise SystemExit(2)
"""


def write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    os.chmod(
        path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH
    )
    return path


def make_wrapper_executable(
    path: Path, target: Path, extra_env: dict[str, str]
) -> Path:
    env_lines = "\n".join(f"export {k}={json.dumps(v)}" for k, v in extra_env.items())
    script = f'#!/usr/bin/env bash\nset -euo pipefail\n{env_lines}\nexec {json.dumps(str(target))} "$@"\n'
    return write_executable(path, script)


def is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class BenchUnitTests(unittest.TestCase):
    def test_timeout_and_sampler_constants(self) -> None:
        self.assertEqual(BENCH.DESTROY_TIMEOUT_SECS, 95.0)
        self.assertEqual(BENCH.DAEMON_STOP_TIMEOUT_SECS, 30.0)
        self.assertEqual(BENCH.SAMPLER_INTERVAL_SECS, 0.100)
        self.assertEqual(BENCH.MIN_COMPARE_SAMPLES, 3)

    def test_interleave_schedule_uses_abba_round_ordering(self) -> None:
        sched = BENCH.interleave_schedule(["prev", "current"], iterations=3, warmup=2)
        expected = [
            ("warmup", 0, "prev"),
            ("warmup", 0, "current"),
            ("warmup", 1, "current"),
            ("warmup", 1, "prev"),
            ("measured", 0, "prev"),
            ("measured", 0, "current"),
            ("measured", 1, "current"),
            ("measured", 1, "prev"),
            ("measured", 2, "prev"),
            ("measured", 2, "current"),
        ]
        self.assertEqual(sched, expected)

        sched_three = BENCH.interleave_schedule(["a", "b", "c"], iterations=2, warmup=0)
        self.assertEqual(
            sched_three,
            [
                ("measured", 0, "a"),
                ("measured", 0, "b"),
                ("measured", 0, "c"),
                ("measured", 1, "c"),
                ("measured", 1, "b"),
                ("measured", 1, "a"),
            ],
        )

    def test_interleave_schedule_validates_inputs(self) -> None:
        with self.assertRaises(ValueError):
            BENCH.interleave_schedule([], iterations=1, warmup=0)
        with self.assertRaises(ValueError):
            BENCH.interleave_schedule(["a"], iterations=0, warmup=0)
        with self.assertRaises(ValueError):
            BENCH.interleave_schedule(["a"], iterations=1, warmup=-1)

    def test_parse_cgroup_cpu_stat(self) -> None:
        sample = (
            "usage_usec 123456\n"
            "user_usec 90000\n"
            "system_usec 33456\n"
            "nice_usec 0\n"
            "nr_periods 10\n"
        )
        parsed = BENCH.parse_cgroup_cpu_stat(sample)
        self.assertEqual(
            parsed,
            {"usage_usec": 123456, "user_usec": 90000, "system_usec": 33456},
        )
        self.assertEqual(
            BENCH.parse_cgroup_cpu_stat(""),
            {"usage_usec": 0, "user_usec": 0, "system_usec": 0},
        )

    def test_parse_proc_status_kb(self) -> None:
        status_text = (
            "Name:\tcloud-hypervisor\n"
            "VmPeak:\t  512000 kB\n"
            "VmHWM:\t   24576 kB\n"
            "VmRSS:\t   18432 kB\n"
            "Threads:\t4\n"
        )
        self.assertEqual(BENCH.parse_proc_status_kb(status_text), (18432, 24576))
        self.assertEqual(BENCH.parse_proc_status_kb("Name:\tkthread\n"), (0, 0))

    def test_parse_proc_stat_ticks_handles_spaces_and_parens(self) -> None:
        line = (
            "4242 (cloud (vmm) helper ) name) S 1001 4242 1001 0 -1 4194304 "
            "10 0 0 0 345 67 89 12 20 0 3 0 987654\n"
        )
        self.assertEqual(BENCH.parse_proc_stat_ticks(line), (1001, 345, 67, 89, 12))
        with self.assertRaises(ValueError):
            BENCH.parse_proc_stat_ticks("malformed line without delimiter")
        with self.assertRaises(ValueError):
            BENCH.parse_proc_stat_ticks("123 (short) S 1 2 3")

    def test_summarize_series(self) -> None:
        empty = BENCH.summarize_series([])
        self.assertEqual(empty["n"], 0)
        self.assertIsNone(empty["median"])

        single = BENCH.summarize_series([42.5])
        self.assertEqual(
            single,
            {
                "n": 1,
                "min": 42.5,
                "median": 42.5,
                "p95": 42.5,
                "max": 42.5,
                "spread": 0.0,
            },
        )

        series = BENCH.summarize_series([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertEqual(series["n"], 5)
        self.assertEqual(series["min"], 10.0)
        self.assertEqual(series["median"], 30.0)
        self.assertEqual(series["p95"], 48.0)
        self.assertEqual(series["max"], 50.0)
        self.assertEqual(series["spread"], 40.0)

    def test_compare_series_verdicts(self) -> None:
        prev = BENCH.summarize_series([100.0, 102.0, 104.0])  # median=102, spread=4
        faster = BENCH.summarize_series([80.0, 82.0, 84.0])  # median=82, spread=4
        slower = BENCH.summarize_series([120.0, 122.0, 124.0])  # median=122, spread=4
        noisy = BENCH.summarize_series([103.0, 105.0, 107.0])  # delta=+3 <= spread=4

        res_faster = BENCH.compare_series(prev, faster, lower_is_better=True)
        self.assertEqual(res_faster["verdict"], "faster")
        self.assertEqual(res_faster["delta"], -20.0)
        self.assertIsNone(res_faster["reason"])

        res_slower = BENCH.compare_series(prev, slower, lower_is_better=True)
        self.assertEqual(res_slower["verdict"], "slower")
        self.assertEqual(res_slower["delta"], 20.0)
        self.assertIsNone(res_slower["reason"])

        res_noisy = BENCH.compare_series(prev, noisy, lower_is_better=True)
        self.assertEqual(res_noisy["verdict"], "no_measurable_difference")
        self.assertIsNone(res_noisy["reason"])

        res_lower = BENCH.compare_series(
            prev, faster, lower_is_better=True, kind="quantity"
        )
        self.assertEqual(res_lower["verdict"], "lower")

        res_higher = BENCH.compare_series(prev, slower, lower_is_better=False)
        self.assertEqual(res_higher["verdict"], "higher")

        res_err = BENCH.compare_series(prev, faster, curr_errors=1)
        self.assertEqual(res_err["verdict"], "inconclusive")

        res_unverified = BENCH.compare_series(prev, faster, verified=False)
        self.assertEqual(res_unverified["verdict"], "inconclusive")

        # Require n >= 3 per candidate so n=1 (zero spread) and n=2 stay inconclusive.
        prev_one = BENCH.summarize_series([100.0])
        curr_one = BENCH.summarize_series([50.0])
        res_n1 = BENCH.compare_series(prev_one, curr_one, lower_is_better=True)
        self.assertEqual(res_n1["verdict"], "inconclusive")
        self.assertIn("fewer than 3", res_n1["reason"])

        prev_two = BENCH.summarize_series([100.0, 101.0])
        curr_two = BENCH.summarize_series([50.0, 51.0])
        res_n2 = BENCH.compare_series(prev_two, curr_two, lower_is_better=True)
        self.assertEqual(res_n2["verdict"], "inconclusive")
        self.assertIn("fewer than 3", res_n2["reason"])

        res_mixed_n = BENCH.compare_series(prev, curr_two, lower_is_better=True)
        self.assertEqual(res_mixed_n["verdict"], "inconclusive")
        self.assertIn("fewer than 3", res_mixed_n["reason"])

    def test_compute_cede_sizing_vmm_scoped_fallback_and_page_cache(self) -> None:
        lazy = BENCH.compute_cede_sizing(
            guest_memory_mib=2048,
            current_overhead_mib=512,
            observed_vmm_peak_mib=220.0,
            observed_total_peak_mib=260.0,
            safety_margin_pct=15.0,
        )
        self.assertEqual(lazy["guest_memory_mib"], 2048)
        self.assertEqual(lazy["current_vmm_overhead_mib"], 512)
        self.assertEqual(lazy["current_need_mib"], 2560)
        self.assertEqual(lazy["current_limit_mib"], 2560)
        self.assertEqual(lazy["observed_vmm_peak_max_mib"], 220.0)
        self.assertEqual(lazy["observed_total_peak_max_mib"], 260.0)
        self.assertEqual(lazy["observed_overhead_over_guest_mib"], 0.0)
        self.assertEqual(lazy["sizing_basis"], "vmm_peak")
        self.assertEqual(lazy["recommended_need_mib"], 253)
        self.assertEqual(lazy["recommended_limit_mib"], 2637)
        self.assertFalse(lazy["exceeds_current_limit"])
        self.assertEqual(lazy["cede_run_flags"], "--need-mib 253 --limit-mib 2637")
        self.assertIn("lazily allocated", lazy["note"])
        self.assertIn("page cache", lazy["note"].lower())

        # Daemon memory pushing total past current_limit_mib must not trip VMM-scoped limit.
        daemon_pushed = BENCH.compute_cede_sizing(
            guest_memory_mib=2048,
            current_overhead_mib=512,
            observed_vmm_peak_mib=2550.0,
            observed_total_peak_mib=2620.0,
            safety_margin_pct=15.0,
        )
        self.assertFalse(daemon_pushed["exceeds_current_limit"])
        self.assertEqual(daemon_pushed["recommended_need_mib"], 2933)
        self.assertEqual(daemon_pushed["observed_total_peak_max_mib"], 2620.0)

        exceeded = BENCH.compute_cede_sizing(
            guest_memory_mib=2048,
            current_overhead_mib=512,
            observed_vmm_peak_mib=2700.0,
            observed_total_peak_mib=2760.0,
            safety_margin_pct=15.0,
        )
        self.assertEqual(exceeded["observed_overhead_over_guest_mib"], 652.0)
        self.assertTrue(exceeded["exceeds_current_limit"])
        self.assertEqual(exceeded["recommended_need_mib"], 3105)
        self.assertEqual(exceeded["recommended_limit_mib"], 3105)
        self.assertEqual(exceeded["cede_run_flags"], "--need-mib 3105 --limit-mib 3105")
        self.assertIn("exceeded", exceeded["note"].lower())
        self.assertIn("page cache", exceeded["note"].lower())

        # Non-Linux / missing VMM peak falls back to total peak and documents it.
        fallback = BENCH.compute_cede_sizing(
            guest_memory_mib=2048,
            current_overhead_mib=512,
            observed_vmm_peak_mib=0.0,
            observed_total_peak_mib=300.0,
            safety_margin_pct=15.0,
        )
        self.assertEqual(fallback["sizing_basis"], "total_peak_fallback")
        self.assertEqual(fallback["recommended_need_mib"], 345)
        self.assertFalse(fallback["exceeds_current_limit"])
        self.assertIn("fell back", fallback["note"].lower())
        self.assertIn("page cache", fallback["note"].lower())

    def test_populate_baseline_workspace_writes_script_mode_0644(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline"
            BENCH.populate_baseline_workspace(baseline)
            mode = stat.S_IMODE((baseline / "script.sh").stat().st_mode)
            self.assertEqual(mode, 0o644)

    def test_aggregate_report_excludes_failed_samples_and_formats_errors(self) -> None:
        dummy_args = argparse.Namespace(
            iterations=3,
            warmup=1,
            os="linux",
            boot_json=None,
            templates_dir=Path("/var/tmp/gantry/templates"),
            vcpus=2,
            memory_mib=2048,
            admission="fallback-host",
            cede_bin="cede",
            clone_policy="reflink-only",
            ttl_secs=300,
            exec_cmd="printf gantry-bench-ok",
            expected_exec_substr="gantry-bench-ok",
            current_overhead_mib=512,
            safety_margin_pct=15.0,
            no_cgroup=True,
        )
        candidates_info = {
            "broken": {"path": "/bin/true", "admission": "fallback-host"},
            "healthy": {"path": "/bin/true", "admission": "fallback-host"},
        }

        def make_sample(
            *,
            step: int,
            phase: str,
            rnd: int,
            cand: str,
            ok: bool,
            verified: bool,
            cleanup_ok: bool = True,
            retained_dir: str | None = None,
            errors: list[str] | None = None,
            vmm_mib: float = 200.0,
            total_mib: float = 240.0,
            daemon_mib: float = 40.0,
            cpu_ms: float = 50.0,
        ) -> dict[str, object]:
            return {
                "step": step,
                "phase": phase,
                "round": rnd,
                "candidate": cand,
                "admission": "fallback-host",
                "ok": ok,
                "verified": verified,
                "cleanup_ok": cleanup_ok,
                "retained_dir": retained_dir,
                "errors": list(errors or []),
                "ops": {
                    "boot": {
                        "wall_ms": 120.0,
                        "ok": ok,
                        "verified": verified,
                    }
                },
                "telemetry": {
                    "memory_source": "proc_rss_sampler",
                    "total_peak_memory_mib": total_mib,
                    "vmm_peak_memory_mib": vmm_mib,
                    "daemon_peak_memory_mib": daemon_mib,
                    "total_cpu_ms": cpu_ms,
                    "loadavg_1m_max": 0.5,
                },
            }

        # Case 1: Only failed/unverified candidate -> cede_sizing is None everywhere.
        failed_only_samples = [
            make_sample(
                step=0,
                phase="warmup",
                rnd=0,
                cand="broken",
                ok=False,
                verified=False,
                errors=["boot failed (exit 75): IoPressure warmup"],
                vmm_mib=0.0,
                total_mib=35.0,
                daemon_mib=35.0,
                cpu_ms=10.0,
            ),
            make_sample(
                step=1,
                phase="measured",
                rnd=0,
                cand="broken",
                ok=False,
                verified=False,
                cleanup_ok=False,
                retained_dir="/var/tmp/gb-test/i001",
                errors=[
                    "boot failed (exit 75): IoPressure",
                    "cleanup destroy failed: timeout",
                ],
                vmm_mib=0.0,
                total_mib=35.0,
                daemon_mib=35.0,
                cpu_ms=12.0,
            ),
        ]
        failed_report = BENCH.aggregate_report(
            candidates_info={"broken": candidates_info["broken"]},
            interleave_order=["broken"],
            selected_ops=["boot"],
            schedule=[("warmup", 0, "broken"), ("measured", 0, "broken")],
            samples=failed_only_samples,
            args=dummy_args,
            template_name="linux",
            cgroup_available=False,
            systemd_run_used=False,
        )
        broken_summary = failed_report["candidates"]["broken"]
        self.assertIsNone(broken_summary["cede_sizing"])
        self.assertIsNone(failed_report["cede_sizing"])
        self.assertEqual(broken_summary["telemetry"]["total_peak_memory_mib"]["n"], 0)
        self.assertEqual(broken_summary["telemetry"]["vmm_peak_memory_mib"]["n"], 0)
        self.assertEqual(broken_summary["telemetry"]["daemon_peak_memory_mib"]["n"], 0)
        self.assertEqual(broken_summary["telemetry"]["total_cpu_ms"]["n"], 0)

        text = BENCH.format_text_report(failed_report)
        self.assertIn("no verified samples; no sizing recommendation", text)
        self.assertNotIn("--need-mib 0", text)
        self.assertNotIn("--need-mib 35", text)
        self.assertIn("boot failed (exit 75): IoPressure warmup", text)
        self.assertIn("boot failed (exit 75): IoPressure", text)
        self.assertIn("cleanup destroy failed: timeout", text)
        self.assertIn("/var/tmp/gb-test/i001", text)

        # Case 2: Failed candidate with huge bogus peak must not contaminate overall sizing.
        mixed_samples = [
            make_sample(
                step=0,
                phase="measured",
                rnd=0,
                cand="broken",
                ok=False,
                verified=False,
                errors=["boot failed (exit 75): IoPressure"],
                vmm_mib=4000.0,
                total_mib=4100.0,
                daemon_mib=100.0,
                cpu_ms=999.0,
            ),
            make_sample(
                step=1,
                phase="measured",
                rnd=0,
                cand="healthy",
                ok=True,
                verified=True,
                vmm_mib=200.0,
                total_mib=240.0,
                daemon_mib=40.0,
                cpu_ms=50.0,
            ),
        ]
        mixed_report = BENCH.aggregate_report(
            candidates_info=candidates_info,
            interleave_order=["broken", "healthy"],
            selected_ops=["boot"],
            schedule=[("measured", 0, "broken"), ("measured", 0, "healthy")],
            samples=mixed_samples,
            args=dummy_args,
            template_name="linux",
            cgroup_available=False,
            systemd_run_used=False,
        )
        self.assertIsNone(mixed_report["candidates"]["broken"]["cede_sizing"])
        self.assertIsNotNone(mixed_report["candidates"]["healthy"]["cede_sizing"])
        self.assertIsNotNone(mixed_report["cede_sizing"])
        self.assertEqual(
            mixed_report["cede_sizing"]["observed_vmm_peak_max_mib"], 200.0
        )
        self.assertEqual(mixed_report["cede_sizing"]["recommended_need_mib"], 230)

    def test_resolve_default_work_dir_avoids_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_var_tmp = Path(tmp) / "var_tmp"
            fake_var_tmp.mkdir()
            chosen = BENCH.resolve_default_work_dir(
                explicit=None,
                env={"TMPDIR": "/tmp"},
                var_tmp=fake_var_tmp,
            )
            self.assertEqual(chosen, fake_var_tmp.resolve())

            custom = Path(tmp) / "custom"
            custom.mkdir()
            chosen_env = BENCH.resolve_default_work_dir(
                explicit=None,
                env={"TMPDIR": str(custom)},
                var_tmp=fake_var_tmp,
            )
            self.assertEqual(chosen_env, custom.resolve())


class BenchEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        base_tmp = "/var/tmp" if Path("/var/tmp").is_dir() else None
        self.tempdir = tempfile.TemporaryDirectory(
            prefix="gantry-bench-test-", dir=base_tmp
        )
        self.root = Path(self.tempdir.name)
        self.fake_gantry = write_executable(
            self.root / "fake-gantry", FAKE_GANTRY_SCRIPT
        )
        self.fake_cede = write_executable(self.root / "fake-cede", FAKE_CEDE_SCRIPT)
        self.templates_dir = self.root / "templates"
        self.templates_dir.mkdir()

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def assert_no_leaked_pids(self, pid_log: Path) -> None:
        if not pid_log.exists():
            return
        pids = [
            int(line.strip())
            for line in pid_log.read_text(encoding="utf-8").splitlines()
            if line.strip().isdigit()
        ]
        self.assertGreater(
            len(pids), 0, "expected stand-in daemon/VMM PIDs to be recorded"
        )
        leaked = [pid for pid in pids if is_pid_alive(pid)]
        self.assertEqual(leaked, [], f"leaked child processes still running: {leaked}")

    def test_e2e_interleaved_prev_vs_current(self) -> None:
        work_dir = self.root / "work"
        work_dir.mkdir()
        pid_log = self.root / "pids.log"
        json_out = self.root / "report.json"

        prev_bin = make_wrapper_executable(
            self.root / "gantry-prev",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )
        curr_bin = make_wrapper_executable(
            self.root / "gantry-current",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"prev={prev_bin}",
                "--candidate",
                f"current={curr_bin}",
                "--interleave",
                "prev,current",
                "--iterations",
                "3",
                "--warmup",
                "1",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"bench failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )
        self.assertTrue(json_out.is_file())

        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "gantry.bench/v1")
        self.assertTrue(report["overall"]["ok"])
        self.assertEqual(report["overall"]["measured_total"], 6)
        self.assertEqual(report["overall"]["measured_failed"], 0)
        self.assertEqual(report["overall"]["measured_unverified"], 0)

        # Verify warmup + AB/BA counterbalanced round schedule.
        expected_pairs = [
            ("warmup", "prev"),
            ("warmup", "current"),
            ("measured", "prev"),
            ("measured", "current"),
            ("measured", "current"),
            ("measured", "prev"),
            ("measured", "prev"),
            ("measured", "current"),
        ]
        actual_pairs = [(s["phase"], s["candidate"]) for s in report["samples"]]
        self.assertEqual(actual_pairs, expected_pairs)

        for sample in report["samples"]:
            self.assertTrue(sample["ok"], f"sample failed: {sample['errors']}")
            self.assertTrue(sample["verified"])
            self.assertTrue(sample["cleanup_ok"])
            for op in ("boot", "exec", "diff"):
                self.assertIn(op, sample["ops"])
                self.assertTrue(sample["ops"][op]["ok"])
                self.assertTrue(sample["ops"][op]["verified"])
                self.assertGreater(sample["ops"][op]["wall_ms"], 0.0)
            self.assertGreater(sample["ops"]["diff"]["diff_bytes"], 0)

            tel = sample["telemetry"]
            self.assertGreater(tel["total_cpu_ms"], 0.0)
            self.assertGreater(tel["total_peak_memory_mib"], 10.0)
            self.assertGreater(tel["vmm_peak_memory_mib"], 10.0)
            if sys.platform == "linux":
                self.assertIsNotNone(tel["loadavg_1m_max"])
                self.assertGreaterEqual(tel["loadavg_1m_max"], 0.0)

        self.assertEqual(len(report["comparisons"]), 1)
        cmp_entry = report["comparisons"][0]
        self.assertEqual(cmp_entry["baseline"], "prev")
        self.assertEqual(cmp_entry["candidate"], "current")
        for metric in (
            "boot_ms",
            "exec_ms",
            "diff_ms",
            "total_cpu_ms",
            "total_peak_memory_mib",
        ):
            self.assertIn(metric, cmp_entry["metrics"])
            self.assertNotEqual(cmp_entry["metrics"][metric]["verdict"], "inconclusive")

        sizing = report["candidates"]["current"]["cede_sizing"]
        self.assertIn("--need-mib", sizing["cede_run_flags"])
        self.assertIn("--limit-mib", sizing["cede_run_flags"])
        self.assertGreater(sizing["recommended_need_mib"], 0)
        self.assertGreaterEqual(
            sizing["recommended_limit_mib"], sizing["recommended_need_mib"]
        )

        # Temp work directory cleaned up completely and zero leaked processes.
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

    def test_e2e_simulated_cede_mode(self) -> None:
        work_dir = self.root / "work-cede"
        work_dir.mkdir()
        pid_log = self.root / "pids-cede.log"
        json_out = self.root / "report-cede.json"
        vmm_pid_file = self.root / "cede-vmm.pid"

        fake_cgroup = self.root / "fake-cede-scope"
        fake_cgroup.mkdir()
        (fake_cgroup / "memory.peak").write_text("41943040\n", encoding="utf-8")
        (fake_cgroup / "cpu.stat").write_text(
            "usage_usec 85000\nuser_usec 60000\nsystem_usec 25000\n",
            encoding="utf-8",
        )

        gantry_cede = make_wrapper_executable(
            self.root / "gantry-cede",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_CEDE_JOB_ID": "cede-job-test-01",
                "FAKE_CEDE_VMM_PID_FILE": str(vmm_pid_file),
            },
        )
        cede_wrapper = make_wrapper_executable(
            self.root / "cede-wrap",
            self.fake_cede,
            {
                "FAKE_CEDE_CGROUP_DIR": str(fake_cgroup),
                "FAKE_CEDE_VMM_PID_FILE": str(vmm_pid_file),
            },
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--interleave",
                f"cede_cand={gantry_cede}",
                "--admission",
                "cede",
                "--cede-bin",
                str(cede_wrapper),
                "--iterations",
                "2",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"cede mode bench failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )
        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertTrue(report["overall"]["ok"])
        self.assertEqual(len(report["samples"]), 2)
        for sample in report["samples"]:
            self.assertEqual(sample["cede_job_id"], "cede-job-test-01")
            self.assertEqual(sample["cede_scope_cgroup"], str(fake_cgroup))
            tel = sample["telemetry"]
            self.assertEqual(tel["cede_vmm_cgroup_memory_peak_bytes"], 41943040)
            self.assertEqual(tel["cede_vmm_cgroup_cpu_usage_usec"], 85000)
            self.assertGreaterEqual(tel["vmm_peak_memory_mib"], 40.0)
            self.assertGreaterEqual(tel["total_cpu_ms"], 85.0)

        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

    def test_e2e_candidate_admission_override_and_json_stdout(self) -> None:
        work_dir = self.root / "work-adm"
        work_dir.mkdir()
        pid_log = self.root / "pids-adm.log"

        cand_a = make_wrapper_executable(
            self.root / "gantry-direct",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )
        cand_b = make_wrapper_executable(
            self.root / "gantry-cede-adm",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"direct={cand_a}",
                "--candidate",
                f"cedemode={cand_b}",
                "--candidate-admission",
                "cedemode=cede",
                "--ops",
                "exec",
                "--iterations",
                "1",
                "--no-cgroup",
                "--json",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"bench --json failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
        )
        report = json.loads(proc.stdout)
        self.assertEqual(report["config"]["ops"], ["exec"])
        self.assertEqual(
            report["config"]["candidates"]["direct"]["admission"], "fallback-host"
        )
        self.assertEqual(
            report["config"]["candidates"]["cedemode"]["admission"], "cede"
        )
        for sample in report["samples"]:
            self.assertEqual(list(sample["ops"].keys()), ["exec"])
            self.assertTrue(sample["ops"]["exec"]["verified"])
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

    def test_e2e_unverified_exec_and_empty_diff_fail_with_inconclusive(self) -> None:
        work_dir = self.root / "work-fail"
        work_dir.mkdir()
        pid_log = self.root / "pids-fail.log"
        json_out = self.root / "report-fail.json"

        good_bin = make_wrapper_executable(
            self.root / "gantry-good",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )
        bad_exec_bin = make_wrapper_executable(
            self.root / "gantry-bad-exec",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_BAD_EXEC": "1",
            },
        )

        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--interleave",
                f"prev={good_bin},current={bad_exec_bin}",
                "--iterations",
                "1",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(json_out.is_file())
        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(report["overall"]["ok"])
        self.assertEqual(report["candidates"]["prev"]["error_count"], 0)
        self.assertEqual(report["candidates"]["current"]["error_count"], 1)
        self.assertFalse(report["candidates"]["current"]["all_verified"])
        self.assertEqual(
            report["comparisons"][0]["metrics"]["exec_ms"]["verdict"],
            "inconclusive",
        )
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

        # Also verify empty diff triggers exit 1 and writes --json-out.
        json_out_diff = self.root / "report-empty-diff.json"
        empty_diff_bin = make_wrapper_executable(
            self.root / "gantry-empty-diff",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_EMPTY_DIFF": "1",
            },
        )
        proc_diff = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"broken={empty_diff_bin}",
                "--ops",
                "diff",
                "--iterations",
                "1",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out_diff),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc_diff.returncode, 1)
        report_diff = json.loads(json_out_diff.read_text(encoding="utf-8"))
        self.assertFalse(report_diff["overall"]["ok"])
        self.assertEqual(report_diff["candidates"]["broken"]["error_count"], 1)
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

        # Also verify non-zero exec exit triggers exit 1 and writes --json-out.
        json_out_exit = self.root / "report-exec-nonzero.json"
        nonzero_bin = make_wrapper_executable(
            self.root / "gantry-exec-nonzero",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_EXEC_EXIT_1": "1",
            },
        )
        proc_nz = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"failing={nonzero_bin}",
                "--ops",
                "boot,exec",
                "--iterations",
                "1",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out_exit),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc_nz.returncode, 1)
        report_nz = json.loads(json_out_exit.read_text(encoding="utf-8"))
        self.assertFalse(report_nz["overall"]["ok"])
        self.assertEqual(report_nz["candidates"]["failing"]["error_count"], 1)
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

    def test_cli_usage_errors_exit_2(self) -> None:
        proc_zero = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"a={self.fake_gantry}",
                "--iterations",
                "0",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_zero.returncode, 2)

        proc_missing = subprocess.run(
            [sys.executable, str(BENCH_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_missing.returncode, 2)

        boot_file = self.root / "boot.json"
        boot_file.write_text("{}", encoding="utf-8")
        proc_mutex = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"a={self.fake_gantry}",
                "--template",
                "linux",
                "--boot-json",
                str(boot_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_mutex.returncode, 2)

        # Reject --os windows whenever exec or diff is requested.
        for extra_args in (
            ["--os", "windows"],
            ["--os", "windows", "--ops", "exec"],
            ["--os", "windows", "--ops", "diff"],
        ):
            proc_win = subprocess.run(
                [
                    sys.executable,
                    str(BENCH_PATH),
                    "--candidate",
                    f"a={self.fake_gantry}",
                    *extra_args,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc_win.returncode, 2, f"expected exit 2 for {extra_args}"
            )
            self.assertIn("windows", proc_win.stderr.lower())

        # Reject unwritable --json-out before running any iterations.
        pid_log = self.root / "pids-unwritable.log"
        cand_bin = make_wrapper_executable(
            self.root / "gantry-unwritable",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )
        bad_parent_file = self.root / "not-a-dir"
        bad_parent_file.write_text("file", encoding="utf-8")
        proc_bad_out = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"a={cand_bin}",
                "--iterations",
                "1",
                "--json-out",
                str(bad_parent_file / "report.json"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_bad_out.returncode, 2)
        self.assertFalse(pid_log.exists())

        out_dir = self.root / "existing-dir"
        out_dir.mkdir()
        proc_dir_out = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"a={cand_bin}",
                "--iterations",
                "1",
                "--json-out",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_dir_out.returncode, 2)
        self.assertFalse(pid_log.exists())

    def test_e2e_retains_iter_dir_on_destroy_failure(self) -> None:
        work_dir = self.root / "work-retain"
        work_dir.mkdir()
        pid_log = self.root / "pids-retain.log"
        json_out = self.root / "report-retain.json"

        fail_destroy_bin = make_wrapper_executable(
            self.root / "gantry-fail-destroy",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_FAIL_DESTROY": "1",
            },
        )
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(BENCH_PATH),
                    "--candidate",
                    f"broken={fail_destroy_bin}",
                    "--ops",
                    "boot",
                    "--iterations",
                    "1",
                    "--no-cgroup",
                    "--templates-dir",
                    str(self.templates_dir),
                    "--work-dir",
                    str(work_dir),
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertTrue(json_out.is_file())

            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertFalse(report["overall"]["ok"])
            sample = report["samples"][0]
            self.assertFalse(sample["cleanup_ok"])
            self.assertFalse(sample["ok"])
            retained_str = sample["retained_dir"]
            self.assertIsInstance(retained_str, str)
            retained_path = Path(retained_str)
            self.assertTrue(retained_path.is_dir())

            lease_id = sample["lease_id"]
            self.assertIsNotNone(lease_id)
            lease_file = retained_path / "s" / "leases" / f"{lease_id}.json"
            self.assertTrue(lease_file.is_file())
            lease_data = json.loads(lease_file.read_text(encoding="utf-8"))
            self.assertEqual(lease_data["lease_id"], lease_id)
            self.assertEqual(lease_data["state"], "ready")

            daemon_log = retained_path / "w" / "daemon.log"
            self.assertTrue(daemon_log.is_file())
            self.assertGreater(len(daemon_log.read_text(encoding="utf-8").strip()), 0)

            self.assertIn(retained_str, proc.stderr)
            self.assertIn(retained_str, proc.stdout)
            self.assertIn("simulated destroy failure", proc.stdout)
            self.assertIn("no verified samples; no sizing recommendation", proc.stdout)
            self.assertIsNone(report["candidates"]["broken"]["cede_sizing"])
            self.assertIsNone(report["cede_sizing"])
            self.assert_no_leaked_pids(pid_log)
        finally:
            if work_dir.exists():
                shutil.rmtree(work_dir, ignore_errors=True)

    def test_e2e_boot_failure_prints_error_and_omits_sizing(self) -> None:
        work_dir = self.root / "work-iopressure"
        work_dir.mkdir()
        pid_log = self.root / "pids-iopressure.log"
        json_out = self.root / "report-iopressure.json"

        fail_boot_bin = make_wrapper_executable(
            self.root / "gantry-fail-boot",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_FAIL_BOOT": "1",
                "FAKE_GANTRY_FAIL_BOOT_CODE": "75",
                "FAKE_GANTRY_FAIL_BOOT_ERROR": "IoPressure: host storage busy",
            },
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"pressured={fail_boot_bin}",
                "--ops",
                "boot",
                "--iterations",
                "1",
                "--warmup",
                "1",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("IoPressure: host storage busy", proc.stdout)
        self.assertIn("exit 75", proc.stdout)
        self.assertIn("no verified samples; no sizing recommendation", proc.stdout)

        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertIsNone(report["candidates"]["pressured"]["cede_sizing"])
        self.assertIsNone(report["cede_sizing"])
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

    def test_find_unreleased_state_detects_leftover_records(self) -> None:
        state_dir = self.root / "state-check"
        leases_dir = state_dir / "leases"
        runtime_dir = state_dir / "runtime" / "l_abc"
        leases_dir.mkdir(parents=True)
        runtime_dir.mkdir(parents=True)

        released = leases_dir / "l_done.json"
        released.write_text(json.dumps({"lease_id": "l_done", "state": "released"}))
        self.assertEqual(BENCH.find_unreleased_state(state_dir), [])

        destroying = leases_dir / "l_dead.json"
        destroying.write_text(json.dumps({"lease_id": "l_dead", "state": "destroying"}))
        findings = BENCH.find_unreleased_state(state_dir)
        self.assertEqual(len(findings), 1)
        self.assertIn("l_dead.json", findings[0])
        self.assertIn("destroying", findings[0])

        destroying.write_text("{corrupt", encoding="utf-8")
        self.assertIn(
            "unreadable lease l_dead.json", BENCH.find_unreleased_state(state_dir)[0]
        )
        destroying.unlink()

        tmp_file = leases_dir / ".l_tmp.tmp"
        tmp_file.write_text("partial", encoding="utf-8")
        self.assertEqual(
            BENCH.find_unreleased_state(state_dir),
            ["temp lease file .l_tmp.tmp"],
        )
        tmp_file.unlink()

        (runtime_dir / ".instance.json").write_text("{}", encoding="utf-8")
        self.assertEqual(
            BENCH.find_unreleased_state(state_dir),
            ["runtime marker l_abc/.instance.json"],
        )

    def test_e2e_failed_boot_leaving_destroying_lease_retains_iter_dir(self) -> None:
        work_dir = self.root / "work-boot-retain"
        work_dir.mkdir()
        pid_log = self.root / "pids-boot-retain.log"
        json_out = self.root / "report-boot-retain.json"

        fail_boot_bin = make_wrapper_executable(
            self.root / "gantry-fail-boot-destroying",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_FAIL_BOOT": "1",
                "FAKE_GANTRY_FAIL_BOOT_CODE": "3",
                "FAKE_GANTRY_FAIL_BOOT_ERROR": (
                    "teardown of lease l_dead is not proven and will be retried"
                ),
                "FAKE_GANTRY_LEAVE_LEASE_STATE": "destroying",
                "FAKE_GANTRY_LEAVE_LEASE_ID": "l_dead",
            },
        )
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(BENCH_PATH),
                    "--candidate",
                    f"undetermined={fail_boot_bin}",
                    "--ops",
                    "boot",
                    "--iterations",
                    "1",
                    "--no-cgroup",
                    "--templates-dir",
                    str(self.templates_dir),
                    "--work-dir",
                    str(work_dir),
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(json_out.read_text(encoding="utf-8"))
            sample = report["samples"][0]
            self.assertIsNone(sample["lease_id"])
            self.assertFalse(sample["cleanup_ok"])
            retained_str = sample["retained_dir"]
            self.assertIsInstance(retained_str, str)
            retained_path = Path(retained_str)
            self.assertTrue(retained_path.is_dir())
            lease_file = retained_path / "s" / "leases" / "l_dead.json"
            self.assertTrue(lease_file.is_file())
            self.assertEqual(
                json.loads(lease_file.read_text(encoding="utf-8"))["state"],
                "destroying",
            )
            self.assertTrue((retained_path / "w" / "daemon.log").is_file())
            self.assertIn(retained_str, proc.stderr)
            self.assertIn(retained_str, proc.stdout)
            self.assertIn("teardown of lease l_dead is not proven", proc.stdout)
            self.assertIn("l_dead.json", proc.stdout)
            self.assertIsNone(report["candidates"]["undetermined"]["cede_sizing"])
            self.assert_no_leaked_pids(pid_log)
        finally:
            if work_dir.exists():
                shutil.rmtree(work_dir, ignore_errors=True)

    def test_e2e_diff_missing_mode_change_fails_verification(self) -> None:
        work_dir = self.root / "work-nomode"
        work_dir.mkdir()
        pid_log = self.root / "pids-nomode.log"
        json_out = self.root / "report-nomode.json"

        no_mode_bin = make_wrapper_executable(
            self.root / "gantry-no-mode-diff",
            self.fake_gantry,
            {
                "FAKE_GANTRY_PID_LOG": str(pid_log),
                "FAKE_GANTRY_DROP_MODE_DIFF": "1",
            },
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"nomode={no_mode_bin}",
                "--ops",
                "diff",
                "--iterations",
                "1",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
                "--json-out",
                str(json_out),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("new mode 100755", proc.stdout)
        report = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertFalse(report["samples"][0]["ops"]["diff"]["verified"])
        self.assertIsNone(report["candidates"]["nomode"]["cede_sizing"])
        self.assertEqual(list(work_dir.iterdir()), [])
        self.assert_no_leaked_pids(pid_log)

    def test_e2e_sigterm_runs_teardown_and_leaves_no_leaked_pids(self) -> None:
        work_dir = self.root / "work-sigterm"
        work_dir.mkdir()
        pid_log = self.root / "pids-sigterm.log"

        slow_bin = make_wrapper_executable(
            self.root / "gantry-slow-exec",
            self.fake_gantry,
            {"FAKE_GANTRY_PID_LOG": str(pid_log)},
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                str(BENCH_PATH),
                "--candidate",
                f"slow={slow_bin}",
                "--ops",
                "boot,exec",
                "--exec-cmd",
                "sleep 1.5; printf gantry-bench-ok",
                "--iterations",
                "3",
                "--no-cgroup",
                "--templates-dir",
                str(self.templates_dir),
                "--work-dir",
                str(work_dir),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if pid_log.exists():
                    lines = [
                        ln.strip()
                        for ln in pid_log.read_text(encoding="utf-8").splitlines()
                        if ln.strip().isdigit()
                    ]
                    if len(lines) >= 2:
                        break
                self.assertIsNone(
                    proc.poll(),
                    "bench exited before spawning daemon and VMM worker",
                )
                time.sleep(0.05)
            else:
                self.fail("timed out waiting for daemon and VMM worker to start")

            time.sleep(0.1)
            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=20)
            self.assertEqual(
                proc.returncode,
                128 + int(signal.SIGTERM),
                f"unexpected returncode on SIGTERM; stderr:\n{stderr}",
            )
            self.assertEqual(
                list(work_dir.iterdir()),
                [],
                f"expected clean work_dir after SIGTERM; stderr:\n{stderr}",
            )
            self.assert_no_leaked_pids(pid_log)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
