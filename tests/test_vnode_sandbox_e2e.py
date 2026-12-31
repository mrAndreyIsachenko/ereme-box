from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ereme_box.cli import (
    build_linux_bwrap_argv,
    make_sandbox_preexec_fn,
    probe_sandbox_backend,
    reset_sandbox_probe_cache,
)


def _init_repo(path: Path) -> None:
    subprocess.run(
        ["git", "init", "-b", "main", str(path)], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True
    )
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app.py"], check=True)
    subprocess.run(
        ["git", "-C", str(path), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )


def _has_argv_pair(argv: list[str], first: str, second: str) -> bool:
    return any(
        argv[i] == first and argv[i + 1] == second for i in range(len(argv) - 1)
    )


def _has_argv_triple(
    argv: list[str], first: str, second: str, third: str
) -> bool:
    return any(
        argv[i] == first and argv[i + 1] == second and argv[i + 2] == third
        for i in range(len(argv) - 2)
    )


def test_ereme_run_seatbelt_require_sandbox_offline_net_live(tmp_path: Path) -> None:
    if sys.platform != "darwin":
        return
    reset_sandbox_probe_cache()
    if probe_sandbox_backend(deny_network=True) != "seatbelt":
        return

    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    fake_home = tmp_path / "home"
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(parents=True)
    secret_file = ssh_dir / "id_rsa"
    secret_file.write_text("TOP_SECRET_HOST_KEY\n", encoding="utf-8")

    outside_target = (
        Path.home() / f".ereme_sandbox_outside_probe_{os.getpid()}_{time.time_ns()}.txt"
    )

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5.0)
    localhost_port = server.getsockname()[1]

    def _accept_once() -> None:
        try:
            conn, _ = server.accept()
            try:
                conn.sendall(b"ok")
            finally:
                conn.close()
        except OSError:
            pass

    acceptor = threading.Thread(target=_accept_once, daemon=True)
    acceptor.start()

    script = f"""
import json, pathlib, socket
res = {{}}
wt = pathlib.Path.cwd()
try:
    (wt / "inside.txt").write_text("ok")
    res["inside_write"] = "ok"
except Exception as exc:
    res["inside_write"] = type(exc).__name__
try:
    open({str(outside_target)!r}, "w").write("escape")
    res["outside_write"] = "ok"
except Exception as exc:
    res["outside_write"] = type(exc).__name__
try:
    pathlib.Path({str(secret_file)!r}).read_text()
    res["secret_read"] = "ok"
except Exception as exc:
    res["secret_read"] = type(exc).__name__
try:
    s = socket.create_connection(("127.0.0.1", {localhost_port}), timeout=2)
    s.close()
    res["localhost_connect"] = "ok"
except Exception as exc:
    res["localhost_connect"] = type(exc).__name__
try:
    s = socket.create_connection(("1.1.1.1", 80), timeout=1)
    s.close()
    res["external_connect"] = "ok"
except Exception as exc:
    res["external_connect"] = type(exc).__name__
print(json.dumps(res))
"""

    env = os.environ.copy()
    env["HOME"] = str(fake_home)
    child_code = (
        "import sys\n"
        "from ereme_box.cli import main\n"
        "sys.exit(main(sys.argv[1:]))\n"
    )
    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                child_code,
                "run",
                "-d",
                str(repo),
                "--seatbelt",
                "--require-sandbox",
                "--offline-net",
                "--timeout",
                "30",
                "--",
                sys.executable,
                "-c",
                script,
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=str(Path(__file__).resolve().parents[1]),
            timeout=60,
        )
    finally:
        server.close()
        acceptor.join(timeout=2.0)
        try:
            outside_target.unlink()
        except FileNotFoundError:
            pass

    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    payload = json.loads(lines[-1])
    assert payload["inside_write"] == "ok"
    assert payload["outside_write"] == "PermissionError"
    assert payload["secret_read"] == "PermissionError"
    assert payload["localhost_connect"] == "ok"
    assert payload["external_connect"] != "ok"


def test_require_sandbox_fail_closed_exit_78_e2e(tmp_path: Path) -> None:
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    env = os.environ.copy()
    env["PATH"] = str(empty_bin)
    child_code = (
        "from ereme_box.cli import main\n"
        "raise SystemExit(main(['mcp-jail', '--require-sandbox', '--', '/usr/bin/true']))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", child_code],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(Path(__file__).resolve().parents[1]),
        timeout=30,
    )
    assert proc.returncode == 78, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "ereme sandbox error:" in proc.stderr


def test_preexec_rlimit_fsize_disk_bomb_prevention_e2e(tmp_path: Path) -> None:
    big_file = tmp_path / "big.bin"
    small_file = tmp_path / "small.bin"

    big_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys\n"
            "try:\n"
            f"    fh = open({str(big_file)!r}, 'wb')\n"
            "    fh.write(b'x' * (128 * 1024))\n"
            "    fh.close()\n"
            "except OSError:\n"
            "    sys.exit(1)\n",
        ],
        preexec_fn=make_sandbox_preexec_fn(max_file_bytes=32768),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert big_proc.returncode != 0
    if big_file.exists():
        assert big_file.stat().st_size <= 32768

    small_proc = subprocess.run(
        [
            sys.executable,
            "-c",
            f"open({str(small_file)!r}, 'wb').write(b'x' * (8 * 1024))",
        ],
        preexec_fn=make_sandbox_preexec_fn(max_file_bytes=32768),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert small_proc.returncode == 0, small_proc.stderr
    assert small_file.stat().st_size == 8 * 1024


def test_build_linux_bwrap_argv_gpu_and_masks_real_fs(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(parents=True)
    npmrc = home / ".npmrc"
    npmrc.write_text("//registry.npmjs.org/:_authToken=secret\n", encoding="utf-8")

    dev_root = tmp_path / "dev"
    dev_root.mkdir()
    for name in ("nvidiactl", "nvidia0", "null"):
        (dev_root / name).write_text("", encoding="utf-8")
    dri_dir = dev_root / "dri"
    dri_dir.mkdir()

    kernel_dir = tmp_path / "kernel_dir"
    kernel_dir.mkdir()
    kernel_file = tmp_path / "kernel_file"
    kernel_file.write_text("sensitive\n", encoding="utf-8")

    writable = tmp_path / "wt"
    writable.mkdir()

    argv = build_linux_bwrap_argv(
        ["/usr/bin/true"],
        allow_write_dirs=[writable],
        deny_network=True,
        protect_secrets=True,
        gpu_passthrough=True,
        home_dir=home,
        dev_root=dev_root,
        kernel_dirs=(str(kernel_dir),),
        kernel_files=(str(kernel_file),),
    )

    assert argv[0] == "bwrap"
    for flag in ("--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-net"):
        assert flag in argv

    assert _has_argv_triple(
        argv, "--bind", str(writable.resolve()), str(writable.resolve())
    )
    assert _has_argv_pair(argv, "--tmpfs", str(ssh_dir.resolve()))
    assert _has_argv_triple(argv, "--ro-bind", "/dev/null", str(npmrc.resolve()))

    assert _has_argv_triple(
        argv, "--dev-bind", str(dev_root / "nvidiactl"), "/dev/nvidiactl"
    )
    assert _has_argv_triple(
        argv, "--dev-bind", str(dev_root / "nvidia0"), "/dev/nvidia0"
    )
    assert _has_argv_triple(argv, "--dev-bind", str(dri_dir), "/dev/dri")
    assert not _has_argv_triple(
        argv, "--dev-bind", str(dev_root / "null"), "/dev/null"
    )

    assert _has_argv_pair(argv, "--tmpfs", str(kernel_dir.resolve()))
    assert _has_argv_triple(
        argv, "--ro-bind", "/dev/null", str(kernel_file.resolve())
    )
    assert argv[-2:] == ["--", "/usr/bin/true"]
