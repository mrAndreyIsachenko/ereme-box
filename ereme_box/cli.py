"""Ephemeral git worktree + macOS Seatbelt sandbox execution."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path


def build_seatbelt_profile(allow_write_dirs: list[Path], deny_network: bool = False) -> str:
    """Build a macOS sandbox-exec SBPL profile restricting file writes to specific directories."""
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        '(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty"))',
        '(allow file-write* (subpath "/private/tmp") (subpath "/tmp") (subpath "/private/var/folders"))',
    ]
    for path in allow_write_dirs:
        resolved = str(path.resolve()).replace('"', '\\"')
        lines.append(f'(allow file-write* (subpath "{resolved}"))')
    if deny_network:
        lines.append("(deny network*)")
        lines.append('(allow network* (local ip "localhost:*"))')
    return "\n".join(lines) + "\n"


@dataclass
class BoxResult:
    exit_code: int
    duration_ms: float
    worktree_dir: str
    changed_files: list[str]
    diff: str
    stdout: str
    stderr: str


def run_in_ephemeral_worktree(
    repo_dir: Path,
    argv: list[str],
    *,
    use_seatbelt: bool = False,
    deny_network: bool = False,
    timeout: float = 300.0,
) -> BoxResult:
    repo = repo_dir.resolve()
    tmp_root = Path(tempfile.mkdtemp(prefix="ereme-box-"))
    wt_dir = tmp_root / "wt"
    sb_file = tmp_root / "policy.sb"

    subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "--detach", str(wt_dir), "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    t0 = time.monotonic()
    try:
        exec_argv = list(argv)
        if use_seatbelt and sys.platform == "darwin" and shutil.which("sandbox-exec"):
            sb_file.write_text(build_seatbelt_profile([wt_dir, tmp_root], deny_network=deny_network), encoding="utf-8")
            exec_argv = ["sandbox-exec", "-f", str(sb_file), *exec_argv]

        proc = subprocess.run(
            exec_argv,
            cwd=str(wt_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "EREME_BOX": "1", "TMPDIR": str(tmp_root)},
        )
        duration_ms = round((time.monotonic() - t0) * 1000.0, 1)

        subprocess.run(["git", "-C", str(wt_dir), "add", "-N", "."], capture_output=True, text=True)
        diff_proc = subprocess.run(["git", "-C", str(wt_dir), "diff"], capture_output=True, text=True)
        names_proc = subprocess.run(["git", "-C", str(wt_dir), "diff", "--name-only"], capture_output=True, text=True)
        changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
        return BoxResult(
            exit_code=proc.returncode,
            duration_ms=duration_ms,
            worktree_dir=str(wt_dir),
            changed_files=changed,
            diff=diff_proc.stdout,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    finally:
        subprocess.run(["git", "-C", str(repo), "worktree", "remove", "--force", str(wt_dir)], capture_output=True)
        shutil.rmtree(tmp_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ereme",
        description="Zero-dependency ephemeral git worktree & macOS Seatbelt sandbox runner.",
    )
    sub = parser.add_subparsers(dest="cmd")

    prof = sub.add_parser("profile", help="Print a macOS Seatbelt (.sb) write-isolation profile.")
    prof.add_argument("--allow-write", action="append", default=["."], help="Allowed writable directory")
    prof.add_argument("--deny-network", action="store_true", help="Deny outbound non-localhost network access")

    run_p = sub.add_parser("run", help="Execute a command inside a disposable detached git worktree.")
    run_p.add_argument("--repo", "-d", default=".", help="Target git repository (default: current directory)")
    run_p.add_argument("--seatbelt", action="store_true", help="Enforce macOS sandbox-exec write confinement")
    run_p.add_argument("--deny-network", action="store_true", help="Block non-localhost network under --seatbelt")
    run_p.add_argument("--keep-patch", default=None, help="Save captured unified diff to file before cleanup")
    run_p.add_argument("--timeout", type=float, default=300.0, help="Command timeout in seconds")
    run_p.add_argument("--json", action="store_true", help="Emit JSON result summary")
    run_p.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (after --)")

    args = parser.parse_args(argv)
    if args.cmd == "profile":
        print(build_seatbelt_profile([Path(p) for p in args.allow_write], deny_network=args.deny_network), end="")
        return 0

    if args.cmd == "run":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            run_p.error("Provide a command after `--`, e.g.: ereme run -- pytest -q")
        res = run_in_ephemeral_worktree(
            Path(args.repo),
            cmd,
            use_seatbelt=args.seatbelt,
            deny_network=args.deny_network,
            timeout=args.timeout,
        )
        if args.keep_patch and res.diff:
            Path(args.keep_patch).write_text(res.diff, encoding="utf-8")
        if args.json:
            print(json.dumps(asdict(res), indent=2))
        else:
            if res.stdout:
                sys.stdout.write(res.stdout)
            if res.stderr:
                sys.stderr.write(res.stderr)
        return res.exit_code

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
