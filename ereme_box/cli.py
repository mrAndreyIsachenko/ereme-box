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
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ereme_box.runners import (
    SUPPORTED_LANGS,
    detect_language,
    run_language_test,
)

SECRET_SUBPATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".nebius",
    ".config/gcloud",
    ".kube",
    ".docker",
    ".npmrc",
    ".pypirc",
    ".netrc",
)
SENSITIVE_KERNEL_DIRS = (
    "/sys/firmware",
    "/sys/kernel/debug",
    "/sys/kernel/security",
    "/proc/acpi",
    "/proc/scsi",
)
SENSITIVE_KERNEL_FILES = (
    "/proc/kcore",
    "/proc/kallsyms",
    "/proc/keys",
    "/proc/timer_list",
    "/proc/sysrq-trigger",
)
GPU_DEVICE_NAMES = (
    "nvidiactl",
    "nvidia-uvm",
    "nvidia-uvm-tools",
    "nvidia-modeset",
    "dri",
)
SENSITIVE_ENV_KEYS = (
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "NEBIUS_API_KEY",
    "NPM_TOKEN",
    "PYPI_API_TOKEN",
    "HF_TOKEN",
    "TENET_AUDIT_API_KEY",
    "TENET_GITHUB_TOKEN",
)
_UNSHARE_NET_SUPPORTED: bool | None = None
_SANDBOX_PROBE_CACHE: dict[tuple[str, str | None, str | None, bool], str] = {}


def reset_sandbox_probe_cache() -> None:
    _SANDBOX_PROBE_CACHE.clear()


def probe_sandbox_backend(*, deny_network: bool = False) -> str:
    key = (
        sys.platform,
        shutil.which("sandbox-exec"),
        shutil.which("bwrap"),
        deny_network,
    )
    cached = _SANDBOX_PROBE_CACHE.get(key)
    if cached is not None:
        return cached

    backend = "none"
    if sys.platform == "darwin" and key[1]:
        try:
            probe = subprocess.run(
                ["sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"],
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if probe.returncode == 0:
                backend = "seatbelt"
        except (OSError, subprocess.TimeoutExpired):
            backend = "none"
    elif sys.platform.startswith("linux") and key[2]:
        probe_argv = [
            "bwrap",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            *(["--unshare-net"] if deny_network else []),
            "--die-with-parent",
            "--",
            "/bin/true",
        ]
        try:
            probe = subprocess.run(
                probe_argv,
                capture_output=True,
                text=True,
                timeout=1.0,
            )
            if probe.returncode == 0:
                backend = "bwrap"
        except (OSError, subprocess.TimeoutExpired):
            backend = "none"

    _SANDBOX_PROBE_CACHE[key] = backend
    return backend


def _scrub_sensitive_env(
    base_env: dict[str, str] | os._Environ[str],
    *,
    pass_env: list[str] | None = None,
    enabled: bool = True,
) -> tuple[dict[str, str], list[str]]:
    env = dict(base_env)
    allowed = set(pass_env or [])
    scrubbed = [k for k in SENSITIVE_ENV_KEYS if enabled and k in env and k not in allowed]
    for k in scrubbed:
        env.pop(k, None)
    return env, scrubbed


def build_isolated_cache_env(cache_root: Path, base_env: dict[str, str]) -> dict[str, str]:
    """Create isolated build/test cache dirs under cache_root and return an overlaid env."""
    cache_root = Path(cache_root)
    subdirs = (
        "pycache",
        "pytest_cache",
        "uv_cache",
        "gocache",
        "cargo_target",
        "npm_cache",
        "xdg_cache",
    )
    for name in subdirs:
        (cache_root / name).mkdir(parents=True, exist_ok=True)
    env = dict(base_env)
    env.update(
        {
            "GIT_OPTIONAL_LOCKS": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPYCACHEPREFIX": str(cache_root / "pycache"),
            "UV_CACHE_DIR": str(cache_root / "uv_cache"),
            "GOCACHE": str(cache_root / "gocache"),
            "CARGO_TARGET_DIR": str(cache_root / "cargo_target"),
            "NPM_CONFIG_CACHE": str(cache_root / "npm_cache"),
            "XDG_CACHE_HOME": str(cache_root / "xdg_cache"),
        }
    )
    existing_addopts = env.get("PYTEST_ADDOPTS", "")
    addition = f"-o cache_dir={cache_root / 'pytest_cache'}"
    if addition not in existing_addopts:
        env["PYTEST_ADDOPTS"] = (
            f"{existing_addopts} {addition}".strip() if existing_addopts else addition
        )
    return env


def _sb_escape(value: str) -> str:
    return value.replace('"', '\\"')


def build_seatbelt_profile(
    allow_write_dirs: list[Path],
    deny_network: bool = False,
    protect_secrets: bool = True,
    *,
    home_dir: Path | None = None,
    read_only_dirs: list[Path] | None = None,
) -> str:
    """Build a macOS sandbox-exec SBPL profile restricting file writes to specific directories."""
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
        '(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty"))',
        '(allow file-write* (subpath "/private/tmp") (subpath "/tmp") (subpath "/private/var/folders"))',
    ]
    allowed_resolved = {str(path.resolve()) for path in allow_write_dirs}
    for path in allow_write_dirs:
        seen: list[str] = []
        for candidate in (os.path.abspath(str(path)), str(path.resolve())):
            if candidate not in seen:
                seen.append(candidate)
        for candidate in seen:
            lines.append(f'(allow file-write* (subpath "{_sb_escape(candidate)}"))')
    for ro_path in read_only_dirs or []:
        if str(ro_path.resolve()) in allowed_resolved:
            continue
        for candidate in dict.fromkeys(
            (os.path.abspath(str(ro_path)), str(ro_path.resolve()))
        ):
            lines.append(
                f'(deny file-write* (literal "{_sb_escape(candidate)}") '
                f'(subpath "{_sb_escape(candidate)}"))'
            )
    if deny_network:
        lines.append("(deny network*)")
        lines.append('(allow network-inbound (local ip "localhost:*"))')
        lines.append('(allow network-outbound (remote ip "localhost:*"))')
        lines.append("(allow network* (local unix))")
        for path in allow_write_dirs:
            for candidate in dict.fromkeys((os.path.abspath(str(path)), str(path.resolve()))):
                lines.append(f'(allow network-outbound (subpath "{_sb_escape(candidate)}"))')
                lines.append(f'(allow network-inbound (subpath "{_sb_escape(candidate)}"))')
    if protect_secrets:
        home = home_dir or Path.home()
        for rel in SECRET_SUBPATHS:
            raw = home / rel
            prefixes: list[str] = []
            for candidate in (os.path.abspath(str(raw)), str(raw.resolve())):
                if candidate not in prefixes:
                    prefixes.append(candidate)
            for prefix in prefixes:
                lines.append(
                    f'(deny file-read* (literal "{_sb_escape(prefix)}") '
                    f'(subpath "{_sb_escape(prefix)}"))'
                )
            resolved = str(raw.resolve())
            lines.append(f'(deny file-read* (subpath "{_sb_escape(resolved)}"))')
    return "\n".join(lines) + "\n"


def build_linux_bwrap_argv(
    argv: list[str],
    *,
    allow_write_dirs: list[Path],
    deny_network: bool,
    protect_secrets: bool,
    gpu_passthrough: bool = False,
    home_dir: Path | None = None,
    dev_root: Path = Path("/dev"),
    kernel_dirs: tuple[str, ...] = SENSITIVE_KERNEL_DIRS,
    kernel_files: tuple[str, ...] = SENSITIVE_KERNEL_FILES,
    read_only_dirs: list[Path] | None = None,
) -> list[str]:
    cmd = [
        "bwrap",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
    ]
    if deny_network:
        cmd.append("--unshare-net")
    if gpu_passthrough and dev_root.is_dir():
        for node in sorted(dev_root.iterdir()):
            name = node.name
            is_gpu = name in GPU_DEVICE_NAMES or (
                name.startswith("nvidia") and name[len("nvidia"):].isdigit()
            )
            if is_gpu:
                cmd.extend(["--dev-bind", str(node), f"/dev/{name}"])
    allowed_resolved = {str(directory.resolve()) for directory in allow_write_dirs}
    for directory in allow_write_dirs:
        if directory.exists():
            resolved = str(directory.resolve())
            cmd.extend(["--bind", resolved, resolved])
    for ro_path in read_only_dirs or []:
        if not ro_path.exists():
            continue
        resolved = str(ro_path.resolve())
        if resolved in allowed_resolved:
            continue
        cmd.extend(["--ro-bind", resolved, resolved])
    if protect_secrets:
        home = home_dir or Path.home()
        for rel in SECRET_SUBPATHS:
            secret_path = home / rel
            if secret_path.is_dir():
                cmd.extend(["--tmpfs", str(secret_path.resolve())])
            elif secret_path.is_file():
                cmd.extend(["--ro-bind", "/dev/null", str(secret_path.resolve())])
    for directory in kernel_dirs:
        kernel_dir = Path(directory)
        if kernel_dir.is_dir():
            cmd.extend(["--tmpfs", str(kernel_dir.resolve())])
    for filename in kernel_files:
        kernel_file = Path(filename)
        if kernel_file.is_file():
            cmd.extend(["--ro-bind", "/dev/null", str(kernel_file.resolve())])
    cmd.extend(["--", *argv])
    return cmd


def wrap_sandbox_command(
    argv: list[str],
    *,
    allow_write_dirs: list[Path],
    sb_file: Path,
    use_sandbox: bool,
    deny_network: bool,
    protect_secrets: bool,
    require_sandbox: bool = False,
    gpu_passthrough: bool = False,
    home_dir: Path | None = None,
    dev_root: Path = Path("/dev"),
    read_only_dirs: list[Path] | None = None,
) -> list[str]:
    global _UNSHARE_NET_SUPPORTED

    if not use_sandbox and not deny_network and not require_sandbox:
        return list(argv)

    backend = probe_sandbox_backend(deny_network=deny_network)
    if backend == "seatbelt":
        sb_file.write_text(
            build_seatbelt_profile(
                allow_write_dirs,
                deny_network=deny_network,
                protect_secrets=protect_secrets,
                home_dir=home_dir,
                read_only_dirs=read_only_dirs,
            ),
            encoding="utf-8",
        )
        return ["sandbox-exec", "-f", str(sb_file), *argv]

    if backend == "bwrap":
        return build_linux_bwrap_argv(
            argv,
            allow_write_dirs=allow_write_dirs,
            deny_network=deny_network,
            protect_secrets=protect_secrets,
            gpu_passthrough=gpu_passthrough,
            home_dir=home_dir,
            dev_root=dev_root,
            read_only_dirs=read_only_dirs,
        )

    if require_sandbox:
        raise RuntimeError(
            "OS sandbox required (--require-sandbox) but neither functional "
            "Seatbelt nor bwrap is available"
        )

    # Only use the network-only unshare fallback when no filesystem sandbox was requested.
    if not use_sandbox and deny_network and shutil.which("unshare"):
        if _UNSHARE_NET_SUPPORTED is None:
            probe = subprocess.run(
                ["unshare", "-rn", "true"],
                capture_output=True,
                text=True,
            )
            _UNSHARE_NET_SUPPORTED = probe.returncode == 0
        if _UNSHARE_NET_SUPPORTED:
            return ["unshare", "-rn", "--", *argv]

    return list(argv)


def make_sandbox_preexec_fn(
    *,
    max_file_bytes: int | None = 512 * 1024 * 1024,
    disable_core_dumps: bool = True,
):
    def _preexec() -> None:
        try:
            import resource
        except ImportError:
            return
        if disable_core_dumps:
            try:
                _soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
                target = 0
                if hard != resource.RLIM_INFINITY:
                    target = min(target, hard)
                resource.setrlimit(resource.RLIMIT_CORE, (target, hard))
            except (OSError, ValueError):
                pass
        if max_file_bytes is not None:
            try:
                _soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
                target = max_file_bytes
                if hard != resource.RLIM_INFINITY:
                    target = min(target, hard)
                if target >= 0:
                    resource.setrlimit(resource.RLIMIT_FSIZE, (target, hard))
            except (OSError, ValueError):
                pass

    return _preexec


@dataclass
class BoxResult:
    exit_code: int
    duration_ms: float
    worktree_dir: str
    changed_files: list[str]
    diff: str
    stdout: str
    stderr: str
    baseline_dir: str | None = None
    grafted_paths: list[str] = field(default_factory=list)


def _apply_grafts(repo: Path, target_wt: Path, rel_paths: list[str]) -> list[Path]:
    """Symlink existing read-only host paths into a worktree without polluting its diff."""
    created: list[Path] = []
    repo_root = repo.resolve()
    target_root = target_wt.resolve()
    for raw in rel_paths:
        rel = Path(raw)
        if rel.is_absolute():
            raise ValueError(f"Graft path must be relative: {raw!r}")
        if any(part == ".." for part in rel.parts):
            raise ValueError(f"Graft path must not traverse upwards: {raw!r}")
        source = repo_root / rel
        dest = target_root / rel
        if source.exists() and not dest.exists() and not dest.is_symlink():
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(source.resolve())
            created.append(dest)
    return created


def _resolve_graft_targets(repo: Path, rel_paths: list[str]) -> list[Path]:
    """Resolve existing host graft source paths for read-only sandbox enumeration."""
    targets: list[Path] = []
    repo_root = repo.resolve()
    for raw in rel_paths:
        rel = Path(raw)
        if rel.is_absolute():
            raise ValueError(f"Graft path must be relative: {raw!r}")
        if any(part == ".." for part in rel.parts):
            raise ValueError(f"Graft path must not traverse upwards: {raw!r}")
        source = (repo_root / rel).resolve()
        if source.exists() and source not in targets:
            targets.append(source)
    return targets


def run_in_ephemeral_worktree(
    repo_dir: Path,
    argv: list[str],
    *,
    ref: str = "HEAD",
    graft_paths: list[str] | None = None,
    baseline_ref: str | None = None,
    use_seatbelt: bool = False,
    deny_network: bool = False,
    offline_net: bool = False,
    protect_secrets: bool = True,
    pass_env: list[str] | None = None,
    timeout: float = 300.0,
    require_sandbox: bool = False,
    gpu_passthrough: bool = False,
) -> BoxResult:
    repo = repo_dir.resolve()
    tmp_root = Path(tempfile.mkdtemp(prefix="ereme-box-"))
    wt_dir = tmp_root / "wt"
    baseline_dir = tmp_root / "baseline" if baseline_ref else None
    sb_file = tmp_root / "policy.sb"
    grafts = list(graft_paths or [])

    subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "--detach", str(wt_dir), ref],
        check=True,
        capture_output=True,
        text=True,
    )
    if baseline_dir is not None and baseline_ref is not None:
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "worktree",
                "add",
                "--detach",
                str(baseline_dir),
                baseline_ref,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    try:
        grafted_in_wt = _apply_grafts(repo, wt_dir, grafts)
        if baseline_dir is not None:
            _apply_grafts(repo, baseline_dir, grafts)
        graft_targets = _resolve_graft_targets(repo, grafts)

        t0 = time.monotonic()
        effective_deny_net = deny_network or offline_net
        effective_sandbox = use_seatbelt or offline_net
        raw_argv = list(argv)
        exec_argv = wrap_sandbox_command(
            raw_argv,
            allow_write_dirs=[wt_dir, tmp_root],
            sb_file=sb_file,
            use_sandbox=effective_sandbox,
            deny_network=effective_deny_net,
            protect_secrets=protect_secrets,
            require_sandbox=require_sandbox,
            gpu_passthrough=gpu_passthrough,
            read_only_dirs=[repo, *graft_targets],
        )

        base_env, _ = _scrub_sensitive_env(os.environ, pass_env=pass_env, enabled=protect_secrets)
        env = {**base_env, "EREME_BOX": "1", "TMPDIR": str(tmp_root)}
        if baseline_dir is not None:
            env["EREME_BASELINE"] = str(baseline_dir)

        preexec_fn = (
            make_sandbox_preexec_fn()
            if os.name == "posix" and exec_argv != raw_argv
            else None
        )
        proc = subprocess.run(
            exec_argv,
            cwd=str(wt_dir),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            preexec_fn=preexec_fn,
        )
        duration_ms = round((time.monotonic() - t0) * 1000.0, 1)

        # Remove grafted symlinks so they never appear in the captured diff.
        for link in grafted_in_wt:
            try:
                link.unlink()
            except FileNotFoundError:
                pass

        subprocess.run(
            ["git", "-C", str(wt_dir), "add", "-N", "."], capture_output=True, text=True
        )
        diff_proc = subprocess.run(
            ["git", "-C", str(wt_dir), "diff"], capture_output=True, text=True
        )
        names_proc = subprocess.run(
            ["git", "-C", str(wt_dir), "diff", "--name-only"],
            capture_output=True,
            text=True,
        )
        changed = [ln.strip() for ln in names_proc.stdout.splitlines() if ln.strip()]
        return BoxResult(
            exit_code=proc.returncode,
            duration_ms=duration_ms,
            worktree_dir=str(wt_dir),
            changed_files=changed,
            diff=diff_proc.stdout,
            stdout=proc.stdout,
            stderr=proc.stderr,
            baseline_dir=str(baseline_dir) if baseline_dir is not None else None,
            grafted_paths=[str(p) for p in grafted_in_wt],
        )
    finally:
        for wd in [wt_dir, baseline_dir]:
            if wd is not None:
                subprocess.run(
                    ["git", "-C", str(repo), "worktree", "remove", "--force", str(wd)],
                    capture_output=True,
                )
        shutil.rmtree(tmp_root, ignore_errors=True)


def _validate_relative_path(raw: str, *, label: str) -> Path:
    rel = Path(raw)
    if rel.is_absolute() or any(part == ".." for part in rel.parts):
        raise ValueError(
            f"{label} must be relative and must not traverse upwards: {raw!r}"
        )
    return rel


@dataclass
class DiffTestResult:
    passed: bool
    verdict: str
    unpatched_exit_code: int
    patched_exit_code: int
    unpatched_stdout: str
    unpatched_stderr: str
    patched_stdout: str
    patched_stderr: str
    duration_ms: float


def diff_test_patch(
    repo_dir: Path,
    patch_path: Path,
    argv: list[str],
    *,
    ref: str = "HEAD",
    inject_test: Path | None = None,
    inject_dest: str | None = None,
    graft_paths: list[str] | None = None,
    offline_net: bool = False,
    use_seatbelt: bool = False,
    pass_env: list[str] | None = None,
    timeout: float = 300.0,
    lang: str = "",
    require_sandbox: bool = False,
    gpu_passthrough: bool = False,
    no_sandbox: bool = False,
) -> DiffTestResult:
    t0 = time.monotonic()
    repo = repo_dir.resolve()
    patch = patch_path.resolve()
    grafts = list(graft_paths or [])
    inject_src = inject_test.resolve() if inject_test is not None else None
    graft_targets = _resolve_graft_targets(repo, grafts)
    use_sandbox = (not no_sandbox) and (
        use_seatbelt
        or offline_net
        or require_sandbox
        or probe_sandbox_backend(deny_network=offline_net) != "none"
    )

    def _elapsed_ms() -> float:
        return round((time.monotonic() - t0) * 1000.0, 1)

    if not patch.is_file() or patch.stat().st_size == 0:
        return DiffTestResult(
            passed=False,
            verdict="patch_apply_failed",
            unpatched_exit_code=-1,
            patched_exit_code=-1,
            unpatched_stdout="",
            unpatched_stderr="",
            patched_stdout="",
            patched_stderr="",
            duration_ms=_elapsed_ms(),
        )

    inject_rel: Path | None = None
    if inject_dest is not None:
        inject_rel = _validate_relative_path(inject_dest, label="inject_dest")

    def _run_phase(
        apply_patch: bool, label: str, phase_name: str
    ) -> tuple[int, str, str, bool]:
        tmp_root = Path(tempfile.mkdtemp(prefix=f"ereme-diff-{label}-"))
        wt = tmp_root / "wt"
        phase_cache = tmp_root / f"cache_{phase_name}"
        sb_file = tmp_root / f"policy_{phase_name}.sb"
        try:
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "add", "--detach", str(wt), ref],
                check=True,
                capture_output=True,
                text=True,
            )
            if apply_patch:
                apply_proc = subprocess.run(
                    ["git", "-C", str(wt), "apply", "--whitespace=nowarn", str(patch)],
                    capture_output=True,
                    text=True,
                )
                if apply_proc.returncode != 0:
                    return -1, apply_proc.stdout, apply_proc.stderr, True

            _apply_grafts(repo, wt, grafts)
            if inject_src is not None and inject_rel is not None:
                dest = wt / inject_rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(inject_src, dest)

            if argv:
                raw_argv = list(argv)
                exec_argv = wrap_sandbox_command(
                    raw_argv,
                    allow_write_dirs=[wt, phase_cache],
                    sb_file=sb_file,
                    use_sandbox=use_sandbox,
                    deny_network=offline_net,
                    protect_secrets=True,
                    require_sandbox=require_sandbox,
                    gpu_passthrough=gpu_passthrough,
                    read_only_dirs=[repo, *graft_targets],
                )
                base_env, _ = _scrub_sensitive_env(os.environ, pass_env=pass_env)
                env = {
                    **build_isolated_cache_env(phase_cache, base_env),
                    "EREME_BOX": "1",
                    "TMPDIR": str(phase_cache),
                }
                preexec_fn = (
                    make_sandbox_preexec_fn()
                    if os.name == "posix" and exec_argv != raw_argv
                    else None
                )
                proc = subprocess.run(
                    exec_argv,
                    cwd=str(wt),
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                    preexec_fn=preexec_fn,
                )
                return proc.returncode, proc.stdout, proc.stderr, False

            if lang and inject_rel is not None:
                resolved_lang = (
                    detect_language(wt, inject_rel)
                    if lang == "auto"
                    else lang.lower()
                )

                def _runner_exec(
                    cmd_argv: list[str],
                    cwd: Path,
                    extra_env: dict[str, str] | None = None,
                ) -> tuple[int, str, str]:
                    raw_cmd = list(cmd_argv)
                    wrapped = wrap_sandbox_command(
                        raw_cmd,
                        allow_write_dirs=[wt, phase_cache],
                        sb_file=sb_file,
                        use_sandbox=use_sandbox,
                        deny_network=offline_net,
                        protect_secrets=True,
                        require_sandbox=require_sandbox,
                        gpu_passthrough=gpu_passthrough,
                        read_only_dirs=[repo, *graft_targets],
                    )
                    base_env, _ = _scrub_sensitive_env(os.environ, pass_env=pass_env)
                    run_env = {
                        **build_isolated_cache_env(phase_cache, base_env),
                        "EREME_BOX": "1",
                        "TMPDIR": str(phase_cache),
                        **(extra_env or {}),
                    }
                    preexec_fn = (
                        make_sandbox_preexec_fn()
                        if os.name == "posix" and wrapped != raw_cmd
                        else None
                    )
                    rproc = subprocess.run(
                        wrapped,
                        cwd=str(cwd),
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        env=run_env,
                        preexec_fn=preexec_fn,
                    )
                    return rproc.returncode, rproc.stdout, rproc.stderr

                try:
                    rc, out, err = run_language_test(
                        wt, resolved_lang, inject_rel, _runner_exec
                    )
                except Exception as exc:  # noqa: BLE001
                    return 2, "", f"runner error: {exc}", False
                return rc, out, err, False

            return 2, "", "no command or runner language provided", False
        finally:
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)],
                capture_output=True,
            )
            shutil.rmtree(tmp_root, ignore_errors=True)

    u_rc, u_out, u_err, _ = _run_phase(False, "unpatched", "unpatched")
    if u_rc == 0:
        return DiffTestResult(
            passed=False,
            verdict="unpatched_did_not_fail",
            unpatched_exit_code=0,
            patched_exit_code=-1,
            unpatched_stdout=u_out,
            unpatched_stderr=u_err,
            patched_stdout="",
            patched_stderr="",
            duration_ms=_elapsed_ms(),
        )

    p_rc, p_out, p_err, apply_failed = _run_phase(True, "patched", "patched")
    if apply_failed:
        return DiffTestResult(
            passed=False,
            verdict="patch_apply_failed",
            unpatched_exit_code=u_rc,
            patched_exit_code=-1,
            unpatched_stdout=u_out,
            unpatched_stderr=u_err,
            patched_stdout=p_out,
            patched_stderr=p_err,
            duration_ms=_elapsed_ms(),
        )

    if p_rc != 0:
        return DiffTestResult(
            passed=False,
            verdict="patched_still_fails",
            unpatched_exit_code=u_rc,
            patched_exit_code=p_rc,
            unpatched_stdout=u_out,
            unpatched_stderr=u_err,
            patched_stdout=p_out,
            patched_stderr=p_err,
            duration_ms=_elapsed_ms(),
        )

    return DiffTestResult(
        passed=True,
        verdict="verified_flip",
        unpatched_exit_code=u_rc,
        patched_exit_code=p_rc,
        unpatched_stdout=u_out,
        unpatched_stderr=u_err,
        patched_stdout=p_out,
        patched_stderr=p_err,
        duration_ms=_elapsed_ms(),
    )


def build_mcp_jail_plan(
    argv: list[str],
    *,
    allow_write: list[Path] | None = None,
    offline_net: bool = False,
    pass_env: list[str] | None = None,
    require_sandbox: bool = False,
    gpu_passthrough: bool = False,
) -> tuple[list[str], dict[str, str], list[str], Path]:
    tmp_root = Path(tempfile.mkdtemp(prefix="ereme-mcp-"))
    env, scrubbed_keys = _scrub_sensitive_env(os.environ, pass_env=pass_env)
    env["EREME_MCP_JAIL"] = "1"
    wrapped_argv = wrap_sandbox_command(
        list(argv),
        allow_write_dirs=[tmp_root, *(allow_write or [])],
        sb_file=tmp_root / "mcp.sb",
        use_sandbox=True,
        deny_network=offline_net,
        protect_secrets=True,
        require_sandbox=require_sandbox,
        gpu_passthrough=gpu_passthrough,
    )
    return wrapped_argv, env, scrubbed_keys, tmp_root


def extract_repo_snapshot(
    repo_dir: Path,
    files: list[str],
    out_dir: Path,
    *,
    max_age_days: int | None = 14,
    max_bytes: int = 153600,
) -> dict:
    repo = repo_dir.resolve()
    shallow_marker = repo / ".git" / "shallow"
    if shallow_marker.exists():
        shallow_proc = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--is-shallow-repository"],
            capture_output=True,
            text=True,
        )
        if shallow_proc.returncode == 0 and shallow_proc.stdout.strip() == "true":
            raise ValueError(
                "Shallow clone detected (.git/shallow); clone with --filter=blob:none to preserve git blame"
            )

    head_proc = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    head_sha = head_proc.stdout.strip()

    entries: list[tuple[Path, Path, int]] = []
    total_bytes = 0
    for raw in files:
        rel = _validate_relative_path(raw, label="snapshot file")
        src = repo / rel
        size = src.stat().st_size
        total_bytes += size
        entries.append((rel, src, size))

    if total_bytes > max_bytes:
        raise ValueError(f"Snapshot exceeds max_bytes: {total_bytes} > {max_bytes}")

    per_file: list[dict] = []
    for rel, src, size in entries:
        dest = out_dir / "files" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        rel_str = rel.as_posix()
        log_proc = subprocess.run(
            ["git", "-C", str(repo), "log", "-1", "--format=%ct", "--", rel_str],
            capture_output=True,
            text=True,
        )
        age_days: float | None = None
        raw_ts = log_proc.stdout.strip()
        if log_proc.returncode == 0 and raw_ts:
            commit_ts = int(raw_ts)
            age_days = round(max(0.0, (time.time() - commit_ts) / 86400.0), 3)
        per_file.append({"path": rel_str, "bytes": size, "age_days": age_days})

    ages = [entry["age_days"] for entry in per_file if entry["age_days"] is not None]
    min_age = min(ages) if ages else None
    within_age_window = (
        min_age <= max_age_days
        if max_age_days is not None and min_age is not None
        else True
    )
    attestation = {
        "schema": "ereme.snapshot.v1",
        "head_sha": head_sha,
        "is_shallow": False,
        "total_bytes": total_bytes,
        "max_bytes": max_bytes,
        "files": per_file,
        "min_age_days": min_age,
        "within_age_window": within_age_window,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "snapshot_attestation.json").write_text(
        json.dumps(attestation, indent=2) + "\n",
        encoding="utf-8",
    )
    return attestation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ereme",
        description="Zero-dependency ephemeral git worktree & macOS Seatbelt sandbox runner.",
    )
    sub = parser.add_subparsers(dest="cmd")

    prof = sub.add_parser(
        "profile", help="Print a macOS Seatbelt (.sb) write-isolation profile."
    )
    prof.add_argument(
        "--allow-write",
        action="append",
        default=["."],
        help="Allowed writable directory",
    )
    prof.add_argument(
        "--deny-network",
        action="store_true",
        help="Deny outbound non-localhost network access",
    )
    prof.add_argument(
        "--allow-host-secrets",
        action="store_true",
        help="Do not deny reads of host credential paths",
    )

    run_p = sub.add_parser(
        "run", help="Execute a command inside a disposable detached git worktree."
    )
    run_p.add_argument(
        "--repo",
        "-d",
        default=".",
        help="Target git repository (default: current directory)",
    )
    run_p.add_argument(
        "--ref",
        default="HEAD",
        help="Git ref to check out into the worktree (default: HEAD)",
    )
    run_p.add_argument(
        "--graft",
        action="append",
        default=[],
        help="Symlink read-only env path like .venv or node_modules into worktree",
    )
    run_p.add_argument(
        "--with-baseline",
        default=None,
        help="Create companion baseline worktree at REF and export EREME_BASELINE",
    )
    run_p.add_argument(
        "--allow-host-secrets",
        action="store_true",
        help="Do not deny reads of host credential paths",
    )
    run_p.add_argument(
        "--seatbelt",
        action="store_true",
        help="Enforce macOS sandbox-exec write confinement",
    )
    run_p.add_argument(
        "--deny-network",
        action="store_true",
        help="Block non-localhost network under --seatbelt",
    )
    run_p.add_argument(
        "--offline-net",
        action="store_true",
        help="Enforce offline sandbox (bwrap/Seatbelt/unshare) for the command",
    )
    run_p.add_argument(
        "--require-sandbox",
        action="store_true",
        help="Fail closed (exit 78) unless a functional OS sandbox is available",
    )
    run_p.add_argument(
        "--gpu-passthrough",
        action="store_true",
        help="Bind host GPU device nodes into the Linux bwrap sandbox",
    )
    run_p.add_argument(
        "--keep-patch",
        default=None,
        help="Save captured unified diff to file before cleanup",
    )
    run_p.add_argument(
        "--timeout", type=float, default=300.0, help="Command timeout in seconds"
    )
    run_p.add_argument("--json", action="store_true", help="Emit JSON result summary")
    run_p.add_argument(
        "command", nargs=argparse.REMAINDER, help="Command to execute (after --)"
    )

    diff_p = sub.add_parser(
        "diff-test", help="Verify a patch flips a failing reproducer to passing."
    )
    diff_p.add_argument(
        "--repo",
        "-d",
        default=".",
        help="Target git repository (default: current directory)",
    )
    diff_p.add_argument(
        "--ref",
        default="HEAD",
        help="Git ref to use for both worktrees (default: HEAD)",
    )
    diff_p.add_argument(
        "--patch",
        required=True,
        help="Unified diff patch to apply in the patched phase",
    )
    diff_p.add_argument(
        "--inject-test", default=None, help="Test file to copy into each worktree"
    )
    diff_p.add_argument(
        "--inject-dest",
        default=None,
        help="Relative destination path for --inject-test inside the worktree",
    )
    diff_p.add_argument(
        "--graft",
        action="append",
        default=[],
        help="Symlink read-only env path like .venv into worktree",
    )
    diff_p.add_argument(
        "--offline-net",
        action="store_true",
        help="Enforce offline sandbox (bwrap/Seatbelt/unshare) for the command",
    )
    diff_p.add_argument(
        "--seatbelt",
        action="store_true",
        help="Enforce write confinement (macOS Seatbelt / Linux bwrap)",
    )
    diff_p.add_argument(
        "--require-sandbox",
        action="store_true",
        help="Fail closed (exit 78) unless a functional OS sandbox is available",
    )
    diff_p.add_argument(
        "--gpu-passthrough",
        action="store_true",
        help="Bind host GPU device nodes into the Linux bwrap sandbox",
    )
    diff_p.add_argument(
        "--no-sandbox",
        action="store_true",
        help="Disable OS sandboxing (run diff-test phases without Seatbelt/bwrap)",
    )
    diff_p.add_argument(
        "--lang",
        choices=list(SUPPORTED_LANGS),
        default=None,
        help="Auto-detect or select built-in 6-language test runner when no command is given after --",
    )
    diff_p.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Command timeout in seconds per phase",
    )
    diff_p.add_argument("--json", action="store_true", help="Emit JSON result summary")
    diff_p.add_argument(
        "command", nargs=argparse.REMAINDER, help="Command to execute (after --)"
    )

    mcp_p = sub.add_parser(
        "mcp-jail", help="Run an MCP stdio server in a sandbox with scrubbed secrets."
    )
    mcp_p.add_argument(
        "--allow-write",
        action="append",
        default=[],
        help="Additional writable directory inside the jail",
    )
    mcp_p.add_argument(
        "--offline-net", action="store_true", help="Block outbound network access"
    )
    mcp_p.add_argument(
        "--require-sandbox",
        action="store_true",
        help="Fail closed (exit 78) unless a functional OS sandbox is available",
    )
    mcp_p.add_argument(
        "--gpu-passthrough",
        action="store_true",
        help="Bind host GPU device nodes into the Linux bwrap sandbox",
    )
    mcp_p.add_argument(
        "--pass-env",
        action="append",
        default=[],
        help="Sensitive env var to preserve instead of scrubbing",
    )
    mcp_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the jail plan as JSON without executing",
    )
    mcp_p.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="MCP server command to execute (after --)",
    )

    snap_p = sub.add_parser(
        "snapshot", help="Copy selected files and emit a sparse snapshot attestation."
    )
    snap_p.add_argument(
        "--repo",
        "-d",
        default=".",
        help="Target git repository (default: current directory)",
    )
    snap_p.add_argument(
        "--out",
        required=True,
        help="Output directory for files/ and snapshot_attestation.json",
    )
    snap_p.add_argument(
        "--file",
        action="append",
        required=True,
        help="Relative file to include (repeatable)",
    )
    snap_p.add_argument(
        "--max-age-days",
        type=int,
        default=14,
        help="Maximum allowed age of newest file commit in days",
    )
    snap_p.add_argument(
        "--max-bytes",
        type=int,
        default=153600,
        help="Maximum total snapshot size in bytes (default: 153600)",
    )
    snap_p.add_argument(
        "--json", action="store_true", help="Emit snapshot attestation JSON"
    )

    args = parser.parse_args(argv)
    if args.cmd == "profile":
        print(
            build_seatbelt_profile(
                [Path(p) for p in args.allow_write],
                deny_network=args.deny_network,
                protect_secrets=not args.allow_host_secrets,
            ),
            end="",
        )
        return 0

    if args.cmd == "run":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            run_p.error("Provide a command after `--`, e.g.: ereme run -- pytest -q")
        try:
            res = run_in_ephemeral_worktree(
                Path(args.repo),
                cmd,
                ref=args.ref,
                graft_paths=args.graft,
                baseline_ref=args.with_baseline,
                use_seatbelt=args.seatbelt,
                deny_network=args.deny_network,
                offline_net=args.offline_net,
                protect_secrets=not args.allow_host_secrets,
                timeout=args.timeout,
                require_sandbox=args.require_sandbox,
                gpu_passthrough=args.gpu_passthrough,
            )
        except RuntimeError as exc:
            sys.stderr.write(f"ereme sandbox error: {exc}\n")
            return 78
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

    if args.cmd == "diff-test":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        run_lang = ""
        if not cmd:
            if args.lang and args.inject_test and args.inject_dest:
                run_lang = args.lang
            else:
                diff_p.error(
                    "Provide a command after `--`, e.g.: ereme diff-test --patch fix.diff -- pytest -q"
                )
        try:
            res = diff_test_patch(
                Path(args.repo),
                Path(args.patch),
                cmd,
                ref=args.ref,
                inject_test=Path(args.inject_test) if args.inject_test else None,
                inject_dest=args.inject_dest,
                graft_paths=args.graft,
                offline_net=args.offline_net,
                use_seatbelt=args.seatbelt,
                timeout=args.timeout,
                lang=run_lang,
                require_sandbox=args.require_sandbox,
                gpu_passthrough=args.gpu_passthrough,
                no_sandbox=args.no_sandbox,
            )
        except RuntimeError as exc:
            sys.stderr.write(f"ereme sandbox error: {exc}\n")
            return 78
        if args.json:
            print(json.dumps(asdict(res), indent=2))
        else:
            print(
                f"{res.verdict}: unpatched={res.unpatched_exit_code} patched={res.patched_exit_code}"
            )
            if res.unpatched_stdout:
                sys.stdout.write(res.unpatched_stdout)
            if res.patched_stdout:
                sys.stdout.write(res.patched_stdout)
        return 0 if res.passed else 1

    if args.cmd == "mcp-jail":
        cmd = list(args.command)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            mcp_p.error(
                "Provide an MCP command after `--`, e.g.: ereme mcp-jail -- npx -y server"
            )
        try:
            wrapped_argv, env, scrubbed_keys, tmp_root = build_mcp_jail_plan(
                cmd,
                allow_write=[Path(p) for p in args.allow_write],
                offline_net=args.offline_net,
                pass_env=args.pass_env,
                require_sandbox=args.require_sandbox,
                gpu_passthrough=args.gpu_passthrough,
            )
        except RuntimeError as exc:
            sys.stderr.write(f"ereme sandbox error: {exc}\n")
            return 78
        if args.dry_run:
            try:
                print(
                    json.dumps(
                        {
                            "wrapped_argv": wrapped_argv,
                            "scrubbed_env_keys": scrubbed_keys,
                        },
                        indent=2,
                    )
                )
            finally:
                shutil.rmtree(tmp_root, ignore_errors=True)
            return 0
        try:
            proc = subprocess.run(wrapped_argv, env=env)
            return proc.returncode
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)

    if args.cmd == "snapshot":
        try:
            attestation = extract_repo_snapshot(
                Path(args.repo),
                list(args.file),
                Path(args.out),
                max_age_days=args.max_age_days,
                max_bytes=args.max_bytes,
            )
        except ValueError as exc:
            if args.json:
                print(json.dumps({"error": str(exc)}, indent=2))
            else:
                sys.stderr.write(f"error: {exc}\n")
            return 1
        if args.json:
            print(json.dumps(attestation, indent=2))
        else:
            print(
                f"snapshot {attestation['head_sha'][:12]} files={len(attestation['files'])} "
                f"bytes={attestation['total_bytes']} within_age_window={attestation['within_age_window']}"
            )
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
