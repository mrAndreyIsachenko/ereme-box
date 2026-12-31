from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from ereme_box.cli import (
    build_linux_bwrap_argv,
    build_seatbelt_profile,
    diff_test_patch,
    main,
    probe_sandbox_backend,
)


def _init_repo(path: Path, files: dict[str, str]) -> None:
    subprocess.run(
        ["git", "init", "-b", "main", str(path)], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "-C", str(path), "config", "user.email", "test@example.com"],
        check=True,
    )
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    for rel, content in files.items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "-C", str(path), "add", rel], check=True)
    subprocess.run(
        ["git", "-C", str(path), "commit", "-m", "init"],
        check=True,
        capture_output=True,
    )


def test_seatbelt_and_bwrap_read_only_graft_rules(tmp_path: Path) -> None:
    wt_dir = tmp_path / "wt"
    repo_dir = tmp_path / "repo"
    graft_dir = repo_dir / "vendor_cache"
    for d in (wt_dir, repo_dir, graft_dir):
        d.mkdir(parents=True)

    profile = build_seatbelt_profile(
        [wt_dir], read_only_dirs=[repo_dir, graft_dir]
    )
    var_folders_idx = profile.index(
        '(allow file-write* (subpath "/private/tmp") (subpath "/tmp") '
        '(subpath "/private/var/folders"))'
    )
    wt_allow_idx = profile.index(
        f'(allow file-write* (subpath "{wt_dir.resolve()}"))'
    )
    last_allow_idx = max(var_folders_idx, wt_allow_idx)
    for ro in (repo_dir, graft_dir):
        resolved = str(ro.resolve())
        deny_marker = (
            f'(deny file-write* (literal "{resolved}") (subpath "{resolved}"))'
        )
        assert deny_marker in profile
        assert profile.index(deny_marker) > last_allow_idx

    bwrap = build_linux_bwrap_argv(
        ["/bin/true"],
        allow_write_dirs=[wt_dir],
        deny_network=False,
        protect_secrets=False,
        read_only_dirs=[repo_dir, graft_dir],
    )
    wt_resolved = str(wt_dir.resolve())
    bind_idx = max(
        i
        for i in range(len(bwrap) - 2)
        if bwrap[i] == "--bind"
        and bwrap[i + 1] == wt_resolved
        and bwrap[i + 2] == wt_resolved
    )
    for ro in (repo_dir, graft_dir):
        resolved = str(ro.resolve())
        ro_idx = max(
            i
            for i in range(len(bwrap) - 2)
            if bwrap[i] == "--ro-bind"
            and bwrap[i + 1] == resolved
            and bwrap[i + 2] == resolved
        )
        assert ro_idx > bind_idx


def test_diff_test_hermetic_per_phase_cache_and_readonly_graft_e2e(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo, {"app.py": "VALUE = 1\n"})
    vendor = repo / "vendor_cache"
    vendor.mkdir()
    (vendor / "dep.py").write_text('STAMP = "CLEAN"\n', encoding="utf-8")

    patch = tmp_path / "fix.patch"
    patch.write_text(
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1 +1 @@\n"
        "-VALUE = 1\n"
        "+VALUE = 2\n",
        encoding="utf-8",
    )

    sandbox_expected = probe_sandbox_backend(deny_network=False) != "none"
    repo_str = str(repo.resolve())
    script = f"""
import os
from pathlib import Path

tmp = Path(os.environ["TMPDIR"])
print("PHASE_TMPDIR=" + str(tmp))

for key, sub in [
    ("GOCACHE", "gocache"),
    ("CARGO_TARGET_DIR", "cargo_target"),
    ("PYTHONPYCACHEPREFIX", "pycache"),
    ("UV_CACHE_DIR", "uv_cache"),
]:
    value = os.environ[key]
    assert Path(value).resolve() == (tmp / sub).resolve(), (key, value, tmp)

addopts = os.environ["PYTEST_ADDOPTS"]
assert f"cache_dir={{tmp / 'pytest_cache'}}" in addopts, addopts

wt = Path.cwd()
repo = Path({repo_str!r})

if {sandbox_expected!r}:
    for target in (wt / "vendor_cache" / "dep.py", repo / "app.py"):
        raised = False
        try:
            target.write_text("MUTATED\\n")
        except OSError:
            raised = True
        assert raised, f"write unexpectedly succeeded: {{target}}"

stamp = (wt / "vendor_cache" / "dep.py").read_text()
assert stamp == 'STAMP = "CLEAN"\\n', stamp

value = (wt / "app.py").read_text()
assert value == "VALUE = 2\\n", value
"""

    dres = diff_test_patch(
        repo,
        patch,
        [sys.executable, "-c", script],
        graft_paths=["vendor_cache"],
    )
    assert dres.passed is True, (dres.verdict, dres.unpatched_stderr, dres.patched_stderr)
    assert dres.verdict == "verified_flip"
    assert "cache_unpatched" in dres.unpatched_stdout
    assert "cache_patched" in dres.patched_stdout
    u_tmp = [
        ln for ln in dres.unpatched_stdout.splitlines() if ln.startswith("PHASE_TMPDIR=")
    ][0].split("=", 1)[1]
    p_tmp = [
        ln for ln in dres.patched_stdout.splitlines() if ln.startswith("PHASE_TMPDIR=")
    ][0].split("=", 1)[1]
    assert u_tmp != p_tmp
    assert "cache_unpatched" in u_tmp
    assert "cache_patched" in p_tmp
    assert (repo / "vendor_cache" / "dep.py").read_text() == 'STAMP = "CLEAN"\n'


def test_diff_test_python_runner_with_chmod_readonly_graft_and_no_sandbox_flag(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo, {"app.py": "def fixed():\n    return 1\n"})

    ro_pkgs = repo / "ro_pkgs"
    ro_pkgs.mkdir()
    helper = ro_pkgs / "helper.py"
    helper.write_text('STAMP = "CLEAN"\n', encoding="utf-8")
    helper.chmod(0o444)
    ro_pkgs.chmod(0o555)

    try:
        patch = tmp_path / "fix.patch"
        patch.write_text(
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def fixed():\n"
            "-    return 1\n"
            "+    return 2\n",
            encoding="utf-8",
        )
        test_file = tmp_path / "test_fix.py"
        test_file.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, str(Path.cwd() / 'ro_pkgs'))\n"
            "sys.path.insert(0, str(Path.cwd()))\n"
            "import helper\n"
            "from app import fixed\n"
            "\n"
            "def test_fix():\n"
            "    assert helper.STAMP == 'CLEAN'\n"
            "    assert fixed() == 2\n",
            encoding="utf-8",
        )

        common = [
            "diff-test",
            "--repo",
            str(repo),
            "--patch",
            str(patch),
            "--inject-test",
            str(test_file),
            "--inject-dest",
            "tests/test_fix.py",
            "--graft",
            "ro_pkgs",
            "--lang",
            "python",
            "--json",
        ]

        rc_lines: list[str] = []
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(common)
        rc_lines.append(buf.getvalue())
        assert rc == 0, rc_lines[-1]
        payload = json.loads(rc_lines[-1])
        assert payload["verdict"] == "verified_flip"

        assert not list(ro_pkgs.rglob("__pycache__"))
        assert not list(ro_pkgs.rglob(".pytest_cache"))

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = main([*common, "--no-sandbox"])
        assert rc2 == 0, buf2.getvalue()
        payload2 = json.loads(buf2.getvalue())
        assert payload2["verdict"] == "verified_flip"
        assert not list(ro_pkgs.rglob("__pycache__"))
        assert not list(ro_pkgs.rglob(".pytest_cache"))
    finally:
        ro_pkgs.chmod(0o755)
        helper.chmod(0o644)
