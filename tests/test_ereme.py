from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from ereme_box.cli import (
    build_seatbelt_profile,
    diff_test_patch,
    extract_repo_snapshot,
    main,
    run_in_ephemeral_worktree,
)

HOME = Path.home()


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


def test_seatbelt_profile_generation(tmp_path: Path) -> None:
    sb = build_seatbelt_profile([tmp_path], deny_network=True)
    assert "(deny file-write*)" in sb
    assert "(deny network*)" in sb
    assert str(tmp_path.resolve()) in sb


def test_ephemeral_worktree_isolates_main_checkout(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    res = run_in_ephemeral_worktree(
        repo,
        [
            sys.executable,
            "-c",
            "from pathlib import Path; Path('app.py').write_text('VALUE = 2\\n')",
        ],
    )
    assert res.exit_code == 0
    assert res.changed_files == ["app.py"]
    assert "+VALUE = 2" in res.diff
    # Main checkout remains untouched and worktree is cleaned up
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"

    patch_out = tmp_path / "out.patch"
    rc = main(
        [
            "run",
            "-d",
            str(repo),
            "--keep-patch",
            str(patch_out),
            "--",
            sys.executable,
            "-c",
            "open('app.py','w').write('VALUE = 3\\n')",
        ]
    )
    assert rc == 0
    assert "+VALUE = 3" in patch_out.read_text(encoding="utf-8")


def test_seatbelt_profile_protects_host_secrets(tmp_path: Path) -> None:
    protected = build_seatbelt_profile([tmp_path])
    ssh = str((HOME / ".ssh").resolve())
    aws = str((HOME / ".aws").resolve())
    assert f'(deny file-read* (subpath "{ssh}"))' in protected
    assert f'(deny file-read* (subpath "{aws}"))' in protected
    # Existing write-isolation rules are preserved.
    assert "(deny file-write*)" in protected
    assert str(tmp_path.resolve()) in protected

    unprotected = build_seatbelt_profile([tmp_path], protect_secrets=False)
    assert "deny file-read*" not in unprotected
    assert "(deny file-write*)" in unprotected
    assert str(tmp_path.resolve()) in unprotected


def test_graft_paths_are_readable_but_not_in_diff(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    (repo / ".venv").mkdir()
    (repo / ".venv" / "marker.txt").write_text("top\n", encoding="utf-8")
    (repo / "ai" / ".venv").mkdir(parents=True)
    (repo / "ai" / ".venv" / "marker.txt").write_text("nested\n", encoding="utf-8")

    script = (
        "from pathlib import Path\n"
        "print('TOP:' + Path('.venv/marker.txt').read_text().strip())\n"
        "print('NESTED:' + Path('ai/.venv/marker.txt').read_text().strip())\n"
    )
    res = run_in_ephemeral_worktree(
        repo,
        [sys.executable, "-c", script],
        graft_paths=[".venv", "ai/.venv"],
    )
    assert res.exit_code == 0
    assert "TOP:top" in res.stdout
    assert "NESTED:nested" in res.stdout
    assert res.changed_files == []
    assert res.diff.strip() == ""
    assert len(res.grafted_paths) == 2


def test_graft_rejects_unsafe_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    for bad in [str(tmp_path), "../outside"]:
        try:
            run_in_ephemeral_worktree(
                repo, [sys.executable, "-c", ""], graft_paths=[bad]
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"Expected ValueError for graft path {bad!r}")


def test_with_baseline_exports_companion_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-am", "second"],
        check=True,
        capture_output=True,
    )

    script = (
        "import os, pathlib\n"
        "base = pathlib.Path(os.environ['EREME_BASELINE'])\n"
        "print('BASE:' + (base / 'app.py').read_text().strip())\n"
        "print('CWD:' + pathlib.Path('app.py').read_text().strip())\n"
    )
    res = run_in_ephemeral_worktree(
        repo,
        [sys.executable, "-c", script],
        ref="HEAD",
        baseline_ref="HEAD~1",
    )
    assert res.exit_code == 0
    assert "BASE:VALUE = 1" in res.stdout
    assert "CWD:VALUE = 2" in res.stdout
    assert res.baseline_dir is not None
    assert not Path(res.baseline_dir).exists()
    assert not Path(res.worktree_dir).exists()
    # Main checkout remains untouched.
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 2\n"


def test_diff_test_verdicts_and_cli(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    good_patch = tmp_path / "good.patch"
    good_patch.write_text(
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1 +1 @@\n"
        "-VALUE = 1\n"
        "+VALUE = 2\n",
        encoding="utf-8",
    )
    incomplete_patch = tmp_path / "incomplete.patch"
    incomplete_patch.write_text(
        "diff --git a/note.txt b/note.txt\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/note.txt\n"
        "@@ -0,0 +1 @@\n"
        "+does not fix the reproducer\n",
        encoding="utf-8",
    )
    bad_patch = tmp_path / "bad.patch"
    bad_patch.write_text("this is not a unified diff\n", encoding="utf-8")
    repro = tmp_path / "test_repro.py"
    repro.write_text(
        "from app import VALUE\nassert VALUE == 2, VALUE\n",
        encoding="utf-8",
    )

    capsys.readouterr()
    rc = main(
        [
            "diff-test",
            "-d",
            str(repo),
            "--patch",
            str(good_patch),
            "--json",
            "--",
            sys.executable,
            "-c",
            "pass",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert payload["verdict"] == "unpatched_did_not_fail"
    assert payload["unpatched_exit_code"] == 0

    res = diff_test_patch(
        repo,
        bad_patch,
        [sys.executable, "-c", "raise SystemExit(1)"],
        timeout=30,
    )
    assert res.passed is False
    assert res.verdict == "patch_apply_failed"
    assert res.unpatched_exit_code != 0

    res = diff_test_patch(
        repo,
        incomplete_patch,
        [sys.executable, "test_repro.py"],
        inject_test=repro,
        inject_dest="test_repro.py",
        timeout=30,
    )
    assert res.passed is False
    assert res.verdict == "patched_still_fails"
    assert res.unpatched_exit_code != 0
    assert res.patched_exit_code != 0

    capsys.readouterr()
    rc = main(
        [
            "diff-test",
            "-d",
            str(repo),
            "--patch",
            str(good_patch),
            "--inject-test",
            str(repro),
            "--inject-dest",
            "test_repro.py",
            "--json",
            "--",
            sys.executable,
            "test_repro.py",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["verdict"] == "verified_flip"
    assert payload["unpatched_exit_code"] != 0
    assert payload["patched_exit_code"] == 0
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"
    assert not (repo / "test_repro.py").exists()


def test_mcp_jail_dry_run(monkeypatch, capsys) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test_secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_test_secret")
    capsys.readouterr()
    rc = main(
        [
            "mcp-jail",
            "--dry-run",
            "--pass-env",
            "AWS_SECRET_ACCESS_KEY",
            "--",
            sys.executable,
            "-c",
            "print('ok')",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert "GITHUB_TOKEN" in payload["scrubbed_env_keys"]
    assert "AWS_SECRET_ACCESS_KEY" not in payload["scrubbed_env_keys"]
    assert payload["wrapped_argv"][-3:] == [sys.executable, "-c", "print('ok')"]


def test_mcp_jail_live_scrubs_secrets_and_preserves_pass_env(
    monkeypatch, capfd
) -> None:
    # Avoid nested sandbox-exec failures in restricted CI runners; env scrubbing and
    # native stdio inheritance are what this test verifies.
    import shutil as _shutil

    real_which = _shutil.which
    monkeypatch.setattr(
        "ereme_box.cli.shutil.which",
        lambda name: None if name == "sandbox-exec" else real_which(name),
    )
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test_secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_test_secret")
    script = (
        "import json, os\n"
        "print(json.dumps({"
        "'GITHUB_TOKEN': os.environ.get('GITHUB_TOKEN'), "
        "'AWS_SECRET_ACCESS_KEY': os.environ.get('AWS_SECRET_ACCESS_KEY'), "
        "'EREME_MCP_JAIL': os.environ.get('EREME_MCP_JAIL')}))\n"
    )
    capfd.readouterr()
    rc = main(
        [
            "mcp-jail",
            "--pass-env",
            "AWS_SECRET_ACCESS_KEY",
            "--",
            sys.executable,
            "-c",
            script,
        ]
    )
    out, err = capfd.readouterr()
    assert rc == 0, err
    lines = [ln for ln in out.splitlines() if ln.strip()]
    payload = json.loads(lines[-1])
    assert payload["GITHUB_TOKEN"] is None
    assert payload["AWS_SECRET_ACCESS_KEY"] == "aws_test_secret"
    assert payload["EREME_MCP_JAIL"] == "1"


def test_run_and_diff_test_scrub_sensitive_env_by_default(
    tmp_path: Path, monkeypatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws_secret")

    probe = (
        "import json, os\n"
        "print(json.dumps({"
        "'GH': os.environ.get('GITHUB_TOKEN'),"
        "'OR': os.environ.get('OPENROUTER_API_KEY'),"
        "'AWS': os.environ.get('AWS_SECRET_ACCESS_KEY')}))\n"
    )
    res_default = run_in_ephemeral_worktree(repo, [sys.executable, "-c", probe])
    assert res_default.exit_code == 0
    assert json.loads(res_default.stdout.strip()) == {"GH": None, "OR": None, "AWS": None}

    res_pass = run_in_ephemeral_worktree(
        repo,
        [sys.executable, "-c", probe],
        pass_env=["AWS_SECRET_ACCESS_KEY"],
    )
    assert json.loads(res_pass.stdout.strip()) == {
        "GH": None,
        "OR": None,
        "AWS": "aws_secret",
    }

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
    diff_script = (
        "import os\n"
        "from app import VALUE\n"
        "assert os.environ.get('GITHUB_TOKEN') is None\n"
        "assert os.environ.get('OPENROUTER_API_KEY') is None\n"
        "assert VALUE == 2\n"
    )
    dres = diff_test_patch(repo, patch, [sys.executable, "-c", diff_script], timeout=30)
    assert dres.passed is True
    assert dres.verdict == "verified_flip"


def test_extract_repo_snapshot_and_cli(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    head_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    out = tmp_path / "snapshot"
    att = extract_repo_snapshot(repo, ["app.py"], out)
    assert att["schema"] == "ereme.snapshot.v1"
    assert att["head_sha"] == head_sha
    assert att["is_shallow"] is False
    assert att["total_bytes"] == len(b"VALUE = 1\n")
    assert att["max_bytes"] == 153600
    assert att["files"][0]["path"] == "app.py"
    assert att["files"][0]["bytes"] == len(b"VALUE = 1\n")
    assert att["files"][0]["age_days"] >= 0
    assert att["min_age_days"] >= 0
    assert att["within_age_window"] is True
    assert (out / "files" / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"
    on_disk = json.loads(
        (out / "snapshot_attestation.json").read_text(encoding="utf-8")
    )
    assert on_disk == att

    with pytest.raises(ValueError, match="max_bytes"):
        extract_repo_snapshot(repo, ["app.py"], tmp_path / "too_big", max_bytes=5)

    shallow_repo = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "1", repo.as_uri(), str(shallow_repo)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert (shallow_repo / ".git" / "shallow").exists()
    with pytest.raises(ValueError, match="Shallow clone detected"):
        extract_repo_snapshot(shallow_repo, ["app.py"], tmp_path / "shallow_snapshot")

    capsys.readouterr()
    cli_out = tmp_path / "cli_snapshot"
    rc = main(
        [
            "snapshot",
            "-d",
            str(repo),
            "--out",
            str(cli_out),
            "--file",
            "app.py",
            "--max-age-days",
            "14",
            "--max-bytes",
            "153600",
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["schema"] == "ereme.snapshot.v1"
    assert (cli_out / "snapshot_attestation.json").is_file()
    assert (cli_out / "files" / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"
