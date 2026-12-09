from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from ereme_box.cli import build_seatbelt_profile, main, run_in_ephemeral_worktree

HOME = Path.home()


def _init_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app.py"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", "init"], check=True, capture_output=True)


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
        [sys.executable, "-c", "from pathlib import Path; Path('app.py').write_text('VALUE = 2\\n')"],
    )
    assert res.exit_code == 0
    assert res.changed_files == ["app.py"]
    assert "+VALUE = 2" in res.diff
    # Main checkout remains untouched and worktree is cleaned up
    assert (repo / "app.py").read_text(encoding="utf-8") == "VALUE = 1\n"

    patch_out = tmp_path / "out.patch"
    rc = main(["run", "-d", str(repo), "--keep-patch", str(patch_out), "--", sys.executable, "-c", "open('app.py','w').write('VALUE = 3\\n')"])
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
            run_in_ephemeral_worktree(repo, [sys.executable, "-c", ""], graft_paths=[bad])
        except ValueError:
            pass
        else:
            raise AssertionError(f"Expected ValueError for graft path {bad!r}")



def test_with_baseline_exports_companion_worktree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-am", "second"], check=True, capture_output=True)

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
