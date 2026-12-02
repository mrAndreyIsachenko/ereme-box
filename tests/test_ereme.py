from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from ereme_box.cli import build_seatbelt_profile, main, run_in_ephemeral_worktree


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
