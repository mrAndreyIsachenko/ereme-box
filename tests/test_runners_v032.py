import os
import subprocess
from pathlib import Path

from ereme_box import __version__
from ereme_box.runners import (
    run_go_test,
    run_python_test,
    run_rust_test,
    run_typescript_test,
)


def test_version_is_032():
    assert __version__ == "0.3.2"


def test_go_runner_multimodule_ephemeral_go_work_and_cleanup(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n")
    sub = tmp_path / "submod"
    sub.mkdir()
    (sub / "go.mod").write_text("module example.com/demo/submod\n\ngo 1.23\n")
    tfp = sub / "repro_test.go"
    tfp.write_text(
        "package submod\n\nimport \"testing\"\n\n"
        "func TestSubmoduleCase(t *testing.T) {}\n"
    )
    calls = []
    seen_work = []

    def fake(argv, cwd, extra_env=None):
        calls.append((list(argv), cwd, extra_env))
        if len(calls) == 1:
            return 2, "", "no required module provides package example.com/demo/submod"
        gowork = tmp_path / "go.work"
        assert gowork.is_file()
        seen_work.append(gowork.read_text())
        assert extra_env is not None
        assert extra_env["GOWORK"] == str(gowork)
        return 0, "PASS", ""

    rc, out, err = run_go_test(tmp_path, Path("submod/repro_test.go"), fake)
    assert rc == 0 and out == "PASS"
    assert len(calls) == 2
    assert len(seen_work) == 1
    work_text = seen_work[0]
    assert "go 1.23" in work_text
    assert "\t." in work_text
    assert "./submod" in work_text
    assert not (tmp_path / "go.work").exists()


def test_rust_runner_workspace_subcrate_lib_fallback_and_restore(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/subcrate"]\nresolver = "2"\n'
    )
    crate = tmp_path / "crates" / "subcrate"
    (crate / "src").mkdir(parents=True)
    (crate / "Cargo.toml").write_text(
        '[package]\nname = "sub-crate"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    lib_rs = crate / "src" / "lib.rs"
    lib_rs.write_text("pub fn check() -> bool { true }\n")
    original_lib = lib_rs.read_bytes()
    repro = crate / "repro.rs"
    repro.write_text(
        "use sub_crate::check;\n\n"
        "#[test]\nfn repro_check() { assert!(check()); }\n"
    )
    calls = []
    seen_lib = []

    def fake(argv, cwd, extra_env=None):
        calls.append((list(argv), cwd, extra_env))
        if len(calls) == 1:
            assert "--test" in argv
            return 101, "", "error: no test target named `repro`"
        seen_lib.append(lib_rs.read_text())
        return 0, "running 1 test", ""

    rc, out, err = run_rust_test(tmp_path, Path("crates/subcrate/repro.rs"), fake)
    assert rc == 0
    assert len(calls) == 2
    fallback_argv = calls[1][0]
    assert "--lib" in fallback_argv
    assert "-p" in fallback_argv
    assert fallback_argv[fallback_argv.index("-p") + 1] == "sub-crate"
    assert len(seen_lib) == 1
    assert "use crate as sub_crate;" in seen_lib[0]
    assert lib_rs.read_bytes() == original_lib


def test_python_runner_uv_and_parent_init_moduletype_container(tmp_path, monkeypatch):
    # (a) uv resolution for missing external package
    script = tmp_path / "poc.py"
    script.write_text("import yaml\nprint(yaml.safe_load('a: 1'))\n")
    monkeypatch.setenv("EREME_DISABLE_UV", "0")
    monkeypatch.delenv("EREME_DISABLE_UV", raising=False)
    monkeypatch.setattr(
        "ereme_box.runners.shutil.which",
        lambda name: "/usr/bin/uv" if name == "uv" else None,
    )
    calls = []

    def fake_uv(argv, cwd, extra_env=None):
        calls.append((list(argv), cwd, extra_env))
        if len(calls) == 1:
            assert argv[0] == "/usr/bin/uv" or Path(argv[0]).name.startswith("python")
            return 1, "", "ModuleNotFoundError: No module named 'yaml'\n"
        return 0, "ok", ""

    rc, out, err = run_python_test(tmp_path, Path("poc.py"), fake_uv)
    assert rc == 0 and out == "ok"
    assert len(calls) == 2
    uv_argv = calls[1][0]
    assert uv_argv[0] == "/usr/bin/uv"
    assert uv_argv[1:3] == ["run", "--no-project"]
    with_idx = [i for i, tok in enumerate(uv_argv) if tok == "--with"]
    assert with_idx
    with_pkgs = [uv_argv[i + 1] for i in with_idx]
    assert "pyyaml" in with_pkgs
    assert "python" in uv_argv

    # (b) heavy parent __init__.py ImportError fallback uses real submodule
    pkg = tmp_path / "pkg"
    sub = pkg / "sub"
    sub.mkdir(parents=True)
    (pkg / "__init__.py").write_text("import _nonexistent_c_ext\n")
    (sub / "validator.py").write_text("def real_validate(x):\n    return x == 42\n")
    test_file = tmp_path / "test_real.py"
    orig_test = (
        "from pkg.sub.validator import real_validate\n"
        "def test_ok():\n    assert real_validate(42)\n"
    )
    test_file.write_text(orig_test)
    monkeypatch.setenv("EREME_DISABLE_UV", "1")

    def real_cmd(argv, cwd, extra_env=None):
        env = {**os.environ, **(extra_env or {})}
        proc = subprocess.run(
            argv, cwd=str(cwd), env=env, capture_output=True, text=True
        )
        return proc.returncode, proc.stdout, proc.stderr

    rc, out, err = run_python_test(
        tmp_path, Path("test_real.py"), real_cmd
    )
    assert rc == 0, f"stdout={out}\nstderr={err}"
    assert test_file.read_text() == orig_test


def test_typescript_runner_vitest_binary_and_esm_vitest_shim(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "demo"}\n')
    ts_file = tmp_path / "repro.test.ts"
    orig_ts = (
        "import { describe, it, expect, vi } from 'vitest';\n\n"
        "describe('demo', () => {\n"
        "  it('works', () => { expect(vi.fn(() => 1)()).toBe(1); });\n"
        "});\n"
    )

    # (a) vitest binary present, fallback to temporary config on No test files found
    ts_file.write_text(orig_ts)
    vbin = tmp_path / "node_modules" / ".bin" / "vitest"
    vbin.parent.mkdir(parents=True)
    vbin.write_text("#!/bin/sh\nexit 0\n")
    calls = []
    seen_cfg = []

    def fake_vitest(argv, cwd, extra_env=None):
        calls.append((list(argv), cwd, extra_env))
        if len(calls) == 1:
            assert argv[0] == str(vbin)
            return 1, "", "No test files found"
        vcfg = tmp_path / ".ereme.vitest.config.mjs"
        assert vcfg.is_file()
        seen_cfg.append(vcfg.read_text())
        assert "--config" in argv
        assert argv[argv.index("--config") + 1] == str(vcfg)
        return 0, "passed", ""

    rc, out, err = run_typescript_test(tmp_path, Path("repro.test.ts"), fake_vitest)
    assert rc == 0 and out == "passed"
    assert len(calls) == 2
    assert len(seen_cfg) == 1
    assert "repro.test.ts" in seen_cfg[0]
    assert not (tmp_path / ".ereme.vitest.config.mjs").exists()
    assert ts_file.read_text() == orig_ts

    # (b) vitest binary absent -> ESM shim prepended for tsx, node fallback on rc 127
    vbin.unlink()
    vbin.parent.rmdir()
    (tmp_path / "node_modules").rmdir()
    ts_file.write_text(orig_ts)
    calls2 = []
    seen_src = []

    def fake_tsx(argv, cwd, extra_env=None):
        calls2.append((list(argv), cwd, extra_env))
        src = ts_file.read_text()
        if len(calls2) == 1:
            assert argv[0] == "tsx"
            seen_src.append(src)
            assert "globalThis.vi" in src
            assert "import { describe, it, expect, vi } from 'vitest';" not in src
            return 127, "", "tsx: command not found"
        assert argv[:2] == ["node", "--experimental-strip-types"]
        seen_src.append(src)
        assert "globalThis.expect" in src
        return 0, "ok", ""

    rc, out, err = run_typescript_test(tmp_path, Path("repro.test.ts"), fake_tsx)
    assert rc == 0 and out == "ok"
    assert len(calls2) == 2
    assert len(seen_src) == 2
    assert all("globalThis.vi" in s for s in seen_src)
    assert ts_file.read_text() == orig_ts
