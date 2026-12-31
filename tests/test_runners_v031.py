import json
import subprocess
from pathlib import Path

from ereme_box import cli
from ereme_box.runners import (
    adapt_solidity_legacy_solc,
    run_csharp_test,
    run_go_test,
    run_rust_test,
    run_solidity_test,
    select_csharp_test_project,
)


def test_go_runner_dynamic_names_and_unused_import_retry(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/demo\n\ngo 1.21\n")
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    tfp = pkg / "repro_test.go"
    tfp.write_text(
        'package pkg\n\nimport (\n\t"testing"\n\t"fmt"\n)\n\n'
        "func TestFirstCase(t *testing.T) {}\n"
        "func TestSecondCase(t *testing.T) {}\n"
    )
    calls = []

    def fake(argv, cwd, extra_env=None):
        calls.append((list(argv), cwd, extra_env))
        if len(calls) == 1:
            return 2, "", 'pkg/repro_test.go:4:2: "fmt" imported and not used'
        return 0, "PASS", ""

    rc, out, err = run_go_test(tmp_path, Path("pkg/repro_test.go"), fake)
    assert rc == 0 and out == "PASS"
    assert len(calls) == 2
    argv = calls[0][0]
    assert argv[argv.index("-run") + 1] == "^(TestFirstCase|TestSecondCase)$"
    assert '"fmt"' not in tfp.read_text()


def test_rust_runner_debug_assertions_edition2024_and_cfg_feature_strip(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (tmp_path / "repro.rs").write_text(
        '#[cfg(feature = "experimental")]\nfn main() { panic!("boom"); }\n'
    )
    calls = []

    def fake(argv, cwd, extra_env=None):
        calls.append((list(argv), cwd, extra_env))
        n = len(calls)
        if n == 1:
            return 101, "", "feature `edition2024` is required"
        if n == 2:
            return 0, "running 0 tests", ""
        return 101, "running 1 test\ntest __bounty_invoke_main ... FAILED", ""

    rc, out, err = run_rust_test(tmp_path, Path("repro.rs"), fake)
    assert rc == 101
    assert "profile.test.debug-assertions=false" in calls[0][0]
    assert calls[0][2] is None
    assert calls[1][2] == {"RUSTUP_TOOLCHAIN": "stable"}
    target = tmp_path / "tests" / "repro.rs"
    text = target.read_text()
    assert "__bounty_invoke_main" in text
    assert "#[cfg(feature" not in text


def test_csharp_project_ranking_and_tunit_treenode_filter(tmp_path):
    integ = tmp_path / "src" / "App.IntegrationTests"
    unit = tmp_path / "src" / "App.Tests"
    integ.mkdir(parents=True)
    unit.mkdir(parents=True)
    sdk = '<PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.0.0" />'
    (integ / "App.IntegrationTests.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>{sdk}</ItemGroup></Project>'
    )
    (unit / "App.Tests.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>{sdk}'
        '<ProjectReference Include="../App/App.csproj" /></ItemGroup></Project>'
    )
    sample = unit / "SampleTest.cs"
    sample.write_text("using TUnit.Core;\n")
    tp, fw = select_csharp_test_project(tmp_path)
    assert tp == unit / "App.Tests.csproj"
    assert fw == "tunit"

    inject = tmp_path / "BountyReproTests.cs"
    inject.write_text("public class BountyReproTests {}\n")
    calls = []

    def fake_tunit(argv, cwd, extra_env=None):
        calls.append(list(argv))
        return 0, "PASS", ""

    rc, out, err = run_csharp_test(tmp_path, Path("BountyReproTests.cs"), fake_tunit)
    assert rc == 0
    argv = calls[0]
    for token in ("--treenode-filter", "/*/*/*BountyRepro*/*", "--show-stdout", "All"):
        assert token in argv

    sample.write_text("using Xunit;\n")
    calls.clear()

    def fake_fallback(argv, cwd, extra_env=None):
        calls.append(list(argv))
        if len(calls) == 1:
            return 1, "", "unknown option --treenode-filter"
        return 0, "PASS", ""

    rc, out, err = run_csharp_test(tmp_path, Path("BountyReproTests.cs"), fake_fallback)
    assert rc == 0
    assert len(calls) == 2
    assert "--filter" in calls[0]
    assert "--treenode-filter" in calls[1]
    assert "/*/*/*BountyRepro*/*" in calls[1]


def test_solidity_legacy_solc_and_hardhat_ephemeral_foundry_toml(tmp_path):
    legacy = (
        'pragma solidity ^0.5.16;\nimport "forge-std/Test.sol";\n'
        "contract Repro is Test { function testIt() public { console.log(\"hit\"); } }\n"
    )
    adapted = adapt_solidity_legacy_solc(legacy)
    assert "forge-std" not in adapted
    assert "is Test" not in adapted
    assert "event log(string);" in adapted
    assert 'emit log("hit");' in adapted

    wt = tmp_path / "hardhat"
    (wt / "contracts").mkdir(parents=True)
    (wt / "hardhat.config.js").write_text("module.exports = {};\n")
    (wt / "contracts" / "Vault.sol").write_text("contract Vault {}\n")
    (wt / "node_modules" / "@openzeppelin" / "contracts").mkdir(parents=True)
    tfp = wt / "test" / "Repro.t.sol"
    tfp.parent.mkdir(parents=True)
    tfp.write_text("pragma solidity ^0.8.20;\ncontract R { function testIt() public {} }\n")
    seen = []

    def fake(argv, cwd, extra_env=None):
        ftoml = cwd / "foundry.toml"
        assert ftoml.exists()
        text = ftoml.read_text()
        assert "@openzeppelin/=" in text
        assert "contracts/=contracts/" in text
        seen.append(text)
        return 0, "ok", ""

    rc, out, err = run_solidity_test(wt, Path("test/Repro.t.sol"), fake)
    assert rc == 0 and len(seen) == 1
    assert not (wt / "foundry.toml").exists()


def test_cli_diff_test_lang_auto_end_to_end(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\npythonpath = ["."]\n'
    )
    (repo / "calc.py").write_text("def divide(a, b):\n    return a // b\n")
    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
        )
    git("init")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    git("add", ".")
    git("commit", "-m", "init")

    patch = tmp_path / "fix.patch"
    patch.write_text(
        "diff --git a/calc.py b/calc.py\n"
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -1,2 +1,4 @@\n"
        " def divide(a, b):\n"
        "+    if b == 0:\n"
        "+        raise ValueError('zero')\n"
        "     return a // b\n"
    )
    poc = tmp_path / "poc.py"
    poc.write_text(
        "import pytest\nfrom calc import divide\n\n"
        "def test_divide_zero():\n"
        "    with pytest.raises(ValueError):\n"
        "        divide(1, 0)\n"
    )
    rc = cli.main([
        "diff-test", "--repo", str(repo), "--patch", str(patch),
        "--inject-test", str(poc), "--inject-dest", "tests/test_poc.py",
        "--lang", "auto", "--json",
    ])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "verified_flip"
