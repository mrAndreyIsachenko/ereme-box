"""Built-in multi-language test runners for `ereme diff-test` (stdlib only)."""
from __future__ import annotations
import re
import shutil
import sys
from pathlib import Path
from typing import Callable

SUPPORTED_LANGS = ("auto", "rust", "csharp", "solidity", "go", "python", "typescript")
RunCmd = Callable[[list[str], Path, dict[str, str] | None], tuple[int, str, str]]
_SUFFIX_LANGS = {
    ".rs": "rust", ".cs": "csharp", ".sol": "solidity", ".go": "go", ".py": "python",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript",
    ".js": "typescript", ".mjs": "typescript",
}
_LEGACY_SOLC = re.compile(r"pragma\s+solidity\s+[^;]*(?:0\.4\.|0\.5\.)")

def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")

def detect_language(wt: Path, inject_rel: Path | None = None) -> str:
    if inject_rel is not None:
        lang = _SUFFIX_LANGS.get(inject_rel.suffix.lower())
        if lang:
            return lang
    for manifests, lang in (
        (("Cargo.toml",), "rust"), (("foundry.toml",), "solidity"),
        (("go.mod",), "go"), (("pyproject.toml",), "python"), (("package.json",), "typescript"),
    ):
        if any((wt / m).exists() for m in manifests):
            return lang
    if any(wt.rglob("*.csproj")):
        return "csharp"
    if any(wt.glob("hardhat.config.*")):
        return "solidity"
    raise ValueError("Unable to detect project language from worktree manifests")

def _find_ancestor(start: Path, marker: str, root: Path) -> Path | None:
    cur = start if start.is_dir() else start.parent
    root = root.resolve()
    while True:
        if (cur / marker).exists():
            return cur
        if cur == root or cur.parent == cur:
            return None
        cur = cur.parent

def run_go_test(wt: Path, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    tfp = wt / inject_rel
    mod = _find_ancestor(tfp, "go.mod", wt)
    if mod is None:
        return 2, "", "go.mod not found"
    code = _read(tfp)
    go_fns = re.findall(r"^func\s+(Test[A-Za-z0-9_]*)\s*\(", code, re.M)
    run_pat = "^(" + "|".join(dict.fromkeys(go_fns)) + ")$" if go_fns else "TestBountyRepro"
    rel_pkg = "./" + tfp.parent.relative_to(mod).as_posix() if tfp.parent != mod else "."
    argv = ["go", "test", "-timeout", "45s", "-v", "-count=1", "-run", run_pat, rel_pkg]
    rc, out, err = run_cmd(argv, mod, None)
    if rc != 0:
        unused = re.findall(r'[^\s:]+:\d+:\d+: "([^"]+)" imported and not used', out + err)
        if unused:
            pkgs = set(unused)
            kept = [ln for ln in code.splitlines(keepends=True) if not any(f'"{p}"' in ln for p in pkgs)]
            tfp.write_text("".join(kept), encoding="utf-8")
            rc, out, err = run_cmd(argv, mod, None)
    return rc, out, err

def run_rust_test(wt: Path, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    tfp = wt / inject_rel
    crate = _find_ancestor(tfp, "Cargo.toml", wt)
    if crate is None:
        return 2, "", "Cargo.toml not found"
    stem = tfp.stem or "bounty_repro"
    target = crate / "tests" / f"{stem}.rs"
    target.parent.mkdir(parents=True, exist_ok=True)
    if tfp != target:
        shutil.copy2(tfp, target)
        tfp = target
    code = _read(tfp)
    if ("#[test]" not in code and "::test]" not in code
            and re.search(r"\bfn\s+main\s*\(\s*\)", code)):
        tfp.write_text(code + "\n#[test]\nfn __bounty_invoke_main() { main(); }\n", encoding="utf-8")
    manifest = str(crate / "Cargo.toml")
    cfg = ["--config", "profile.test.debug-assertions=false", "--manifest-path", manifest, "--test", stem]
    base = ["cargo", "test", *cfg, "--", "--nocapture"]
    rc, out, err = run_cmd(base, wt, None)
    combined = out + err
    if rc != 0 and any(t in combined for t in (
            "edition2024", "is not stabilized in this version of Cargo", "requires rustc")):
        rc, out, err = run_cmd(base, wt, {"RUSTUP_TOOLCHAIN": "stable"})
        combined = out + err
    if rc == 0 and "running 0 tests" in combined:
        orig = _read(tfp)
        stripped = re.sub(r"^\s*#!?\[cfg\([^\n]*feature[^\n]*\)\]\s*$", "", orig, flags=re.M)
        if stripped != orig:
            tfp.write_text(stripped, encoding="utf-8")
            rc, out, err = run_cmd(base, wt, None)
            combined = out + err
        if rc == 0 and "running 0 tests" in combined:
            rc, out, err = run_cmd(["cargo", "test", "--all-features", *cfg, "--", "--nocapture"], wt, None)
    return rc, out, err


_CS_HEAVY = re.compile(r"(integration|functional|e2e|smoke|stress|scale|manual|support|\.testing$)", re.I)
_CS_SDK = re.compile(r"microsoft\.net\.test\.sdk|xunit|nunit|mstest|tunit|<ispackable>\s*false")
_CS_PREF = re.compile(r"(\.test$|\.tests$|coretests|standalone)")

def select_csharp_test_project(wt: Path, hint_path: str = "") -> tuple[Path | None, str]:
    candidates = [p for p in sorted(wt.rglob("*.csproj"))
                  if "test" in p.name.lower() and "bench" not in p.name.lower()]
    if not candidates:
        return None, ""
    hint = Path(hint_path).name.lower() if hint_path else ""

    def _rank(p: Path) -> tuple:
        text = _read(p).lower() if p.is_file() else ""
        return (0 if hint and p.name.lower() == hint else 1, 0 if _CS_SDK.search(text) else 1,
                1 if _CS_HEAVY.search(p.stem) else 0, 0 if _CS_PREF.search(p.stem.lower()) else 1,
                -text.count("<projectreference"), len(str(p)))

    tp = min(candidates, key=_rank)
    csproj = _read(tp) if tp.is_file() else ""
    low = csproj.lower()
    fw = "xunit"
    if '"tunit"' in low:
        fw = "tunit"
    else:
        blobs = [csproj]
        dp = tp.parent / "Directory.Packages.props"
        if dp.is_file():
            blobs.append(_read(dp))
        blobs += [_read(f) for f in list(tp.parent.glob("*Test*.cs"))[:3] if f.is_file()]
        blob = "\n".join(blobs).lower()
        fw = ("tunit" if "tunit.core" in blob or "tunit" in low else
              "nunit" if "nunit" in low else "mstest" if "mstest" in low else "xunit")
    return tp, fw

def run_csharp_test(wt: Path, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    tfp = wt / inject_rel
    tp, fw = select_csharp_test_project(wt, str(tfp))
    if tp is None:
        return 2, "", "csproj not found"
    if tp.parent != tfp.parent:
        target = tp.parent / tfp.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(tfp, target)
        tfp = target
    stem = tfp.stem
    filter_stem = stem[:-5] if stem.endswith("Tests") and len(stem) > 5 else (stem or "BountyRepro")
    base = ["dotnet", "test", str(tp), "--nologo", "-p:TreatWarningsAsErrors=false",
            "-p:NuGetAudit=false", "-p:WarningLevel=0"]
    tunit_cmd = [*base, "--output", "Detailed", "--", "--treenode-filter",
                 f"/*/*/*{filter_stem}*/*", "--show-stdout", "All"]
    if fw == "tunit":
        return run_cmd(tunit_cmd, tp.parent, None)
    vstest = [*base, "--logger", "console;verbosity=detailed", "--filter", f"FullyQualifiedName~{filter_stem}"]
    rc, out, err = run_cmd(vstest, tp.parent, None)
    if rc != 0 and "--treenode-filter" in (out + err):
        rc, out, err = run_cmd(tunit_cmd, tp.parent, None)
    return rc, out, err

def adapt_solidity_legacy_solc(code: str) -> str:
    if not _LEGACY_SOLC.search(code):
        return code
    code = re.sub(r"^[^\n]*import[^\n]*forge-std[^\n]*;\s*$", "", code, flags=re.M)
    code = re.sub(r"\bis\s+Test\b", "", code)
    if "event log(" not in code:
        code = re.sub(r"(contract\s+\w+\s*\{)", r"\1\n    event log(string);", code, count=1)
    return re.sub(r"\bconsole\.log\(", "emit log(", code)

def _find_sol_root(tfp: Path, wt: Path) -> Path:
    root = wt.resolve()
    for cand in [tfp.parent, *tfp.parent.parents]:
        if (any(cand.glob("hardhat.config.*")) or any(cand.glob("truffle*.js"))
                or (cand / "contracts").is_dir()):
            return cand
        if cand == root or cand.parent == cand:
            break
    return root

def run_solidity_test(wt: Path, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    tfp = wt / inject_rel
    code = _read(tfp)
    if _LEGACY_SOLC.search(code):
        adapted = adapt_solidity_legacy_solc(code)
        if adapted != code:
            tfp.write_text(adapted, encoding="utf-8")
    foundry_root = _find_ancestor(tfp, "foundry.toml", wt)
    if foundry_root is not None:
        rel = tfp.relative_to(foundry_root).as_posix()
        return run_cmd(["forge", "test", "--match-path", rel, "-vv"], foundry_root, None)
    sol_root = _find_sol_root(tfp, wt)
    dest_dir = sol_root / "_bounty_forge_test"
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(tfp, dest_dir / tfp.name)
    remappings: list[str] = []
    if (sol_root / "contracts").is_dir():
        remappings.append("contracts/=contracts/")
    forge_std = Path.home() / ".foundry" / "lib" / "forge-std" / "src"
    if forge_std.exists():
        remappings.append(f"forge-std/={forge_std.as_posix()}/")
    for nm in (sol_root / "node_modules", wt.resolve() / "node_modules"):
        if nm.is_dir():
            try:
                rel_nm = nm.resolve().relative_to(sol_root.resolve()).as_posix()
            except ValueError:
                rel_nm = nm.resolve().as_posix()
            remappings += [f"{e.name}/={rel_nm}/{e.name}/" for e in sorted(nm.iterdir())
                           if e.is_dir() and not e.name.startswith(".")]
    rem_lines = "\n".join(f'  "{r}",' for r in dict.fromkeys(remappings))
    toml = ('[profile.default]\nsrc = "_bounty_forge_test"\ntest = "_bounty_forge_test"\n'
            'out = "_bounty_forge_out"\nlibs = ["node_modules", "lib"]\n'
            f'auto_detect_solc = true\nremappings = [\n{rem_lines}\n]\n')
    ftoml = sol_root / "foundry.toml"
    ftoml.write_text(toml, encoding="utf-8")
    try:
        return run_cmd(["forge", "test", "--match-path", f"_bounty_forge_test/{tfp.name}", "-vv"], sol_root, None)
    finally:
        try:
            ftoml.unlink()
        except OSError:
            pass

def run_language_test(wt: Path, lang: str, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    lang = lang.lower()
    if lang in ("auto", ""):
        lang = detect_language(wt, inject_rel)
    tfp = wt / inject_rel
    dispatch = {"go": run_go_test, "rust": run_rust_test, "csharp": run_csharp_test, "solidity": run_solidity_test}
    if lang in dispatch:
        return dispatch[lang](wt, inject_rel, run_cmd)
    if lang == "python":
        return run_cmd([sys.executable, "-m", "pytest", "-q", str(tfp)], wt, None)
    if lang == "typescript":
        code = _read(tfp)
        node = tfp.suffix.lower() in (".js", ".mjs") or "node:test" in code
        return run_cmd(["node", "--test", str(tfp)] if node else ["tsx", str(tfp)], wt, None)
    raise ValueError(f"Unsupported language: {lang!r}")
