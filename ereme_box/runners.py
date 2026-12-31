"""Built-in multi-language test runners for `ereme diff-test` (stdlib only)."""
from __future__ import annotations
import json
import os
import re
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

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
    combined = out + err
    if rc != 0 and ("no required module provides package" in combined
                    or "cannot find module providing package" in combined):
        go_mods = [p for p in sorted(wt.rglob("go.mod"))
                   if "vendor" not in p.relative_to(wt).parts
                   and not any(part.startswith("_bounty") for part in p.relative_to(wt).parts)]
        gowork = wt / "go.work"
        if len(go_mods) > 1 and not gowork.exists():
            versions: list[tuple[int, ...]] = []
            for gm in go_mods:
                m = re.search(r"^\s*go\s+(\d+(?:\.\d+)*)", _read(gm), re.M)
                if m:
                    versions.append(tuple(int(x) for x in m.group(1).split(".")))
            ver = "1.22"
            if versions:
                best = max(versions)
                ver = ".".join(str(x) for x in best)
            uses = []
            for gm in go_mods:
                rel_dir = gm.parent.relative_to(wt).as_posix()
                uses.append("\t." if rel_dir in ("", ".") else f"\t./{rel_dir}")
            gowork.write_text(
                f"go {ver}\n\nuse (\n" + "\n".join(dict.fromkeys(uses)) + "\n)\n",
                encoding="utf-8",
            )
            sums = wt / "go.work.sum"
            try:
                rc, out, err = run_cmd(argv, mod, {"GOWORK": str(gowork)})
            finally:
                for p in (gowork, sums):
                    try:
                        p.unlink()
                    except OSError:
                        pass
    return rc, out, err

def _cargo_pkg_name(toml_path: Path) -> str | None:
    if not toml_path.is_file():
        return None
    text = _read(toml_path)
    m = re.search(r'\[package\][^\[]*?^\s*name\s*=\s*"([^"]+)"', text, re.M | re.S)
    return m.group(1) if m else None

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
    combined = out + err
    lib_rs = crate / "src" / "lib.rs"
    pkg_name = _cargo_pkg_name(crate / "Cargo.toml")
    if (rc != 0 and "test result: FAILED" not in combined
            and lib_rs.is_file() and pkg_name):
        orig_lib = lib_rs.read_text(encoding="utf-8", errors="replace")
        ident = re.sub(r"[^A-Za-z0-9_]", "_", pkg_name)
        repro_code = _read(tfp)
        test_mod = (
            "\n#[cfg(test)]\nmod __ereme_repro_lib_test {\n"
            f"    #[allow(unused_imports)]\n    use crate as {ident};\n"
            "    use super::*;\n"
            f"{repro_code}\n}}\n"
        )
        temp_copy = crate / "tests" / f"{stem}.rs"
        if inject_rel != Path("tests") / f"{stem}.rs":
            try:
                if temp_copy != tfp and temp_copy.exists():
                    temp_copy.unlink()
            except OSError:
                pass
        try:
            lib_rs.write_text(orig_lib + test_mod, encoding="utf-8")
            rc, out, err = run_cmd(
                ["cargo", "test", "--config", "profile.test.debug-assertions=false",
                 "--lib", "-p", pkg_name, "__ereme_repro_lib_test", "--", "--nocapture"],
                wt, None,
            )
        finally:
            lib_rs.write_text(orig_lib, encoding="utf-8")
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

_PYPI_ALIASES = {
    "yaml": "pyyaml", "jwt": "pyjwt", "bs4": "beautifulsoup4",
    "PIL": "pillow", "dotenv": "python-dotenv",
}
_PY_MISSING_RE = re.compile(
    r"(?:ModuleNotFoundError|ImportError): No module named '([A-Za-z0-9_.-]+)'"
)
_PY_IMPORT_ERR = ("ModuleNotFoundError", "ImportError", "No module named")


def _local_py_module(top: str, py_paths: list[str]) -> bool:
    for p in py_paths:
        base = Path(p)
        if (base / top).exists() or (base / f"{top}.py").is_file():
            return True
    return False


def run_python_test(wt: Path, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    wt_res = wt.resolve()
    tfp = wt / inject_rel
    code = _read(tfp)
    py_paths: list[str] = []
    cur = tfp.resolve().parent
    while True:
        if not (cur / "__init__.py").exists():
            py_paths.append(str(cur))
        if cur == wt_res or cur.parent == cur or not cur.is_relative_to(wt_res):
            break
        cur = cur.parent
    py_paths.append(str(wt))
    py_paths.append(str(wt / "src"))
    pkgs = wt / "packages"
    if pkgs.is_dir():
        for d in sorted(pkgs.iterdir()):
            if not d.is_dir():
                continue
            src = d / "src"
            if src.is_dir() and not (src / "__init__.py").exists():
                py_paths.append(str(src))
            if not (d / "__init__.py").exists():
                py_paths.append(str(d))
    py_paths = list(dict.fromkeys(py_paths))
    extra_env = {"PYTHONPATH": os.pathsep.join(py_paths)}
    use_pytest = (("def test_" in code and "__main__" not in code)
                  or ("import pytest" in code and "__main__" not in code))

    def _argv() -> list[str]:
        if use_pytest:
            return [sys.executable, "-m", "pytest", "-q", str(tfp)]
        return [sys.executable, str(tfp)]

    argv = _argv()
    rc, out, err = run_cmd(argv, wt, extra_env)
    last_cmd = argv
    combined = out + err
    if rc == 0 or not any(m in combined for m in _PY_IMPORT_ERR):
        return rc, out, err

    def _discover(missing_text: str, current: list[str]) -> list[str]:
        added: list[str] = []
        for mod in _PY_MISSING_RE.findall(missing_text):
            top = mod.split(".")[0]
            if not top or _local_py_module(top, py_paths):
                continue
            pkg = _PYPI_ALIASES.get(top, top)
            if pkg not in current and pkg not in added:
                added.append(pkg)
        return added

    uv_bin = None if os.environ.get("EREME_DISABLE_UV") else shutil.which("uv")
    if uv_bin:
        with_pkgs = ["pytest"] if use_pytest else []
        for pkg in _discover(combined, with_pkgs):
            with_pkgs.append(pkg)
        if with_pkgs:
            for _ in range(3):
                uv_cmd = [uv_bin, "run", "--no-project"]
                for pkg in with_pkgs:
                    uv_cmd += ["--with", pkg]
                uv_cmd.append("python")
                if use_pytest:
                    uv_cmd += ["-m", "pytest", "-q", "--noconftest", "-o", "addopts=", str(tfp)]
                else:
                    uv_cmd.append(str(tfp))
                rc, out, err = run_cmd(uv_cmd, wt, extra_env)
                last_cmd = uv_cmd
                combined = out + err
                if rc == 0 or not any(m in combined for m in _PY_IMPORT_ERR):
                    break
                new_pkgs = _discover(combined, with_pkgs)
                if not new_pkgs:
                    break
                with_pkgs += new_pkgs

    combined = out + err
    if not any(m in combined for m in ("ImportError", "ModuleNotFoundError")):
        return rc, out, err
    raw_inits = re.findall(r'([A-Za-z0-9_./\\-]+/__init__\.py)', combined)
    raw_inits += re.findall(r'File "([^"]+/__init__\.py)"', combined)
    matched: list[tuple[str, str]] = []
    for raw in raw_inits:
        cand = Path(raw)
        if not cand.is_absolute():
            cand = wt / cand
        try:
            init_p = cand.resolve()
        except OSError:
            continue
        if not init_p.is_relative_to(wt_res):
            continue
        pname = ""
        for root in py_paths:
            rp = Path(root).resolve()
            if init_p.parent == rp:
                continue
            if rp in init_p.parents:
                pname = ".".join(init_p.parent.relative_to(rp).parts)
                break
        if pname:
            entry = (pname, str(init_p.parent))
            if entry not in matched:
                matched.append(entry)
    if not matched:
        return rc, out, err
    boot_lines = ["import importlib.machinery, sys, types"]
    seen_subs: set[str] = set()
    for pname, pdir in matched:
        parts = pname.split(".")
        for i in range(1, len(parts) + 1):
            sub = ".".join(parts[:i])
            if sub in seen_subs:
                continue
            seen_subs.add(sub)
            if i == len(parts):
                subdir = pdir
            else:
                subdir = str(Path(pdir).parents[len(parts) - i - 1])
            qsub = json.dumps(sub)
            qdir = json.dumps(subdir)
            boot_lines += [
                f"if {qsub} not in sys.modules:",
                f"    _m = types.ModuleType({qsub})",
                f"    _m.__path__ = [{qdir}]",
                f"    _m.__package__ = {qsub}",
                f"    _m.__file__ = {qdir} + '/__init__.py'",
                f"    _m.__spec__ = importlib.machinery.ModuleSpec({qsub}, None, is_package=True)",
                f"    _m.__spec__.submodule_search_locations = [{qdir}]",
                f"    sys.modules[{qsub}] = _m",
            ]
    orig_code = _read(tfp)
    try:
        tfp.write_text("\n".join(boot_lines) + "\n" + orig_code, encoding="utf-8")
        rc, out, err = run_cmd(last_cmd, wt, extra_env)
    finally:
        tfp.write_text(orig_code, encoding="utf-8")
    return rc, out, err


_VITEST_SHIM = """const __eremeTests = [];
globalThis.describe = (_n, f) => { if (typeof f === 'function') f(); };
globalThis.it = globalThis.test = (n, f) => { __eremeTests.push([n, f]); };
globalThis.beforeAll = () => {};
globalThis.afterAll = () => {};
globalThis.beforeEach = () => {};
globalThis.afterEach = () => {};
function __eremeFn(impl) {
  const f = (...a) => (impl ? impl(...a) : undefined);
  f.mock = { calls: [], results: [] };
  f.mockImplementation = (i) => { impl = i; return f; };
  f.mockReturnValue = (v) => { impl = () => v; return f; };
  f.mockResolvedValue = (v) => { impl = () => Promise.resolve(v); return f; };
  f.mockClear = () => f;
  return f;
}
globalThis.vi = {
  fn: __eremeFn,
  spyOn: (obj, key) => {
    const orig = obj ? obj[key] : undefined;
    const spy = __eremeFn(typeof orig === 'function' ? (...a) => orig.apply(obj, a) : undefined);
    if (obj) obj[key] = spy;
    spy.mockRestore = () => { if (obj) obj[key] = orig; };
    return spy;
  },
  restoreAllMocks: () => {},
  clearAllMocks: () => {},
  resetAllMocks: () => {},
};
function __eremeEq(a, b) {
  if (Object.is(a, b)) return true;
  try { return JSON.stringify(a) === JSON.stringify(b); } catch { return false; }
}
globalThis.expect = (actual) => {
  const mk = (inv) => {
    const check = (cond, msg) => { if (inv ? cond : !cond) throw new Error(msg); };
    const m = {
      toBe: (v) => check(Object.is(actual, v), 'expected ' + String(actual) + ' to be ' + String(v)),
      toEqual: (v) => check(__eremeEq(actual, v), 'toEqual failed'),
      toContain: (v) => check(actual != null && typeof actual.includes === 'function' ? actual.includes(v) : Array.from(actual || []).includes(v), 'toContain failed'),
      toBeTruthy: () => check(!!actual, 'toBeTruthy failed'),
      toBeFalsy: () => check(!actual, 'toBeFalsy failed'),
      toThrow: (msg) => {
        let threw = false;
        try { actual(); } catch (e) { threw = true; if (msg && !String(e).includes(msg)) throw e; }
        check(threw, 'toThrow failed');
      },
    };
    Object.defineProperty(m, 'not', { get: () => mk(!inv) });
    return m;
  };
  const base = mk(false);
  Object.defineProperty(base, 'rejects', {
    get: () => ({
      toThrow: async (msg) => {
        let threw = false;
        try { await actual; } catch (e) { threw = true; if (msg && !String(e).includes(msg)) throw e; }
        if (!threw) throw new Error('expected promise to reject');
      },
      toBe: async (v) => {
        let err;
        try { await actual; } catch (e) { err = e; }
        if (!Object.is(err, v)) throw new Error('rejects.toBe failed');
      },
    }),
  });
  return base;
};
(async () => {
  let failed = 0;
  for (const [n, fn] of __eremeTests) {
    try { await fn(); } catch (e) { failed++; console.error('FAIL', n, e); }
  }
  if (failed) process.exitCode = 1;
})();
"""


def run_typescript_test(wt: Path, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    tfp = wt / inject_rel
    code = _read(tfp)
    pkg_dir = _find_ancestor(tfp, "package.json", wt) or wt
    tsconfig_dir = _find_ancestor(tfp, "tsconfig.json", wt)
    extra_env = {"NODE_PATH": os.pathsep.join([str(pkg_dir / "node_modules"), str(wt / "node_modules")])}
    paths: dict[str, list[str]] = {}
    for pj in sorted(wt.glob("packages/*/package.json")):
        try:
            data = json.loads(_read(pj))
        except (OSError, ValueError):
            continue
        name = data.get("name") if isinstance(data, dict) else None
        if not name:
            continue
        pd = pj.parent
        target = None
        for cand in (pd / "src" / "index.ts", pd / "index.ts"):
            if cand.is_file():
                target = cand
                break
        if target is None:
            main = data.get("main")
            if main:
                mp = Path(main) if Path(main).is_absolute() else (pd / main)
                if mp.is_file():
                    target = mp
        if target is not None:
            rel = os.path.relpath(str(target), str(pkg_dir)).replace(os.sep, "/")
            paths[name] = [rel]
    ereme_tsconfig = pkg_dir / ".ereme.tsconfig.json"
    created_cfg = False
    cfg_p = (tsconfig_dir / "tsconfig.json") if tsconfig_dir else None
    if paths:
        opts = {"baseUrl": ".", "paths": paths}
        cfg_obj: dict = {"compilerOptions": opts}
        orig_cfg = (tsconfig_dir / "tsconfig.json") if tsconfig_dir else None
        if orig_cfg is not None and orig_cfg.is_file():
            rel_cfg = os.path.relpath(str(orig_cfg), str(pkg_dir)).replace(os.sep, "/")
            if not rel_cfg.startswith("."):
                rel_cfg = "./" + rel_cfg
            cfg_obj = {"extends": rel_cfg, "compilerOptions": opts}
        ereme_tsconfig.write_text(json.dumps(cfg_obj, indent=2), encoding="utf-8")
        created_cfg = True
        cfg_p = ereme_tsconfig
    try:
        use_vitest = bool(re.search(
            r'\bfrom\s+["\']vitest["\']|(?:^|[^\w.$])(?:describe|it|test)\s*\(\s*["\'`]',
            code,
        )) and ("node:test" not in code)
        vbin = next((p for p in (pkg_dir / "node_modules/.bin/vitest",
                                 wt / "node_modules/.bin/vitest") if p.is_file()), None)
        if use_vitest and vbin is not None:
            rc, out, err = run_cmd([str(vbin), "run", str(tfp)], pkg_dir, extra_env)
            if rc != 0 and "No test files found" in (out + err):
                vcfg = pkg_dir / ".ereme.vitest.config.mjs"
                vcfg.write_text(
                    f"export default {{ test: {{ include: ['**/{tfp.name}'] }} }}\n",
                    encoding="utf-8",
                )
                try:
                    rc, out, err = run_cmd(
                        [str(vbin), "run", "--config", str(vcfg), str(tfp)], pkg_dir, extra_env
                    )
                finally:
                    try:
                        vcfg.unlink()
                    except OSError:
                        pass
            return rc, out, err

        shimmed = use_vitest and vbin is None
        orig = code
        if shimmed:
            stripped = re.sub(
                r'^\s*import\s+[^;\n]*from\s+["\']vitest["\'][ \t]*;?[ \t]*$',
                "", code, flags=re.M,
            )
            tfp.write_text(_VITEST_SHIM + stripped, encoding="utf-8")
        try:
            suffix = tfp.suffix.lower()
            if suffix in (".ts", ".tsx", ".mts") and "node:test" not in code:
                argv = ["tsx", *(["--tsconfig", str(cfg_p)] if cfg_p else []), str(tfp)]
                rc, out, err = run_cmd(argv, pkg_dir, extra_env)
                if rc == 127:
                    rc, out, err = run_cmd(
                        ["node", "--experimental-strip-types", str(tfp)], pkg_dir, extra_env
                    )
            elif suffix in (".js", ".mjs") and shimmed and "node:test" not in code:
                rc, out, err = run_cmd(["node", str(tfp)], pkg_dir, extra_env)
            elif suffix in (".js", ".mjs") or "node:test" in code:
                rc, out, err = run_cmd(["node", "--test", str(tfp)], pkg_dir, extra_env)
            else:
                rc, out, err = run_cmd(["node", str(tfp)], pkg_dir, extra_env)
        finally:
            if shimmed:
                tfp.write_text(orig, encoding="utf-8")
        return rc, out, err
    finally:
        if created_cfg:
            try:
                ereme_tsconfig.unlink()
            except OSError:
                pass


def run_language_test(wt: Path, lang: str, inject_rel: Path, run_cmd: RunCmd) -> tuple[int, str, str]:
    lang = lang.lower()
    if lang in ("auto", ""):
        lang = detect_language(wt, inject_rel)
    dispatch = {
        "go": run_go_test, "rust": run_rust_test, "csharp": run_csharp_test,
        "solidity": run_solidity_test, "python": run_python_test,
        "typescript": run_typescript_test,
    }
    if lang in dispatch:
        return dispatch[lang](wt, inject_rel, run_cmd)
    raise ValueError(f"Unsupported language: {lang!r}")
