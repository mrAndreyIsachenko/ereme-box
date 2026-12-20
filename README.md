# ereme-box — Zero-Dependency Ephemeral Worktree & Seatbelt Sandbox for Coding Agents

[![CI](https://github.com/mrAndreyIsachenko/ereme-box/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/ereme-box/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ereme-box.svg)](https://pypi.org/project/ereme-box/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](./pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-success.svg)](./pyproject.toml)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24945467.svg)](https://doi.org/10.5281/zenodo.24945467)
[![Stratified-72 DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25465508.svg)](https://doi.org/10.5281/zenodo.25465508)

<p align="center">
  <img src="./assets/ereme-square.svg" alt="ereme-box Sator Square terminal session" width="100%">
</p>

`ereme-box` (CLI: `ereme`, from Latin/Greek *erēmus* — *isolated cell*) executes AI coding agents, test suites, and A/B simulations inside a **self-cleaning detached `git worktree`** with **read-only environment grafting** (`.venv`, `node_modules`) and **macOS `sandbox-exec` Seatbelt confinement** — capturing a clean unified diff while keeping your main checkout and host credentials untouched.

---

## 10-Second Quickstart (`0` Dependencies)

```bash
# 1. Jail any untrusted local MCP server (blocks ~/.ssh, ~/.aws, ~/.kube, disk writes, and scrubs tokens)
uvx ereme-box mcp-jail --offline-net -- npx -y @some-org/untrusted-mcp-server

# 2. Prove a security fix end-to-end (RED fail on unpatched worktree -> GREEN pass after remediation.patch)
uvx ereme-box diff-test \
  --patch remediation.patch \
  --inject-test poc_test.py \
  --inject-dest tests/test_poc_repro.py \
  --graft .venv \
  --offline-net \
  --json \
  -- pytest -q tests/test_poc_repro.py

# 2b. Auto-detect the language and run the built-in 6-language test runner
uvx ereme-box diff-test \
  --patch remediation.patch \
  --inject-test poc_test.rs \
  --inject-dest tests/poc_test.rs \
  --lang auto \
  --offline-net \
  --json

# 3. Run an agent or pytest in an isolated worktree with instant read-only .venv grafting
uvx ereme-box run \
  --graft .venv \
  --graft node_modules \
  --offline-net \
  --keep-patch candidate.patch \
  -- pytest -q
```

---

## Key Capabilities (`v0.3.1`)

- **MCP Server Jail (`ereme mcp-jail`):** Wraps any stdio MCP server in macOS `sandbox-exec` Seatbelt or Linux `bubblewrap` (`bwrap`) / `unshare -rn`, blocking reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.nebius`, `~/.config/gcloud`, `~/.kube`, `~/.docker` and scrubbing `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `NPM_TOKEN`, and `HF_TOKEN` from the child environment unless explicitly passed via `--pass-env`.
- **Differential Exploit & Patch Verifier (`ereme diff-test`):** Atomically verifies the `SecGym` red-to-green remediation invariant across disposable worktrees (`unpatched != 0` and `patched == 0` -> `verified_flip`) without touching your working tree. `--lang auto` detects the injected test and selects one of the built-in 6-ecosystem runners:
  - **`rust`:** Enables `profile.test.debug-assertions=false`, retries with `RUSTUP_TOOLCHAIN=stable`, and strips `#[cfg(feature)]` gates.
  - **`csharp`:** Ranks unit projects automatically and supports `TUnit` `--treenode-filter`.
  - **`solidity`:** Provides a legacy `<0.6.2` `solc` log shim and ephemeral Hardhat/Truffle `foundry.toml` remappings.
  - **`go`:** Dynamically matches `func Test*` names and passes them via `-run`.
  - **`python`** and **`typescript`:** Built-in runners for Python and TypeScript tests.
- **Sparse Blame-Preserving Snapshot (`ereme snapshot`):** Rejects shallow `--depth` clones (`.git/shallow`) and extracts `<150 KB` evidence snapshots with commit-age attestation (`snapshot_attestation.json`).

- **Zero-Copy Environment Grafting (`--graft PATH`, repeatable):** Symlinks heavy host environments (`.venv`, `ai/.venv`, `node_modules`) into the temporary worktree in `<5 ms`, keeps them **read-only** under Seatbelt, and automatically strips grafted symlinks before capturing `git diff` so patches never contain untracked symlink noise.
- **Companion Baseline Worktree (`--with-baseline REF`):** Mounts a second clean worktree at `REF` (e.g. `origin/main` or `HEAD~1`) with matching grafts and exports `$EREME_BASELINE` to the child process for single-command A/B regression and routing simulations:
  ```bash
  ereme run --ref HEAD --with-baseline origin/main --graft ai/.venv \
    -- python ai/tools/simulate_routing.py --baseline-root "$EREME_BASELINE"
  ```
- **Host Credential Read-Blocking (`--seatbelt`):** Automatically emits `(deny file-read* ...)` SBPL rules blocking agent subprocesses from reading `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.nebius`, and `~/.config/gcloud` (override explicitly with `--allow-host-secrets` when needed).
- **Inspectable Policy & Machine-Readable Output:**
  ```bash
  # Print the exact macOS Seatbelt (.sb) policy
  ereme profile --allow-write . --deny-network

  # Emit structured JSON (exit_code, duration_ms, changed_files, diff, baseline_dir)
  ereme run --graft .venv --json -- python -m pytest -q
  ```

---

## Companion Ecosystem (`RETEM · EDERE · TENET · EREME · METER`)

```text
R E T E M
E D E R E
T E N E T
E R E M E
M E T E R
```

- **[retem-wire](https://github.com/mrAndreyIsachenko/retem-wire)** (`retem` / `harness`) — **Wire:** zero-dep L7 guard proxy, KV-cache router & FinOps control plane for coding agents.
- **[edere-eval](https://github.com/mrAndreyIsachenko/edere-eval)** (`edere`) — **Verify:** deterministic AST/scope/test-tampering patch verifier, `<tool_call>`/`<think>` grader & DPO pair harvester.
- **[tenet-lab](https://github.com/mrAndreyIsachenko/tenet-lab)** (`tenet`) — **Weights:** subspace weight surgery, subspace-safe LoRA DPO & GGUF/MLX quantization foundry (`3B–125B`).
- **[ereme-box](https://github.com/mrAndreyIsachenko/ereme-box)** (`ereme`) — **Sandbox:** ephemeral `git worktree` & macOS Seatbelt execution cell.
- **[meter-scan](https://github.com/mrAndreyIsachenko/meter-scan)** (`meter`) — **Web:** Lighthouse-style Agent Web Readiness scanner & post-deploy gate.

## License

[MIT](./LICENSE) © Andrey Isachenko
