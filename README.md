# ereme-box — Zero-Dependency Ephemeral Worktree & Seatbelt Sandbox

[![CI](https://github.com/mrAndreyIsachenko/ereme-box/actions/workflows/ci.yml/badge.svg)](https://github.com/mrAndreyIsachenko/ereme-box/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/ereme-box.svg)](https://pypi.org/project/ereme-box/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

`ereme-box` (CLI: `ereme`, from Latin/Greek *erēmus* — *solitude / isolated cell*) runs untrusted AI coding agent commands inside a **disposable detached `git worktree`** with optional **macOS `sandbox-exec` Seatbelt write/network confinement**, capturing any resulting unified diff while leaving your main working tree untouched.

```bash
# Run an agent or test command in a self-cleaning worktree and capture the patch
uvx --from ereme-box ereme run --seatbelt --deny-network --keep-patch candidate.patch -- pytest -q

# Inspect the generated macOS Seatbelt SBPL policy
uvx --from ereme-box ereme profile --allow-write . --deny-network
```

## Companion Ecosystem (`RETEM · EDERE · TENET · EREME · METER`)

- **[tenet-lab](https://github.com/mrAndreyIsachenko/tenet-lab)** (`tenet`) — Weight surgery & quantization foundry (`3B–125B`)
- **[retem-wire](https://github.com/mrAndreyIsachenko/retem-wire)** (`retem`) — Zero-dep L7 guard proxy & FinOps harness for coding agents
- **[meter-scan](https://github.com/mrAndreyIsachenko/meter-scan)** (`meter`) — Agent readiness scanner for the external web
- **[ereme-box](https://github.com/mrAndreyIsachenko/ereme-box)** (`ereme`) & **[edere-eval](https://github.com/mrAndreyIsachenko/edere-eval)** (`edere`) — Sandbox & patch evaluation primitives

## License

[MIT](./LICENSE) © Andrey Isachenko
