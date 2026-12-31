# Security Policy & Coordinated Vulnerability Disclosure (`ereme-box`)

## 1. Reporting a Vulnerability in `ereme-box`

If you discover a security vulnerability in `ereme-box` (OS sandbox escapes in macOS Seatbelt or Linux `bubblewrap`, `--offline-net` bypasses, secret-path masking, `mcp-jail`, or read-only `--graft` confinement in `diff-test`), please **do not open a public GitHub issue**.

- **Preferred channel:** GitHub [Private Vulnerability Reporting](https://github.com/mrAndreyIsachenko/ereme-box/security/advisories/new) on this repository.
- **Direct contact:** [`andrey.isachenko@tenet-lab.org`](mailto:andrey.isachenko@tenet-lab.org)
- **Response SLA:** Initial triage acknowledgement within **48 hours**; verified remediation patch and advisory timeline within **7 days**.

Supported versions receiving security updates: `ereme-box >= 0.3.3` (`main` branch and latest PyPI release).

## 2. Security Boundaries

`ereme-box` provides defense-in-depth OS-level sandboxing for ephemeral git worktree execution, two-phase `RED -> GREEN` patch verification (`diff-test`), and MCP stdio server jailing (`mcp-jail`):
- Filesystem write confinement (`allow_write_dirs`) and read-only protection of host repositories and grafted dependency caches (`read_only_dirs`).
- Host credential masking (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.nebius`, `~/.config/gcloud`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`) and environment scrubbing.
- Fail-closed `--require-sandbox` enforcement (`EX_CONFIG` exit code `78`) when functional Seatbelt or Linux `bwrap` namespaces are unavailable.
