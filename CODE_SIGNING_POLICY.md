# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org).

---

## Signing Scope

This policy applies to all officially released Windows executable binaries of **CoreFlow** (`CoreFlow.exe` and `CoreFlow_Setup.exe`) published through [GitHub Releases](https://github.com/neverloselkb/coreFlow/releases).

## Build & Signing Integrity

- **Reproducible CI Builds Only**: Signed binaries are built exclusively from public source code in this repository using GitHub Actions ([`.github/workflows/release.yml`](.github/workflows/release.yml)) triggered by version tags (`v*`) on the `main` branch.
- **No Local Binary Signing**: Locally compiled binaries are never submitted for official release signing.
- **Integrity Verification**: Every release publishes a `SHA256SUMS.txt` checksum manifest alongside the signed binaries, and the built-in updater enforces fail-closed SHA-256 verification before applying updates.

## Roles & Responsibilities

| Role | GitHub Account | Responsibility |
| :--- | :--- | :--- |
| **Maintainer / Committer** | `@neverloselkb` | Source code development, security review, and release tagging |
| **Approver** | `@neverloselkb` | Reviewing GitHub Actions build artifacts and approving signing requests in SignPath |

## Privacy & Security Commitments

- **Privacy Policy**: See [`PRIVACY.md`](PRIVACY.md). CoreFlow operates locally and does not collect telemetry or transmit user data to third-party servers.
- **Security Policy**: See [`SECURITY.md`](SECURITY.md) for supported versions, local loopback isolation, and vulnerability disclosure procedures.
