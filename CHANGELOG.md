# Changelog

All notable changes to Kirje are documented here. The project follows Semantic
Versioning and uses prerelease versions while the stable 1.0 contract is being
completed.

## [Unreleased]

### Added

- `kirje operation request-approval` shows governed mailbox operations in the
  native macOS approval dialog.
- `credential_backend = "keychain" | "file"` and
  `kirje secret migrate --to keychain|file`; `kirje doctor` reports the active
  backend and warns on the plaintext file backend.
- `kirje mcp install` supports Claude Code and Codex, previews changes by
  default, writes only with `--apply`, and `kirje mcp uninstall` removes the
  entry.
- Stable error codes `human_presence_required`, `approval_surface_unavailable`,
  `client_config_read`, `client_config_write`, `client_config_invalid`,
  `client_config_conflict`, and `client_cli_failed`.

### Changed

- New installations store credentials in the OS credential store; existing
  `credentials.toml` installations keep the file backend until migrated.
- Widening an account policy requires an interactive terminal and typed
  account confirmation.
- `kirje mcp install` preserves JSONC comments and TOML formatting, writes
  atomically with a `.kirje.bak` backup, and refuses unparseable files.
- Release builds use LTO with a single codegen unit.
- Removed the unwired owner-authority and credential-cleanup modules.

### Security

- The macOS approval dialog passes all plan content through `argv` instead of
  script source, closing an AppleScript injection, and shows To, Cc, Bcc, body,
  attachments, digest, and expiry.
- Updated `lettre` and `serde_json` for RUSTSEC-2026-0649, 0650, 0659, and
  0665–0669.

## [1.0.0-alpha.1] - 2026-09-04

### Added

- First distributable Security Alpha for the Kirje CLI and MCP server.
- Capability-anchored, no-follow, bounded local file input and private atomic
  configuration replacement.
- Authority-backed credential cleanup with atomic grant claim, opaque delete
  permits, idempotent OS-keyring deletion, durable terminal events, and exact
  failure recovery.
- Cross-platform CI and tagged binary release automation.

### Changed

- Raised the source-build minimum Rust version to 1.95.
- Raised JSON send/draft input to the documented 24 MiB envelope and mailbox
  operation input to 1 MiB while retaining lower domain limits.
- Updated `chacha20` to 0.10.2, removing the yanked dependency blocker.

### Security

- File metadata and consumed bytes come from the same opened handle.
- Final-component links and non-regular file inputs are rejected.
- Concurrent Kirje configuration writers are serialized before the opened-file
  identity check, so exactly one stale compare-and-swap contender succeeds.
- Parent-directory durability uses a syncable capability-relative handle on
  Unix and avoids unsupported directory flushes on Windows.
- Directory inputs produce the same stable non-regular-file rejection on Unix
  and Windows, including when the platform refuses the initial open.
- Repository text is checked out with LF endings so embedded schema and fixture
  bytes remain deterministic on Windows.
- Credential cleanup does not expose credential presence or locator material.

[1.0.0-alpha.1]: https://github.com/iiwish/kirje/releases/tag/v1.0.0-alpha.1
