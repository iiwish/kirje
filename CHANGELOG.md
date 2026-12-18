# Changelog

All notable changes to Kirje are documented here. The project follows Semantic
Versioning and uses prerelease versions while the stable 1.0 contract is being
completed.

## [1.1.0] - 2026-12-18

### Breaking

- `kirje mcp install` no longer writes by default. Without `--apply` it
  returns a preview with `status: "dry_run"`; scripts that relied on the 1.0
  default must add `--apply`.

### Upgrade Notes

- `max_send_bytes` stored by 1.0 (`10485760`) is now enforced. Sends whose
  estimated size exceeds it are rejected with `resource_limit`; raise the limit
  with `kirje policy set` in an interactive terminal if needed.
- Keychain entries are keyed by account id only. Several Kirje configurations
  that use the same account id share one credential, and
  `kirje secret migrate` asks for terminal confirmation before it overwrites or
  deletes such entries.

### Added

- `kirje operation request-approval` shows governed mailbox operations in the
  native macOS approval dialog.
- `credential_backend = "keychain" | "file"` and
  `kirje secret migrate --to keychain|file`; `kirje doctor` reports the active
  backend and warns on the plaintext file backend. The migration result
  includes a `preflight` field listing target accounts it overwrites or
  deletes.
- `kirje mcp install` supports Claude Code and Codex, previews changes by
  default, writes only with `--apply`, and `kirje mcp uninstall` removes the
  entry.
- Stable error codes `human_presence_required`, `approval_surface_unavailable`,
  `client_config_read`, `client_config_write`, `client_config_invalid`,
  `client_config_conflict`, and `client_cli_failed`.
- Stable error codes `operation_kind_mismatch`, `approval_review_incomplete`,
  `client_config_unsupported_entry`, and `client_config_recovery_required`.
- `send|operation request-approval` results add `apply_attempted` and
  `final_status`; `applied` is kept and means only that apply was attempted.
- `mcp install|uninstall` results restore the 1.0 `status`, `command`, and
  `args` fields in `results[]`, including for `--dry-run`.

### Changed

- New installations store credentials in the OS credential store; existing
  `credentials.toml` installations keep the file backend until migrated.
- Widening an account policy requires an interactive terminal and typed
  account confirmation.
- `kirje mcp install` preserves JSONC comments and TOML formatting (including
  comments on updated values), writes atomically under an OS advisory lock that is released when the process
  exits,
  with a new timestamped `<file>.kirje-<UTC timestamp>.bak` backup that is
  shown in the preview and never overwritten, and refuses unparseable files.
- `max_send_bytes` is now enforced at plan and apply time against a documented
  estimate of the message size. The default for new policies is 16 MiB, which
  covers the 8 MiB attachment total after base64 encoding.
- Narrowing a recipient rule within its domain (for example `@example.org` to
  `alice@example.org`) is no longer treated as widening.
- Release builds use LTO with a single codegen unit.
- Removed the unwired owner-authority and credential-cleanup modules and the
  unreferenced authority SQL schema.

### Fixed

- `kirje mcp serve` no longer writes a CLI error envelope to stdout when it
  fails to start; the failure goes to stderr with a non-zero exit.
- Builds for non-macOS targets pass `clippy -D warnings`.

### Security

- The ledger refuses approving or claiming a send plan through `operation`
  commands and a mailbox operation through `send` commands; the approval dialog
  no longer offers unparseable operation payloads as raw JSON.
- The approval dialog can approve only content it shows completely; HTML bodies
  or truncated content require terminal review. Message-ID, In-Reply-To,
  References, and the Sent filing policy are shown in the dialog and terminal
  review. Expired or non-planned records are refused before a dialog opens.
- Policy changes are written only if the reviewed policy is still current
  (`config_concurrent_update` otherwise).
- `kirje mcp install` previews show only the values Kirje writes; Claude Code
  entries with extra fields such as `env`, and entries with another transport,
  are refused instead of copied onto a command line or converted; Claude Code
  changes are verified, and a failed update restores an entry Kirje wrote
  (other entries are recovered manually from the backup); `claude` output is no longer
  forwarded.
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
