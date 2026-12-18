<div align="center">
  <img src="website/public/favicon.svg" alt="Kirje Logo" width="84" height="84" />
  <h1>Kirje</h1>
  <p><strong>The Safe, Local-First Email CLI &amp; MCP Engine Built for AI Agents</strong></p>
  <p>
    Give Claude Desktop, Cursor, Zed, and autonomous agents safe access to your real inbox.<br />
    Zero cloud relay. Human approval for every send and delete. Native 163 / QQ / Gmail / IMAP support.
  </p>

  <p>
    <a href="https://github.com/iiwish/kirje/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/iiwish/kirje/ci.yml?branch=main&style=flat-square&logo=github&label=CI" alt="CI Status" /></a>
    <a href="https://github.com/iiwish/kirje/releases"><img src="https://img.shields.io/github/v/release/iiwish/kirje?style=flat-square&color=10b981" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License" /></a>
    <img src="https://img.shields.io/badge/rust-1.95%2B-orange?style=flat-square&logo=rust" alt="Rust 1.95+" />
    <img src="https://img.shields.io/badge/MCP-26%20Tools-8b5cf6?style=flat-square" alt="MCP 26 Tools" />
  </p>

  <p>
    <a href="https://kirje.app">Website</a> •
    <a href="#-quick-start-30s">Quick Start</a> •
    <a href="#-the-security-model">Security Model</a> •
    <a href="#-why-kirje">Why Kirje</a> •
    <a href="#-mcp-integration">MCP Tools</a> •
    <a href="docs/agent-guide.md">Agent Guide</a> •
    <a href="README.zh-CN.md">简体中文</a>
  </p>
</div>

---

## ⚡ Why Kirje?

Connecting an LLM directly to your primary email inbox with naive scripts or hosted APIs exposes you to catastrophic risks: **indirect prompt injection** hidden inside an incoming email can trick an agent into exfiltrating sensitive threads, deleting your inbox, or spamming contacts. Meanwhile, most open-source MCP servers store passwords in plaintext JSON and break immediately on non-standard IMAP handshakes (like NetEase 163 or QQ Mail).

**Kirje** re-engineers email access for AI agents from the ground up in Rust:

| Capability | **Kirje (Rust Local Engine)** | Naive Open-Source MCP | Hosted Agent Email APIs |
| :--- | :--- | :--- | :--- |
| **Prompt Injection Containment** | ✅ **Immutable Plan → Human Approve → Apply** | ❌ None (LLM sends/deletes directly) | ❌ API key only |
| **Privacy & Data Ownership** | ✅ **100% Local-First, zero cloud relay** | ✅ Local | ❌ Routed via 3rd-party cloud |
| **Existing Personal Inbox** | ✅ **Connects to your real accounts** | ✅ Partial | ❌ New domain addresses only |
| **Secret Isolation** | ✅ **OS credential store by default, never in the agent process** | ❌ Plaintext in MCP JSON / env | Cloud API Token |
| **Global & China Mail Quirks** | ✅ **Native RFC 2971 & Coremail fixes** | ❌ Fails 163 / QQ handshakes often | — N/A |
| **Token Efficiency** | ✅ **HTML sanitization + `message_triage`** | ❌ Raw HTML blows up LLM context | Partial |

---

## 🛡️ The Security Model

```text
Agent decides what should happen.
Kirje reports mailbox facts and executes only human-approved operations.
```

Kirje enforces a strict physical boundary between **autonomous planning** and **irreversible execution**:

```mermaid
flowchart LR
    A["AI Agent (MCP)"] -->|"1. message_send_plan"| B["Local SQLite Ledger<br/>(SHA-256 Locked)"]
    B -->|"2. Human Boundary<br/>(No MCP approve tool)"| C{"Human Approval<br/>Native Dialog / TTY"}
    C -->|"Reject"| D["Neutralized<br/>Nothing Sent"]
    C -->|"Approve"| E["3. At-most-once Apply<br/>(SMTP / IMAP)"]
```

1. **Untrusted by Default**: Every email body, subject, header, and attachment is explicitly flagged `"untrusted": true` and HTML-sanitized before reaching the LLM.
2. **Physical Authority Separation**: The MCP server exposes **zero approval tools**. An agent can draft and stage an immutable `SendPlan` or `OperationPlan` bound to a SHA-256 digest, but cannot approve it.
3. **Frictionless Human Approval**: Approve plans via a native macOS dialog that shows the full plan (`kirje send request-approval <id> --apply`, `kirje operation request-approval <id>`) or an interactive human terminal (`kirje send approve <id>`).
4. **OS Credential Store by Default**: Credentials live in the macOS Keychain / Windows Credential Manager / Secret Service. A private `0600` plaintext file is an explicit opt-in that `kirje doctor` always reports. **Exception:** an existing installation that already has a `credentials.toml` and no configured backend keeps using that file until you run `kirje secret migrate --to keychain`; Kirje never migrates silently. `kirje secret migrate --to keychain|file` makes the target hold exactly the source credentials (stale target copies of removed accounts are deleted and listed), verifies every account, and on failure restores the target's previous state. Credentials are never passed via CLI flags and never exposed in output.

---

## 🚀 Quick Start (30s)

### 1. Install

Requires **Rust 1.95+** (or build from source):

```bash
cargo install --git https://github.com/iiwish/kirje kirje-cli
```

<details>
<summary>Or build from local clone</summary>

```bash
git clone https://github.com/iiwish/kirje.git
cd kirje
cargo build --release
# Binary is at ./target/release/kirje
```

</details>

### 2. Discover & Connect Your Email

Kirje auto-discovers verified endpoints, TLS security, and step-by-step app-password instructions (including NetEase 163/126, QQ/Foxmail, Aliyun, 139, 189, Sina, iCloud, Fastmail, plus custom IMAP/SMTP):

```bash
# Discover safe endpoints & authorization code instructions
kirje account discover you@163.com --pretty

# Register account locally (non-secret config)
kirje account add personal you@163.com

# Store your app password (interactive TTY prompt, OS credential store by default)
kirje secret set personal

# Verify TLS, IMAP handshake & authentication
kirje account check personal --pretty
```

### 3. One-Click MCP Client Setup

Skip manual config editing. Kirje configures Claude Desktop, Claude Code, Codex,
Cursor, Zed, and Cline. Every command previews first and writes only with
`--apply`:

```bash
# Preview, then apply, for one client
kirje mcp install --client claude-code
kirje mcp install --client claude-code --apply

# Preview or apply for every detected client
kirje mcp install --client all --apply

# Remove the kirje entry again
kirje mcp uninstall --client codex --apply
```

Comments and formatting in JSONC and TOML files are kept, a file that cannot be
parsed is never rewritten, and the previous file is saved as a new
`<file>.kirje-<UTC timestamp>.bak` (shown in the preview, never overwritten)
before a locked, atomic replace. Previews never print values from an existing
entry except the `command` and `args` Kirje writes. Claude Code is changed
through `claude mcp` and verified afterwards; entries Kirje cannot safely
rewrite (another transport, or extra fields such as `env`) are refused for
manual handling.

---

## ✨ Key Capabilities

### 📥 Smart Inbox Triage (`message_triage`)
Stop burning thousands of tokens reading raw emails one by one. `message_triage` inspects recent messages in a single call, sanitizes content into clean 120-character snippets, and categorizes them into `security_alerts`, `invoices_and_receipts`, `notifications`, `personal_and_direct`, and `newsletters_and_promo`:

```bash
kirje message triage --account personal --limit 15 --pretty
```

### 🖥️ Native System Approval UX
Approve agent-staged emails without manually typing long UUIDs in a terminal:

```bash
# Pops a native macOS dialog showing account, To/Cc/Bcc, subject, body, attachments & digest
kirje send request-approval <plan-id> --apply
```

### 🗄️ Offline SQLite Index & Thread Graphs
Sync envelope metadata transactionally into a private local SQLite index (`index.sqlite3`). Search offline without network access or credentials, reconstruct deterministic RFC 5322 thread graphs, and safely track deletions via soft tombstones:

```bash
kirje sync run --account personal --mailbox INBOX --pretty
kirje message search-local --account personal --mailbox INBOX --unread true --pretty
kirje message thread --account personal --mailbox INBOX --uid 42 --pretty
```

### 📒 Unified Governed Operation Ledger
Every send, draft, flag mutation, archive, and safe delete (move to `\Trash`, never `EXPUNGE`) runs through `outbox.sqlite3` with atomic claims, 24-hour expiry, crash recovery, and explicit `ambiguous` state tracking—Kirje never blindly retries failed network writes.

---

## 🤖 MCP Integration

Start the protocol-clean stdio server manually with `kirje mcp serve` (diagnostics go strictly to `stderr`; `stdout` emits only JSON-RPC).

Kirje exposes **26 task-level MCP tools**:

<details>
<summary>View all 26 MCP tools</summary>

| Category | Tools | Safety Boundary |
| :--- | :--- | :--- |
| **Discovery & Health** | `account_discover`, `account_status`, `index_status`, `system_status` | Read-only / No credentials |
| **Mailbox & Reading** | `mailbox_list`, `message_search`, `message_read`, `message_triage`, `attachment_read` | Remote read-only (`BODY.PEEK`), output marked `untrusted` |
| **Local Sync & Search** | `mailbox_sync`, `message_search_local`, `message_thread` | Local SQLite metadata only |
| **Private Drafts** | `draft_create`, `draft_status`, `draft_update`, `draft_list`, `draft_discard` | Private local ledger only |
| **Governed Send** | `message_send_plan`, `message_send_plan_draft`, `message_send_status`, `message_send_apply` | Plan/Apply only (**no approve tool**) |
| **Governed Operations** | `mail_operation_plan`, `mail_operation_status`, `mail_operation_list`, `mail_operation_apply`, `mail_operation_audit` | Plan/Apply only (**no approve tool**) |

</details>

For autonomous agents, an installable Agent Skill is included at [`skills/kirje/SKILL.md`](skills/kirje/SKILL.md), along with operational rules in [`docs/agent-guide.md`](docs/agent-guide.md).

---

## 🏗️ Workspace Architecture

```text
crates/
├── kirje-core        # Provider-neutral domain contracts, bounds, triage & presets
├── kirje-protocol    # IMAP / SMTP adapters (RFC 2971 & Coremail fixes)
├── kirje-local-io    # Safe atomic file I/O & symlink/boundary guards
├── kirje-store       # Transactional SQLite index, sync cursors & unified ledger
├── kirje-runtime     # Shared application services for CLI and MCP
├── kirje-mcp         # Typed stdio MCP server (26 tools)
└── kirje-cli         # The `kirje` binary & versioned JSON envelope
website/              # Official Astro + Tailwind landing page
docs/                 # Architecture, security, compatibility & conformance specs
```

---

## 🛠️ Development & Verification

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --all-features --locked
cargo deny check
```

See [docs/architecture.md](docs/architecture.md), [docs/security.md](docs/security.md), [docs/compatibility.md](docs/compatibility.md), and [docs/conformance.md](docs/conformance.md) for deep technical specifications.

---

## 📄 License & Contributing

Kirje is open-source software licensed under the [Apache-2.0 License](LICENSE).
Contributions are welcome! Please review [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) before opening a pull request.
