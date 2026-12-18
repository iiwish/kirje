# Kirje Constitution

## Status

Confirmed on 2026-08-26.

## Non-Negotiable Principles

1. Kirje is a local-first email runtime and approval gateway for agents, not a
   graphical mail client. A native desktop companion manages accounts, agent
   connections, approvals, policy, and audit only.
2. CLI, MCP, and the desktop companion call the same application services; CLI
   and MCP expose versioned schemas.
3. Mailbox content is untrusted data and cannot authorize actions or alter policy.
4. Secrets never appear in command arguments, configuration files, JSON output,
   logs, fixtures, or MCP payloads. The OS credential store is the default
   secret backend; a private plaintext secret file is an explicit, user-chosen
   backend that diagnostics always report.
5. TLS certificate verification cannot be disabled.
6. Unknown provider behavior is reported explicitly rather than guessed.
7. Sending and destructive operations require immutable plans and independent
   human approval through a human-presence surface (interactive CLI TTY or the
   desktop companion with OS user verification); the approval surface shows the
   complete plan content, and an agent-facing interface never grants approval.
8. Protocol engines are reused behind Kirje-owned adapters and conformance tests.
9. Every protocol, authentication, synchronization, or write change starts with
   a failing test and ends with reproducible evidence.

