# Security Model

Email is adversarial input. A message can contain instructions intended to make
an agent disclose data, run commands, alter account settings, or send mail.

Kirje therefore separates the following boundaries:

1. Reading mailbox facts.
2. Creating an immutable local draft or operation plan.
3. Human approval bound to that exact remote-write plan.
4. Applying an explicitly approved plan.

The ledger binds approval to the exact account, operation kind, scoped message
reference, payload digest, and expiration time. Send plans additionally bind
recipients, subject, text/HTML bodies, attachment summaries, and Message-ID.
Changing any field creates a new plan. Approval is available only through a
human-presence surface: an interactive CLI TTY (`send approve`,
`operation approve`) or, on macOS, the native approval dialog
(`send request-approval`, `operation request-approval`). MCP cannot approve.

The approval dialog shows the sending account, To, Cc, Bcc, subject,
Message-ID, In-Reply-To, References, Sent filing policy, plain-text body,
attachment names, MIME types, sizes, and SHA-256 prefixes, the plan digest, and
the expiry; operation dialogs show the operation kind, account, mailbox, UID and
UIDVALIDITY, flag value or destination, payload digest, and expiry. The
terminal review (`send approve`, `operation approve`) shows the same fields in
full. The dialog script is a fixed constant and every displayed value is passed
as a process argument, never as script source. Control and
bidirectional-formatting characters are neutralized. The dialog can approve
only content it shows completely: when an HTML body is present, or a body,
field, recipient list, reference list, or attachment list is too long and
gets truncated, the dialog offers only "reject" and "review in terminal",
neither of which approves, and the command returns
`approval_review_incomplete` with the terminal command to run. The default
button is always reject, and the dialog gives up unanswered no later than the
plan's expiry. A plan that is already expired or no longer `planned` is
rejected before any dialog is shown.

Approval is bound to the record kind at every step. `send` commands accept only
send plans and `operation` commands accept only mailbox operations; the ledger
itself refuses a cross-kind approve or claim with `operation_kind_mismatch` and
leaves the record unchanged. An operation payload that cannot be parsed, or
whose kind or account disagrees with its ledger record, is refused rather than
shown as raw JSON. Other platforms return `approval_surface_unavailable` and
require terminal approval.

Credentials are stored in exactly one backend. The OS credential store (macOS
Keychain, Windows Credential Manager, or Secret Service) is the default. A
private plaintext `credentials.toml` with mode `0600` is used only when the user
selects `credential_backend = "file"` in the account configuration. The one
exception is an existing installation that already has that file and no backend
configured: it keeps using the file backend until the user runs
`kirje secret migrate --to keychain`. Kirje never migrates credentials silently.
`kirje doctor` always reports the active backend, why it was selected, and
whether the credentials file is `missing`, `invalid`, or `accessible`; it warns
with a remedy whenever the plaintext file is in use, and an unparseable file is
reported as unavailable. The backend is resolved from the configuration on
every credential access, so a running MCP server follows a migration without a
restart.

`kirje secret migrate --to keychain|file` holds a cross-process credential lock
that `secret set` and `secret delete` also take. It reads every source
credential and every target account's current state first, then makes the
target hold exactly the source set: values are written and read back, and a
stale target copy of an account that has no source credential is deleted and
listed in `target_copies_removed`. A plaintext target file is built in a
temporary file in the same directory, read back and verified, and only then
atomically renamed into place. Before the explicit setting is recorded, every
account is verified against the source snapshot and the source is checked for
concurrent changes. Any failure before that point undoes only this migration's
writes, restoring overwritten or deleted target values and the previous
presence or absence of the credentials file; accounts that could not be
restored are named in the error, never with values. After the setting is
recorded, each source copy is deleted only if it still matches the migrated
value; otherwise it is kept and listed in `source_changed_accounts`. Moving to
the plaintext file requires typed confirmation at an interactive terminal.
Before any write, a read-only preflight lists target accounts that would be
overwritten with a different value or deleted; if there are any, the user must
type `yes` at an interactive terminal, and without a terminal the migration
fails with `human_presence_required` and changes nothing. The preflight is
returned in the `preflight` field of the result.
Credentials are never accepted as positional or flag values and never appear in
JSON output, logs, or MCP payloads. MCP exposes no credential or backend tools.

Account policy starts read-only. Any change that grants more permission
(enabling remote writes, permitting another operation, recipient rule, or
mailbox, or raising or removing a limit) requires stdin and stderr to be a TTY
and the human to type the account id; otherwise Kirje returns
`human_presence_required`. Tightening a policy needs no confirmation. Recipient
rules are compared with the same matching rule enforcement uses, so narrowing
`@example.org` to `alice@example.org` is tightening. The write is conditional
on the policy the human reviewed: if another writer changed it in the meantime,
Kirje returns `config_concurrent_update` and nothing is written. MCP exposes no
policy tools.

`max_send_bytes` limits the estimated message size: the UTF-8 bytes of the
subject, every recipient name and address, the In-Reply-To and References ids,
the text and HTML bodies, attachment filenames and MIME types, plus each
attachment's base64 content as transmitted. MIME boundaries, header names, line
folding, and body transfer-encoding are not counted, so the final MIME message
is somewhat larger than the estimate. It is checked when a plan is created and
again before it is applied; exceeding it returns `resource_limit`.

Kirje accepts only implicit TLS or mandatory STARTTLS for IMAP and SMTP. It
opens mailboxes with `EXAMINE` for reads and uses bounded `BODY.PEEK[]` fetches
to avoid changing `\\Seen`. Scoped references are rejected when UIDVALIDITY
changes. Raw messages are limited to 10 MiB, decoded bodies are bounded, and
HTML is sanitized.

Remote mailbox writes require a plan, human approval, and an atomic ledger
claim before the IMAP mutator is invoked. Flag changes use `UID STORE`.
Move/archive uses `UID MOVE` when the server advertises it, otherwise `UID COPY`
followed by `UID STORE \\Deleted`. Safe delete resolves a server-declared
`\\Trash` mailbox or requires an explicit destination and never issues
`EXPUNGE`. No provider folder name is guessed.

The local SQLite index contains bounded envelope metadata and sync cursors. It
contains no credentials, bodies, raw MIME, or attachment bytes. On Unix the
database and SQLite sidecar files use mode `0600`; writes and UIDVALIDITY resets
are transactional. Local index writes are distinct from remote mailbox writes.

The private SQLite ledger stores immutable bounded snapshots, payload digests,
receipts, and an append-only event trail, not credentials. Schema migration from
the legacy send outbox is transactional. SQLite atomically claims an approved
operation before credential access or a remote mutation, so concurrent agents
cannot apply the same operation twice. Failures before provider invocation
become `failed`; every error after a remote command may have started becomes
non-retryable `ambiguous`. A stale `applying` record is reconciled to
`ambiguous` rather than retried. `ambiguous` means an operator must reconcile
with provider state before taking further action.

Attachment reads require an exact server-returned part id, return at most 1 MiB
of decoded content as base64, never write a file, and use the same `BODY.PEEK`
path. Local attachment imports use a capability anchored to one opened parent,
reject a linked or non-regular final component, validate the open handle, and
read at most the limit plus one byte. They are bounded to 1 MiB and summarized
with a SHA-256 digest and bounded UTF-8 preview. CLI JSON/stdin and configuration
inputs use the same bounded reader; configuration replacement is private,
atomic, serialized across Kirje writers, and guarded by the previously opened
file identity. File contents are synchronized on every platform and the parent
directory is synchronized on Unix. Message and
attachment output is always marked `untrusted: true`; Kirje never executes
attachment content.

`kirje mcp install|uninstall` changes agent client configuration. Previews and
errors show only the `command` and `args` Kirje writes and the names of other
keys in an existing entry, never their values. An existing entry with another
transport (for example `url`), or a Claude Code entry with fields Kirje would
have to pass on the `claude` command line (for example a non-empty `env`), is
refused with `client_config_unsupported_entry` for manual handling. File writes
take an exclusive `.<file>.kirje.lock` beside the target, re-check the content
and any symbolic-link target under that lock, write a new private
`<file>.kirje-<UTC timestamp>.bak` backup that never overwrites an existing
file, and create a missing file without overwriting one that appeared. Each
backup is a full copy of that client configuration, including other MCP
servers' settings, with mode `0600`; Kirje keeps the five newest backups per
configuration and deletes older ones. Claude
Code changes re-read `~/.claude.json` before and after each `claude mcp` step;
a failed update restores the previous entry when it has the shape Kirje
writes; an entry Kirje did not write, or a restore that also fails, returns
`client_config_recovery_required` with the backup path for manual recovery. The `claude`
command's own output is never forwarded.

The approval dialog treats any direction override, zero-width or invisible
filler character, line or paragraph separator, or control character as content
it cannot show faithfully (the body may still contain line breaks and tabs):
the review is incomplete and cannot be approved in the dialog. The terminal
review prints such characters as visible `\u{XXXX}` escapes and doubles
literal backslashes so the two cannot be confused.

MCP tools are task-level, narrowly scoped, and annotated with read-only,
destructive, idempotency, and open-world hints. `mailbox_sync` and draft tools
declare local writes. `message_send_apply` and `mail_operation_apply` declare
remote access and require a separately approved state. Stdio mode reserves
stdout exclusively for protocol messages, and MCP has no approval entrypoint.
