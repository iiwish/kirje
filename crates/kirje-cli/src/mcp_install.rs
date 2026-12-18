//! `kirje mcp install` and `kirje mcp uninstall`.
//!
//! Every run previews first. Only `--apply` writes. File-backed clients are
//! edited in place with format-preserving parsers (JSONC through a concrete
//! syntax tree, TOML through `toml_edit`), so comments, ordering, and unrelated
//! entries survive. A configuration that cannot be parsed is never rewritten.
//! Writes are serialized by an exclusive lock file beside the target, go
//! through a temporary file in the same directory and an atomic rename, and
//! are preceded by a private, never-overwritten, timestamped backup of the
//! previous file. Claude Code owns `~/.claude.json` while it runs, so Kirje
//! changes it only through the official `claude mcp` command, re-reads the
//! file to verify each step, and restores the previous entry on failure.
//!
//! Previews and errors never echo values from an existing entry other than
//! the `command` and `args` Kirje itself writes; other keys are listed by name
//! only, because they may hold secrets. An existing entry Kirje cannot update
//! without carrying such values (a different transport, or extra Claude Code
//! fields) is refused for manual handling.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use clap::{Args, ValueEnum};
use jsonc_parser::{
    ParseOptions,
    cst::{CstInputValue, CstObject, CstRootNode},
};
use kirje_core::{CONTRACT_VERSION, MailError, MailErrorCode};
use serde::Serialize;
use serde_json::Value;

const SERVER_NAME: &str = "kirje";
const MAX_CLIENT_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
const BACKUP_MARKER: &str = ".kirje-";
const BACKUP_EXTENSION: &str = ".bak";
const LOCK_SUFFIX: &str = ".kirje.lock";
const MAX_BACKUP_ATTEMPTS: u32 = 100;
/// Timestamped backups kept per configuration file; older ones are deleted.
const KEPT_BACKUPS: usize = 5;
/// Keys that select a non-stdio transport in any supported client.
const REMOTE_TRANSPORT_KEYS: &[&str] = &["url", "serverUrl", "httpUrl"];

/// Arguments shared by `mcp install` and `mcp uninstall`.
#[derive(Args, Debug)]
pub(crate) struct McpConfigArgs {
    /// Target agent client.
    #[arg(long, value_enum, default_value_t = McpClient::ClaudeDesktop)]
    pub(crate) client: McpClient,
    /// Explicit configuration file (not valid with `all` or `claude-code`).
    #[arg(long)]
    pub(crate) config_path: Option<PathBuf>,
    /// Write the previewed change. Without this flag nothing is written.
    #[arg(long)]
    pub(crate) apply: bool,
    /// Preview only. This is the default; the flag is kept for compatibility.
    #[arg(long, hide = true, conflicts_with = "apply")]
    pub(crate) dry_run: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum McpClient {
    ClaudeDesktop,
    ClaudeCode,
    Codex,
    Cursor,
    Zed,
    Cline,
    All,
}

const ALL_CLIENTS: [McpClient; 6] = [
    McpClient::ClaudeDesktop,
    McpClient::ClaudeCode,
    McpClient::Codex,
    McpClient::Cursor,
    McpClient::Zed,
    McpClient::Cline,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum McpConfigOperation {
    Install,
    Uninstall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfigFormat {
    /// `{"mcpServers": {"kirje": {"command": ..., "args": [...]}}}`.
    McpServersJson,
    /// Zed `settings.json`: `{"context_servers": {"kirje": {...}}}`.
    ZedJson,
    /// Codex `config.toml`: `[mcp_servers.kirje]`.
    CodexToml,
    /// Claude Code user scope, changed through `claude mcp`.
    ClaudeCli,
}

impl McpClient {
    const fn format(self) -> ConfigFormat {
        match self {
            Self::ClaudeDesktop | Self::Cursor | Self::Cline | Self::All => {
                ConfigFormat::McpServersJson
            }
            Self::Zed => ConfigFormat::ZedJson,
            Self::Codex => ConfigFormat::CodexToml,
            Self::ClaudeCode => ConfigFormat::ClaudeCli,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ChangeAction {
    Create,
    Update,
    Unchanged,
    Remove,
    Absent,
    NotDetected,
}

impl ChangeAction {
    const fn writes(self) -> bool {
        matches!(self, Self::Create | Self::Update | Self::Remove)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ChangeMethod {
    File,
    ClaudeCli,
}

/// The kirje entry as shown in previews. Values of other keys (for example
/// `env`) are never echoed, because they may hold secrets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct EntryView {
    command: Option<String>,
    args: Option<Vec<String>>,
    other_keys: Vec<String>,
}

impl EntryView {
    fn proposed(command: &str, args: &[String]) -> Self {
        Self {
            command: Some(command.to_owned()),
            args: Some(args.to_vec()),
            other_keys: Vec::new(),
        }
    }

    fn from_json(value: &Value) -> Self {
        let object = value.as_object();
        let command = object
            .and_then(|object| object.get("command"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let args = object
            .and_then(|object| object.get("args"))
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            });
        let other_keys = object
            .map(|object| {
                object
                    .keys()
                    .filter(|key| !matches!(key.as_str(), "command" | "args"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Self {
            command,
            args,
            other_keys,
        }
    }

    fn from_toml(table: &dyn toml_edit::TableLike) -> Self {
        let command = table
            .get("command")
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned);
        let args = table
            .get("args")
            .and_then(toml_edit::Item::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            });
        let other_keys = table
            .iter()
            .map(|(key, _)| key.to_owned())
            .filter(|key| !matches!(key.as_str(), "command" | "args"))
            .collect();
        Self {
            command,
            args,
            other_keys,
        }
    }

    fn matches(&self, command: &str, args: &[String]) -> bool {
        self.command.as_deref() == Some(command) && self.args.as_deref() == Some(args)
    }

    /// Hide existing `command` and `args` values unless they are exactly what
    /// Kirje writes; only the names of other keys are kept.
    fn redacted(mut self, command: &str, args: &[String]) -> Self {
        if self.command.as_deref() != Some(command) {
            self.command = None;
        }
        if self.args.as_deref() != Some(args) {
            self.args = None;
        }
        self
    }
}

/// Why a planned edit was refused.
enum EditError {
    /// The file cannot be parsed or has an unexpected shape.
    Invalid(String),
    /// The existing entry is valid but Kirje must not rewrite it.
    Unsupported(String),
}

impl From<&str> for EditError {
    fn from(reason: &str) -> Self {
        Self::Invalid(reason.to_owned())
    }
}

impl From<String> for EditError {
    fn from(reason: String) -> Self {
        Self::Invalid(reason)
    }
}

/// A transport other than stdio, named by the key or value that selects it.
fn remote_transport_json(entry: &Value) -> Option<String> {
    let object = entry.as_object()?;
    if let Some(key) = REMOTE_TRANSPORT_KEYS
        .iter()
        .find(|key| object.contains_key(**key))
    {
        return Some((*key).to_owned());
    }
    ["type", "transport"].iter().find_map(|key| {
        object
            .get(*key)
            .and_then(Value::as_str)
            .filter(|value| *value != "stdio")
            .map(|_| (*key).to_owned())
    })
}

fn remote_transport_toml(entry: &dyn toml_edit::TableLike) -> Option<String> {
    if let Some(key) = REMOTE_TRANSPORT_KEYS
        .iter()
        .find(|key| entry.contains_key(key))
    {
        return Some((*key).to_owned());
    }
    ["type", "transport"].iter().find_map(|key| {
        entry
            .get(key)
            .and_then(toml_edit::Item::as_str)
            .filter(|value| *value != "stdio")
            .map(|_| (*key).to_owned())
    })
}

fn transport_refusal(field: &str) -> String {
    format!(
        "has a \"kirje\" entry that uses a non-stdio transport (field \"{field}\"); Kirje does not convert it. Remove or change that entry manually, then rerun; nothing was changed"
    )
}

/// One client's result.
///
/// `status`, `command`, and `args` keep the 1.x `results[]` contract:
/// `command` and `args` are the entry Kirje writes, never values read from the
/// existing configuration. `backup_path` is the planned backup in a preview
/// and the backup actually written after `--apply`.
#[derive(Serialize)]
struct McpConfigChange {
    client: McpClient,
    config_path: PathBuf,
    status: &'static str,
    command: String,
    args: Vec<String>,
    method: ChangeMethod,
    server_name: &'static str,
    action: ChangeAction,
    applied: bool,
    backup_path: Option<PathBuf>,
    current: Option<EntryView>,
    proposed: Option<EntryView>,
}

/// 1.x `status` vocabulary: `dry_run` for previews, `installed` or `updated`
/// for install (an already-current entry reports `updated`, as 1.0 did),
/// `removed` or `absent` for uninstall, and `not_detected` for clients that
/// `--client all` skipped.
const fn legacy_status(action: ChangeAction, applied_mode: bool) -> &'static str {
    match (action, applied_mode) {
        (ChangeAction::NotDetected, _) => "not_detected",
        (_, false) => "dry_run",
        (ChangeAction::Create, true) => "installed",
        (ChangeAction::Update | ChangeAction::Unchanged, true) => "updated",
        (ChangeAction::Remove, true) => "removed",
        (ChangeAction::Absent, true) => "absent",
    }
}

#[derive(Serialize)]
struct McpConfigReport {
    contract_version: &'static str,
    operation: McpConfigOperation,
    mode: &'static str,
    success: bool,
    results: Vec<McpConfigChange>,
    next: Option<&'static str>,
}

/// Runs the `claude` command line for Claude Code changes.
pub(crate) trait ClaudeCli {
    fn available(&self) -> bool;

    /// Run `claude` with the given arguments, with stdio detached from Kirje's.
    /// The command's own output is never forwarded, because it may echo
    /// configuration values.
    ///
    /// # Errors
    ///
    /// Returns `client_cli_failed` when the command is missing or fails.
    fn run(&self, args: &[&str]) -> Result<(), MailError>;
}

struct SystemClaudeCli;

impl SystemClaudeCli {
    fn locate() -> Option<PathBuf> {
        let names: &[&str] = if cfg!(windows) {
            &["claude.exe", "claude.cmd"]
        } else {
            &["claude"]
        };
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
            .find(|candidate| candidate.is_file())
    }
}

impl ClaudeCli for SystemClaudeCli {
    fn available(&self) -> bool {
        Self::locate().is_some()
    }

    fn run(&self, args: &[&str]) -> Result<(), MailError> {
        let program = Self::locate().ok_or_else(|| {
            MailError::stable(
                MailErrorCode::ClientCliFailed,
                "the `claude` command was not found on PATH; install Claude Code first",
            )
        })?;
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|_| {
                MailError::stable(
                    MailErrorCode::ClientCliFailed,
                    "failed to start the `claude` command",
                )
            })?;
        if output.status.success() {
            return Ok(());
        }
        Err(MailError::stable(
            MailErrorCode::ClientCliFailed,
            format!(
                "`claude mcp {}` failed ({}); run it yourself to see Claude Code's message",
                args.get(1).copied().unwrap_or_default(),
                output.status
            ),
        ))
    }
}

/// Paths and collaborators used to resolve and change client configuration.
pub(crate) struct ClientEnvironment<'a> {
    home: PathBuf,
    config_dir: PathBuf,
    codex_home: Option<PathBuf>,
    claude_config_dir: Option<PathBuf>,
    server_command: String,
    claude_cli: &'a dyn ClaudeCli,
}

impl ClientEnvironment<'_> {
    fn resolve_path(&self, client: McpClient) -> Result<PathBuf, MailError> {
        let path = match client {
            McpClient::ClaudeDesktop => {
                if cfg!(target_os = "macos") {
                    self.home
                        .join("Library/Application Support/Claude/claude_desktop_config.json")
                } else if cfg!(windows) {
                    self.config_dir.join("Claude/claude_desktop_config.json")
                } else {
                    return Err(MailError::invalid_input(
                        "Claude Desktop has no official configuration location on this platform; pass --config-path",
                    ));
                }
            }
            McpClient::ClaudeCode => self
                .claude_config_dir
                .as_ref()
                .unwrap_or(&self.home)
                .join(".claude.json"),
            McpClient::Codex => self
                .codex_home
                .clone()
                .unwrap_or_else(|| self.home.join(".codex"))
                .join("config.toml"),
            McpClient::Cursor => self.home.join(".cursor").join("mcp.json"),
            McpClient::Zed => {
                if cfg!(target_os = "macos") {
                    self.home.join(".config/zed/settings.json")
                } else if cfg!(windows) {
                    self.config_dir.join("Zed/settings.json")
                } else {
                    self.config_dir.join("zed").join("settings.json")
                }
            }
            McpClient::Cline => {
                let relative = "Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json";
                if cfg!(target_os = "macos") {
                    self.home.join("Library/Application Support").join(relative)
                } else {
                    self.config_dir.join(relative)
                }
            }
            McpClient::All => {
                return Err(MailError::invalid_input(
                    "client 'all' has no single configuration path",
                ));
            }
        };
        Ok(path)
    }

    fn detected(&self, client: McpClient, path: &Path) -> bool {
        if client == McpClient::ClaudeCode {
            return self.claude_cli.available();
        }
        path.exists() || path.parent().is_some_and(Path::is_dir)
    }
}

/// Handle `kirje mcp install|uninstall` against the real user environment.
///
/// # Errors
///
/// Returns stable `invalid_input` or `client_*` errors; nothing is written
/// unless every selected client previews cleanly and `--apply` is set.
pub(crate) fn handle(
    operation: McpConfigOperation,
    args: &McpConfigArgs,
) -> Result<Value, MailError> {
    let base_dirs = directories::BaseDirs::new().ok_or_else(|| {
        MailError::stable(
            MailErrorCode::Internal,
            "failed to resolve user home directory",
        )
    })?;
    let non_empty_env = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let environment = ClientEnvironment {
        home: base_dirs.home_dir().to_path_buf(),
        config_dir: base_dirs.config_dir().to_path_buf(),
        codex_home: non_empty_env("CODEX_HOME"),
        claude_config_dir: non_empty_env("CLAUDE_CONFIG_DIR"),
        server_command: default_server_command(),
        claude_cli: &SystemClaudeCli,
    };
    run(operation, args, &environment)
}

fn default_server_command() -> String {
    std::env::current_exe().ok().map_or_else(
        || SERVER_NAME.to_owned(),
        |path| {
            let text = path.to_string_lossy().to_string();
            if text.contains("/target/") {
                SERVER_NAME.to_owned()
            } else {
                text
            }
        },
    )
}

fn server_args() -> Vec<String> {
    vec!["mcp".to_owned(), "serve".to_owned()]
}

struct ClientPlan {
    change: McpConfigChange,
    io_path: PathBuf,
    original: Option<Vec<u8>>,
    updated: Option<String>,
    cli_entry: Option<Value>,
    current_cli_entry: Option<Value>,
}

impl ClientPlan {
    fn new(client: McpClient, path: PathBuf, io_path: PathBuf, command: &str) -> Self {
        Self {
            change: McpConfigChange {
                client,
                config_path: path,
                status: "dry_run",
                command: command.to_owned(),
                args: server_args(),
                method: method_for(client),
                server_name: SERVER_NAME,
                action: ChangeAction::Absent,
                applied: false,
                backup_path: None,
                current: None,
                proposed: None,
            },
            io_path,
            original: None,
            updated: None,
            cli_entry: None,
            current_cli_entry: None,
        }
    }
}

fn run(
    operation: McpConfigOperation,
    args: &McpConfigArgs,
    environment: &ClientEnvironment<'_>,
) -> Result<Value, MailError> {
    if args.config_path.is_some() {
        match args.client {
            McpClient::All => {
                return Err(MailError::invalid_input(
                    "--config-path cannot be used with --client all",
                ));
            }
            McpClient::ClaudeCode => {
                return Err(MailError::invalid_input(
                    "--config-path cannot be used with --client claude-code; Claude Code is changed through `claude mcp`",
                ));
            }
            _ => {}
        }
    }

    let mut plans = Vec::new();
    if args.client == McpClient::All {
        for client in ALL_CLIENTS {
            let resolved = environment.resolve_path(client);
            match resolved {
                Ok(path) if environment.detected(client, &path) => {
                    plans.push(plan_client(operation, client, &path, environment)?);
                }
                Ok(path) => plans.push(not_detected(client, path, environment)),
                Err(_) => plans.push(not_detected(client, PathBuf::new(), environment)),
            }
        }
    } else {
        let path = match &args.config_path {
            Some(path) => path.clone(),
            None => environment.resolve_path(args.client)?,
        };
        plans.push(plan_client(operation, args.client, &path, environment)?);
    }

    if args.apply {
        let mut applied: Vec<McpClient> = Vec::new();
        for plan in &mut plans {
            if !plan.change.action.writes() {
                continue;
            }
            apply_plan(plan, environment).map_err(|mut error| {
                if !applied.is_empty() {
                    let names: Vec<String> = applied
                        .iter()
                        .map(|client| {
                            client
                                .to_possible_value()
                                .map_or_else(String::new, |value| value.get_name().to_owned())
                        })
                        .collect();
                    error.message =
                        format!("{} (already applied: {})", error.message, names.join(", "));
                }
                error
            })?;
            applied.push(plan.change.client);
        }
    }
    for plan in &mut plans {
        plan.change.status = legacy_status(plan.change.action, args.apply);
    }

    let pending = plans.iter().any(|plan| plan.change.action.writes());
    let report = McpConfigReport {
        contract_version: CONTRACT_VERSION,
        operation,
        mode: if args.apply { "apply" } else { "preview" },
        success: true,
        next: (!args.apply && pending).then_some("rerun with --apply to write these changes"),
        results: plans.into_iter().map(|plan| plan.change).collect(),
    };
    serde_json::to_value(report)
        .map_err(|_| MailError::stable(MailErrorCode::Internal, "failed to serialize the report"))
}

fn not_detected(
    client: McpClient,
    path: PathBuf,
    environment: &ClientEnvironment<'_>,
) -> ClientPlan {
    let mut plan = ClientPlan::new(client, path.clone(), path, &environment.server_command);
    plan.change.action = ChangeAction::NotDetected;
    plan
}

const fn method_for(client: McpClient) -> ChangeMethod {
    if matches!(client.format(), ConfigFormat::ClaudeCli) {
        ChangeMethod::ClaudeCli
    } else {
        ChangeMethod::File
    }
}

fn plan_client(
    operation: McpConfigOperation,
    client: McpClient,
    path: &Path,
    environment: &ClientEnvironment<'_>,
) -> Result<ClientPlan, MailError> {
    let path = path.to_path_buf();
    let io_path = resolve_link(&path)?;
    let original = read_optional(&io_path)?;
    let text = match &original {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| invalid_config(&path, "is not valid UTF-8; it was left unchanged"))?
            .to_owned(),
        None => String::new(),
    };
    let text = text.as_str();
    let command = environment.server_command.as_str();
    let args = server_args();

    let mut plan = ClientPlan::new(client, path.clone(), io_path, command);
    plan.original = original;

    let edit = match client.format() {
        ConfigFormat::McpServersJson => edit_json(text, "mcpServers", operation, command, &args),
        ConfigFormat::ZedJson => edit_json(text, "context_servers", operation, command, &args),
        ConfigFormat::CodexToml => edit_toml(text, operation, command, &args),
        ConfigFormat::ClaudeCli => {
            let mut plan = plan_claude_cli(plan, text, operation, command, &args)?;
            plan_backup(&mut plan);
            return Ok(plan);
        }
    }
    .map_err(|error| match error {
        EditError::Invalid(reason) => invalid_config(&path, &reason),
        EditError::Unsupported(reason) => unsupported_entry(&path, &reason),
    })?;

    plan.change.action = edit.action;
    plan.change.current = edit.current.map(|view| view.redacted(command, &args));
    plan.change.proposed = edit.proposed;
    plan.updated = edit.updated;
    plan_backup(&mut plan);
    Ok(plan)
}

/// Show the backup a write would create.
fn plan_backup(plan: &mut ClientPlan) {
    if plan.change.action.writes() && plan.original.is_some() {
        plan.change.backup_path = Some(backup_candidate(&plan.io_path, &backup_stamp(), 0));
    }
}

/// Keys Claude Code itself stores for a stdio entry. Anything else (for
/// example `env` with values or `headers`) would have to be passed back on
/// the `claude mcp add-json` command line, so such entries are refused.
fn claude_entry_extra_keys(entry: &Value) -> Vec<String> {
    entry.as_object().map_or_else(Vec::new, |object| {
        object
            .iter()
            .filter(|(key, value)| match key.as_str() {
                "command" | "args" => false,
                "type" => value.as_str() != Some("stdio"),
                "env" => value.as_object().is_none_or(|env| !env.is_empty()),
                _ => true,
            })
            .map(|(key, _)| key.clone())
            .collect()
    })
}

fn claude_entry(command: &str, args: &[String]) -> Value {
    serde_json::json!({"type": "stdio", "command": command, "args": args})
}

/// Whether a stored Claude Code entry is the stdio entry `expected`.
fn claude_entry_is(found: Option<&Value>, expected: &Value) -> bool {
    let expected = EntryView::from_json(expected);
    found.is_some_and(|found| {
        claude_entry_extra_keys(found).is_empty()
            && EntryView::from_json(found).command == expected.command
            && EntryView::from_json(found).args == expected.args
    })
}

fn plan_claude_cli(
    mut plan: ClientPlan,
    text: &str,
    operation: McpConfigOperation,
    command: &str,
    args: &[String],
) -> Result<ClientPlan, MailError> {
    let current = parse_claude_entry(text, &plan.change.config_path)?;
    let view = current.as_ref().map(EntryView::from_json);
    let (action, proposed, entry) = match (operation, &current, &view) {
        (McpConfigOperation::Install, Some(existing), Some(view))
            if view.matches(command, args) && claude_entry_extra_keys(existing).is_empty() =>
        {
            (ChangeAction::Unchanged, Some(view.clone()), None)
        }
        (McpConfigOperation::Install, existing, _) => {
            if let Some(existing) = existing {
                if let Some(field) = remote_transport_json(existing) {
                    return Err(unsupported_entry(
                        &plan.change.config_path,
                        &transport_refusal(&field),
                    ));
                }
                let extra = claude_entry_extra_keys(existing);
                if !extra.is_empty() {
                    return Err(unsupported_entry(
                        &plan.change.config_path,
                        &format!(
                            "has a Claude Code \"kirje\" entry with fields Kirje would have to pass on the command line ({}); update it manually with `claude mcp remove --scope user kirje` and rerun; nothing was changed",
                            extra.join(", ")
                        ),
                    ));
                }
            }
            let entry = claude_entry(command, args);
            let action = if existing.is_some() {
                ChangeAction::Update
            } else {
                ChangeAction::Create
            };
            (action, Some(EntryView::from_json(&entry)), Some(entry))
        }
        (McpConfigOperation::Uninstall, Some(_), _) => (ChangeAction::Remove, None, None),
        (McpConfigOperation::Uninstall, None, _) => (ChangeAction::Absent, None, None),
    };
    plan.change.action = action;
    plan.change.current = view.map(|view| view.redacted(command, args));
    plan.change.proposed = proposed;
    plan.cli_entry = entry;
    plan.current_cli_entry = current;
    Ok(plan)
}

fn parse_claude_entry(text: &str, path: &Path) -> Result<Option<Value>, MailError> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    let document: Value =
        jsonc_parser::parse_to_serde_value(text, &jsonc_options()).map_err(|error| {
            invalid_config(
                path,
                &format!(
                    "could not be parsed (line {}, column {}); nothing was changed",
                    error.line_display(),
                    error.column_display()
                ),
            )
        })?;
    Ok(document
        .get("mcpServers")
        .and_then(|servers| servers.get(SERVER_NAME))
        .cloned())
}

/// Re-read the Claude Code entry from disk.
fn read_claude_entry(plan: &ClientPlan) -> Result<Option<Value>, MailError> {
    let bytes = read_optional(&plan.io_path)?;
    let text = match &bytes {
        Some(bytes) => std::str::from_utf8(bytes).map_err(|_| {
            invalid_config(
                &plan.change.config_path,
                "is not valid UTF-8; it was left unchanged",
            )
        })?,
        None => "",
    };
    parse_claude_entry(text, &plan.change.config_path)
}

fn apply_plan(plan: &mut ClientPlan, environment: &ClientEnvironment<'_>) -> Result<(), MailError> {
    match plan.change.method {
        ChangeMethod::File => {
            let updated = plan.updated.as_deref().ok_or_else(|| {
                MailError::stable(MailErrorCode::Internal, "planned change has no content")
            })?;
            plan.change.backup_path = write_atomically(
                &plan.change.config_path,
                &plan.io_path,
                plan.original.as_deref(),
                updated.as_bytes(),
                plan.change.backup_path.as_deref(),
            )?;
        }
        ChangeMethod::ClaudeCli => {
            if !environment.claude_cli.available() {
                return Err(MailError::stable(
                    MailErrorCode::ClientCliFailed,
                    "the `claude` command was not found on PATH; install Claude Code first",
                ));
            }
            // The same lock file-backed writers take, so two Kirje processes
            // never interleave `claude mcp` steps on one configuration.
            let _lock = ConfigLock::acquire(&plan.io_path)?;
            if read_claude_entry(plan)? != plan.current_cli_entry {
                return Err(changed_since_read(&plan.change.config_path));
            }
            // Claude Code rewrites this file while it runs, so back up what is
            // on disk now rather than what the preview read.
            if let Some(current) = read_optional(&plan.io_path)? {
                plan.change.backup_path = Some(write_backup(
                    &plan.io_path,
                    &current,
                    plan.change.backup_path.as_deref(),
                )?);
            }
            apply_claude_cli(plan, environment.claude_cli)?;
        }
    }
    plan.change.applied = true;
    Ok(())
}

fn claude_add(json: &str) -> [&str; 6] {
    ["mcp", "add-json", "--scope", "user", SERVER_NAME, json]
}

const CLAUDE_REMOVE: [&str; 5] = ["mcp", "remove", "--scope", "user", SERVER_NAME];

fn unverified(step: &str) -> MailError {
    MailError::stable(
        MailErrorCode::ClientCliFailed,
        format!(
            "`claude mcp {step}` reported success but the change could not be verified in Claude Code's configuration"
        ),
    )
}

/// Run `claude mcp` and verify every step by re-reading the configuration.
/// A failed update restores the previous entry; when that also fails, the
/// error says so and how to recover by hand.
fn apply_claude_cli(plan: &ClientPlan, cli: &dyn ClaudeCli) -> Result<(), MailError> {
    match plan.change.action {
        ChangeAction::Remove => {
            cli.run(&CLAUDE_REMOVE)?;
            if read_claude_entry(plan)?.is_some() {
                return Err(unverified("remove"));
            }
            Ok(())
        }
        ChangeAction::Create => {
            let entry = planned_entry(plan)?;
            let json = entry.to_string();
            cli.run(&claude_add(&json))?;
            if !claude_entry_is(read_claude_entry(plan)?.as_ref(), entry) {
                return Err(unverified("add-json"));
            }
            Ok(())
        }
        ChangeAction::Update => {
            let entry = planned_entry(plan)?;
            let previous = plan.current_cli_entry.as_ref().ok_or_else(|| {
                MailError::stable(
                    MailErrorCode::Internal,
                    "planned update has no current entry",
                )
            })?;
            let json = entry.to_string();
            let attempt = cli
                .run(&CLAUDE_REMOVE)
                .and_then(|()| cli.run(&claude_add(&json)))
                .and_then(|()| {
                    if claude_entry_is(read_claude_entry(plan)?.as_ref(), entry) {
                        Ok(())
                    } else {
                        Err(unverified("add-json"))
                    }
                });
            let Err(error) = attempt else {
                return Ok(());
            };
            restore_claude_entry(plan, cli, previous)?;
            Err(MailError::stable(
                error.code,
                format!(
                    "{}; the previous \"kirje\" entry was restored",
                    error.message
                ),
            ))
        }
        _ => Ok(()),
    }
}

fn planned_entry(plan: &ClientPlan) -> Result<&Value, MailError> {
    plan.cli_entry
        .as_ref()
        .ok_or_else(|| MailError::stable(MailErrorCode::Internal, "planned change has no entry"))
}

/// Whether `entry` has the `command` and `args` shape Kirje itself writes:
/// `args` is exactly `mcp serve` and `command` names a `kirje` executable.
/// Only such an entry is put back on the `claude mcp add-json` command line
/// during a recovery; any other entry's values stay off the command line.
fn is_kirje_shaped_entry(entry: &Value) -> bool {
    let view = EntryView::from_json(entry);
    view.args.as_deref() == Some(server_args().as_slice())
        && view.command.as_deref().is_some_and(|command| {
            Path::new(command)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == SERVER_NAME || name == "kirje.exe")
        })
}

fn restore_claude_entry(
    plan: &ClientPlan,
    cli: &dyn ClaudeCli,
    previous: &Value,
) -> Result<(), MailError> {
    let backup = plan.change.backup_path.as_ref().map_or_else(
        || "no backup was taken".to_owned(),
        |path| format!("the previous configuration is saved at {}", path.display()),
    );
    let restorable = is_kirje_shaped_entry(previous);
    let restored = || -> Result<bool, MailError> {
        let current = read_claude_entry(plan)?;
        if claude_entry_is(current.as_ref(), previous) {
            return Ok(true);
        }
        if !restorable {
            return Ok(false);
        }
        if current.is_some() {
            cli.run(&CLAUDE_REMOVE)?;
        }
        let json = previous.to_string();
        cli.run(&claude_add(&json))?;
        Ok(claude_entry_is(read_claude_entry(plan)?.as_ref(), previous))
    };
    if restored().unwrap_or(false) {
        return Ok(());
    }
    if !restorable {
        return Err(MailError::stable(
            MailErrorCode::ClientConfigRecoveryRequired,
            format!(
                "updating the Claude Code \"kirje\" entry failed; the previous entry is not one Kirje writes, so its command and arguments were not passed to the `claude` command line to restore it, and Claude Code may have no kirje server; {backup}. To restore it by hand, quit Claude Code, copy the \"kirje\" object under \"mcpServers\" from the backup into ~/.claude.json, and start Claude Code again; or rerun `kirje mcp install --client claude-code --apply` to use the Kirje entry"
            ),
        ));
    }
    Err(MailError::stable(
        MailErrorCode::ClientConfigRecoveryRequired,
        format!(
            "updating the Claude Code \"kirje\" entry failed and the previous entry could not be restored, so Claude Code may have no kirje server; {backup}. Restore mcpServers.kirje from it with `claude mcp add-json --scope user kirje '<entry>'`, or rerun `kirje mcp install --client claude-code --apply`"
        ),
    ))
}

struct EditOutcome {
    action: ChangeAction,
    current: Option<EntryView>,
    proposed: Option<EntryView>,
    updated: Option<String>,
}

fn jsonc_options() -> ParseOptions {
    ParseOptions {
        allow_comments: true,
        allow_trailing_commas: true,
        allow_loose_object_property_names: false,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    }
}

fn entry_input(command: &str, args: &[String]) -> CstInputValue {
    CstInputValue::Object(vec![
        ("command".to_owned(), CstInputValue::from(command)),
        ("args".to_owned(), CstInputValue::from(args.to_vec())),
    ])
}

fn set_or_append(object: &CstObject, key: &str, value: CstInputValue) {
    match object.get(key) {
        Some(property) => property.set_value(value),
        None => {
            object.append(key, value);
        }
    }
}

/// Plan the JSON/JSONC change, preserving comments and formatting.
fn edit_json(
    text: &str,
    container_key: &str,
    operation: McpConfigOperation,
    command: &str,
    args: &[String],
) -> Result<EditOutcome, EditError> {
    let options = jsonc_options();
    let root = CstRootNode::parse(text, &options).map_err(|error| {
        format!(
            "could not be parsed as JSON or JSONC (line {}, column {}); nothing was changed",
            error.line_display(),
            error.column_display()
        )
    })?;
    let root_object = match root.value() {
        Some(node) => Some(
            node.as_object()
                .ok_or("has a top-level value that is not an object; nothing was changed")?,
        ),
        None => None,
    };
    let container = match root_object
        .as_ref()
        .and_then(|object| object.get(container_key))
    {
        Some(property) => Some(
            property
                .value()
                .and_then(|value| value.as_object())
                .ok_or_else(|| {
                    format!(
                        "has a \"{container_key}\" value that is not an object; nothing was changed"
                    )
                })?,
        ),
        None => None,
    };
    let existing = container
        .as_ref()
        .and_then(|container| container.get(SERVER_NAME));
    let current_value = match &existing {
        Some(property) => {
            let value = property
                .value()
                .ok_or("has an incomplete \"kirje\" entry; nothing was changed")?;
            if value.as_object().is_none() {
                return Err(
                    "has a \"kirje\" entry that is not an object; nothing was changed".into(),
                );
            }
            property.to_serde_value()
        }
        None => None,
    };
    if operation == McpConfigOperation::Install
        && let Some(field) = current_value.as_ref().and_then(remote_transport_json)
    {
        return Err(EditError::Unsupported(transport_refusal(&field)));
    }
    let current = current_value.as_ref().map(EntryView::from_json);

    let action = decide_action(operation, current.as_ref(), command, args);

    let mut proposed = None;
    match action {
        ChangeAction::Create => {
            let root_object = root_object.unwrap_or_else(|| root.object_value_or_set());
            let container =
                container.unwrap_or_else(|| root_object.object_value_or_set(container_key));
            container.append(SERVER_NAME, entry_input(command, args));
            proposed = Some(EntryView::proposed(command, args));
        }
        ChangeAction::Update => {
            let property = existing.ok_or("lost the \"kirje\" entry while editing")?;
            let entry = property
                .object_value()
                .ok_or("has a \"kirje\" entry that is not an object; nothing was changed")?;
            set_or_append(&entry, "command", CstInputValue::from(command));
            set_or_append(&entry, "args", CstInputValue::from(args.to_vec()));
            proposed = property.to_serde_value().as_ref().map(EntryView::from_json);
        }
        ChangeAction::Remove => {
            existing
                .ok_or("lost the \"kirje\" entry while editing")?
                .remove();
        }
        ChangeAction::Unchanged | ChangeAction::Absent | ChangeAction::NotDetected => {
            return Ok(EditOutcome {
                action,
                proposed: current.clone(),
                current,
                updated: None,
            });
        }
    }

    let mut updated = root.to_string();
    if text.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    verify_json(&updated, container_key, operation, command, args)?;
    Ok(EditOutcome {
        action,
        current,
        proposed,
        updated: Some(updated),
    })
}

fn verify_json(
    updated: &str,
    container_key: &str,
    operation: McpConfigOperation,
    command: &str,
    args: &[String],
) -> Result<(), String> {
    let value: Value = jsonc_parser::parse_to_serde_value(updated, &jsonc_options())
        .map_err(|_| "edit produced an unparsable document; nothing was changed".to_owned())?;
    let entry = value
        .get(container_key)
        .and_then(|container| container.get(SERVER_NAME));
    let valid = match operation {
        McpConfigOperation::Install => {
            entry.is_some_and(|entry| EntryView::from_json(entry).matches(command, args))
        }
        McpConfigOperation::Uninstall => entry.is_none(),
    };
    if valid {
        Ok(())
    } else {
        Err("edit could not be verified; nothing was changed".to_owned())
    }
}

/// Plan the Codex `config.toml` change, preserving comments and formatting.
fn edit_toml(
    text: &str,
    operation: McpConfigOperation,
    command: &str,
    args: &[String],
) -> Result<EditOutcome, EditError> {
    let mut document: toml_edit::DocumentMut =
        text.parse().map_err(|error: toml_edit::TomlError| {
            let line = error.span().map_or(0, |span| {
                text[..span.start.min(text.len())].matches('\n').count() + 1
            });
            format!("could not be parsed as TOML (line {line}); nothing was changed")
        })?;

    let current = match document.get("mcp_servers") {
        Some(item) => {
            let servers = item
                .as_table_like()
                .ok_or("has an \"mcp_servers\" value that is not a table; nothing was changed")?;
            match servers.get(SERVER_NAME) {
                Some(entry) => {
                    let entry = entry.as_table_like().ok_or(
                        "has an \"mcp_servers.kirje\" value that is not a table; nothing was changed",
                    )?;
                    if operation == McpConfigOperation::Install
                        && let Some(field) = remote_transport_toml(entry)
                    {
                        return Err(EditError::Unsupported(transport_refusal(&field)));
                    }
                    Some(EntryView::from_toml(entry))
                }
                None => None,
            }
        }
        None => None,
    };

    let action = decide_action(operation, current.as_ref(), command, args);
    match action {
        ChangeAction::Create => insert_toml_entry(&mut document, command, args)?,
        ChangeAction::Update => {
            let entry = document
                .get_mut("mcp_servers")
                .and_then(toml_edit::Item::as_table_like_mut)
                .and_then(|servers| servers.get_mut(SERVER_NAME))
                .and_then(toml_edit::Item::as_table_like_mut)
                .ok_or("lost \"mcp_servers.kirje\" while editing")?;
            set_toml_value(entry, "command", toml_edit::Value::from(command));
            set_toml_value(entry, "args", toml_args(args));
        }
        ChangeAction::Remove => {
            document
                .get_mut("mcp_servers")
                .and_then(toml_edit::Item::as_table_like_mut)
                .and_then(|servers| servers.remove(SERVER_NAME))
                .ok_or("lost \"mcp_servers.kirje\" while editing")?;
        }
        ChangeAction::Unchanged | ChangeAction::Absent | ChangeAction::NotDetected => {
            return Ok(EditOutcome {
                action,
                proposed: current.clone(),
                current,
                updated: None,
            });
        }
    }

    let updated = document.to_string();
    let proposed = verify_toml(&updated, operation, command, args)?;
    Ok(EditOutcome {
        action,
        current,
        proposed,
        updated: Some(updated),
    })
}

fn decide_action(
    operation: McpConfigOperation,
    current: Option<&EntryView>,
    command: &str,
    args: &[String],
) -> ChangeAction {
    match (operation, current) {
        (McpConfigOperation::Install, Some(view)) if view.matches(command, args) => {
            ChangeAction::Unchanged
        }
        (McpConfigOperation::Install, Some(_)) => ChangeAction::Update,
        (McpConfigOperation::Install, None) => ChangeAction::Create,
        (McpConfigOperation::Uninstall, Some(_)) => ChangeAction::Remove,
        (McpConfigOperation::Uninstall, None) => ChangeAction::Absent,
    }
}

/// Replace a value while keeping its surrounding whitespace and comments.
fn set_toml_value(entry: &mut dyn toml_edit::TableLike, key: &str, value: toml_edit::Value) {
    match entry.get_mut(key).and_then(toml_edit::Item::as_value_mut) {
        Some(existing) => {
            let decor = existing.decor().clone();
            *existing = value;
            *existing.decor_mut() = decor;
        }
        None => {
            entry.insert(key, toml_edit::Item::Value(value));
        }
    }
}

fn toml_args(args: &[String]) -> toml_edit::Value {
    let mut array = toml_edit::Array::new();
    for arg in args {
        array.push(arg.as_str());
    }
    toml_edit::Value::Array(array)
}

fn insert_toml_entry(
    document: &mut toml_edit::DocumentMut,
    command: &str,
    args: &[String],
) -> Result<(), String> {
    if document.get("mcp_servers").is_none() {
        let mut table = toml_edit::Table::new();
        table.set_implicit(true);
        document.insert("mcp_servers", toml_edit::Item::Table(table));
    }
    let servers = document
        .get_mut("mcp_servers")
        .ok_or("lost \"mcp_servers\" while editing")?;
    if let Some(table) = servers.as_table_mut() {
        let mut entry = toml_edit::Table::new();
        entry.insert("command", toml_edit::value(command));
        entry.insert("args", toml_edit::Item::Value(toml_args(args)));
        table.insert(SERVER_NAME, toml_edit::Item::Table(entry));
        Ok(())
    } else if let Some(table) = servers.as_inline_table_mut() {
        let mut entry = toml_edit::InlineTable::new();
        entry.insert("command", command.into());
        entry.insert("args", toml_args(args));
        table.insert(SERVER_NAME, toml_edit::Value::InlineTable(entry));
        Ok(())
    } else {
        Err("has an \"mcp_servers\" value that is not a table; nothing was changed".to_owned())
    }
}

fn verify_toml(
    updated: &str,
    operation: McpConfigOperation,
    command: &str,
    args: &[String],
) -> Result<Option<EntryView>, String> {
    let verified: toml_edit::DocumentMut = updated
        .parse()
        .map_err(|_| "edit produced an unparsable document; nothing was changed".to_owned())?;
    let entry = verified
        .get("mcp_servers")
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|servers| servers.get(SERVER_NAME))
        .and_then(toml_edit::Item::as_table_like)
        .map(EntryView::from_toml);
    match operation {
        McpConfigOperation::Install => entry
            .filter(|entry| entry.matches(command, args))
            .map(Some)
            .ok_or_else(|| "edit could not be verified; nothing was changed".to_owned()),
        McpConfigOperation::Uninstall if entry.is_some() => {
            Err("edit could not be verified; nothing was changed".to_owned())
        }
        McpConfigOperation::Uninstall => Ok(None),
    }
}

fn invalid_config(path: &Path, reason: &str) -> MailError {
    MailError::stable(
        MailErrorCode::ClientConfigInvalid,
        format!("client configuration {} {reason}", path.display()),
    )
}

fn unsupported_entry(path: &Path, reason: &str) -> MailError {
    MailError::stable(
        MailErrorCode::ClientConfigUnsupportedEntry,
        format!("client configuration {} {reason}", path.display()),
    )
}

fn changed_since_read(path: &Path) -> MailError {
    MailError::stable(
        MailErrorCode::ClientConfigConflict,
        format!(
            "client configuration {} changed after it was read; rerun the command",
            path.display()
        ),
    )
}

fn read_error(path: &Path) -> MailError {
    MailError::stable(
        MailErrorCode::ClientConfigRead,
        format!("failed to read client configuration {}", path.display()),
    )
}

fn write_error(path: &Path, what: &str) -> MailError {
    MailError::stable(
        MailErrorCode::ClientConfigWrite,
        format!("failed to {what} {}", path.display()),
    )
}

/// Follow a symbolic link so dotfile-managed configurations keep their link.
fn resolve_link(path: &Path) -> Result<PathBuf, MailError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => std::fs::canonicalize(path)
            .map_err(|_| invalid_config(path, "is a symbolic link to a missing target")),
        Ok(_) => Ok(path.to_path_buf()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(_) => Err(read_error(path)),
    }
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, MailError> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(read_error(path)),
    };
    if !metadata.is_file() {
        return Err(invalid_config(path, "is not a regular file"));
    }
    if metadata.len() > MAX_CLIENT_CONFIG_BYTES {
        return Err(invalid_config(path, "exceeds the 16 MiB limit"));
    }
    std::fs::read(path).map(Some).map_err(|_| read_error(path))
}

fn backup_stamp() -> String {
    chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}

/// `<name>.kirje-<UTC timestamp>[-<n>].bak` beside `path`.
fn backup_candidate(path: &Path, stamp: &str, attempt: u32) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(BACKUP_MARKER);
    name.push(stamp);
    if attempt > 0 {
        name.push(format!("-{attempt}"));
    }
    name.push(BACKUP_EXTENSION);
    path.with_file_name(name)
}

/// Write `bytes` as a new private backup beside `path`, preferring
/// `preferred` (the path shown in the preview). An existing file is never
/// overwritten; a numbered name is chosen instead.
fn write_backup(path: &Path, bytes: &[u8], preferred: Option<&Path>) -> Result<PathBuf, MailError> {
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::Builder::new()
        .prefix(".kirje-backup-")
        .tempfile_in(directory)
        .map_err(|_| write_error(path, "create a backup of"))?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| write_error(path, "write a backup of"))?;
    set_private_permissions(temporary.as_file(), None)
        .map_err(|_| write_error(path, "secure the backup of"))?;
    let stamp = backup_stamp();
    for attempt in 0..MAX_BACKUP_ATTEMPTS {
        let candidate = match preferred {
            Some(preferred) if attempt == 0 => preferred.to_path_buf(),
            _ => backup_candidate(path, &stamp, attempt),
        };
        match temporary.persist_noclobber(&candidate) {
            Ok(_) => {
                prune_backups(path, &candidate, KEPT_BACKUPS);
                return Ok(candidate);
            }
            Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                temporary = error.file;
            }
            Err(_) => return Err(write_error(&candidate, "write backup")),
        }
    }
    Err(write_error(path, "find a free backup name for"))
}

/// The `(timestamp, attempt)` order key of a Kirje backup of `path`, or
/// `None` for any other file.
fn backup_order(path: &Path, candidate: &Path) -> Option<(String, u32)> {
    let prefix = format!("{}{BACKUP_MARKER}", path.file_name()?.to_string_lossy());
    let name = candidate.file_name()?.to_str()?;
    let rest = name.strip_prefix(&prefix)?.strip_suffix(BACKUP_EXTENSION)?;
    let (stamp, attempt) = match rest.split_once('-') {
        Some((stamp, attempt)) => (stamp, attempt.parse().ok()?),
        None => (rest, 0),
    };
    let well_formed = stamp.len() == 16
        && stamp.as_bytes()[8] == b'T'
        && stamp.ends_with('Z')
        && stamp
            .bytes()
            .enumerate()
            .all(|(index, byte)| matches!(index, 8 | 15) || byte.is_ascii_digit());
    well_formed.then(|| (stamp.to_owned(), attempt))
}

/// Keep only the newest `keep` timestamped backups of `path`. The backup
/// just written (`current`) is never deleted, even if a clock change gives it
/// an older timestamp. Best effort: a backup that cannot be deleted is left in
/// place.
fn prune_backups(path: &Path, current: &Path, keep: usize) {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut found: Vec<((String, u32), PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| {
            let candidate = entry.path();
            backup_order(path, &candidate).map(|order| (order, candidate))
        })
        .collect();
    if found.len() <= keep {
        return;
    }
    found.retain(|(_, candidate)| candidate != current);
    found.sort();
    let excess = (found.len() + 1).saturating_sub(keep);
    for (_, old) in found.into_iter().take(excess) {
        let _ = std::fs::remove_file(old);
    }
}

#[cfg(unix)]
fn set_private_permissions(
    file: &std::fs::File,
    original: Option<&std::fs::Metadata>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = original.map_or(0o600, |metadata| metadata.permissions().mode() & 0o777);
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn set_private_permissions(
    _file: &std::fs::File,
    _original: Option<&std::fs::Metadata>,
) -> std::io::Result<()> {
    Ok(())
}

/// Exclusive advisory lock on a private lock file beside a configuration.
///
/// The OS releases the lock when the holder exits, so a crashed Kirje
/// process never leaves a stale lock. The lock file itself stays in place;
/// removing it after unlocking would let two writers lock different files.
struct ConfigLock {
    _file: std::fs::File,
}

impl ConfigLock {
    fn acquire(target: &Path) -> Result<Self, MailError> {
        let mut name = std::ffi::OsString::from(".");
        name.push(target.file_name().unwrap_or_default());
        name.push(LOCK_SUFFIX);
        let path = target.with_file_name(name);
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .map_err(|_| write_error(target, "lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(MailError::stable(
                MailErrorCode::ClientConfigConflict,
                format!(
                    "another Kirje process is changing {}; rerun when it finishes",
                    target.display()
                ),
            )),
            Err(std::fs::TryLockError::Error(_)) => Err(write_error(target, "lock")),
        }
    }
}

/// Replace `io_path` atomically after checking it still holds `original`.
///
/// Writers are serialized by [`ConfigLock`]. Under the lock the target is
/// re-read, a configured symbolic link is re-resolved and must still point
/// at `io_path`, and the previous contents are copied to a new timestamped
/// backup. The new file is written to a temporary file in the same
/// directory, synchronized, and renamed over the target, so readers see
/// either the old or the new file. A target that did not exist is created
/// without overwriting a file that appeared meanwhile.
fn write_atomically(
    config_path: &Path,
    io_path: &Path,
    original: Option<&[u8]>,
    bytes: &[u8],
    planned_backup: Option<&Path>,
) -> Result<Option<PathBuf>, MailError> {
    let directory = match io_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if original.is_none() {
        std::fs::create_dir_all(&directory)
            .map_err(|_| write_error(&directory, "create directory"))?;
    }
    let _lock = ConfigLock::acquire(io_path)?;
    let unchanged = || -> Result<bool, MailError> {
        Ok(resolve_link(config_path)? == io_path && read_optional(io_path)?.as_deref() == original)
    };
    if !unchanged()? {
        return Err(changed_since_read(config_path));
    }
    let backup = original
        .map(|original| write_backup(io_path, original, planned_backup))
        .transpose()?;
    let metadata = std::fs::metadata(io_path).ok();

    let mut temporary = tempfile::Builder::new()
        .prefix(".kirje-")
        .suffix(".tmp")
        .tempfile_in(&directory)
        .map_err(|_| write_error(io_path, "create temporary file for"))?;
    temporary
        .write_all(bytes)
        .map_err(|_| write_error(io_path, "write"))?;
    set_private_permissions(temporary.as_file(), metadata.as_ref())
        .map_err(|_| write_error(io_path, "set permissions on"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| write_error(io_path, "synchronize"))?;
    if !unchanged()? {
        return Err(changed_since_read(config_path));
    }
    if original.is_some() {
        temporary
            .persist(io_path)
            .map_err(|_| write_error(io_path, "replace"))?;
    } else {
        temporary.persist_noclobber(io_path).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                changed_since_read(config_path)
            } else {
                write_error(io_path, "create")
            }
        })?;
    }
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(&directory) {
        let _ = handle.sync_all();
    }
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    /// Simulates `claude mcp` by editing the user-scope entry in
    /// `<home>/.claude.json`, as Claude Code does (it adds `"env": {}`).
    struct FakeClaudeCli {
        available: bool,
        config: RefCell<Option<PathBuf>>,
        /// Number of upcoming `add-json` calls that fail without writing.
        failing_adds: Cell<u32>,
        /// `add-json` reports success without writing anything.
        silent_add: Cell<bool>,
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl FakeClaudeCli {
        fn new(available: bool) -> Self {
            Self {
                available,
                config: RefCell::new(None),
                failing_adds: Cell::new(0),
                silent_add: Cell::new(false),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn edit(&self, change: impl FnOnce(&mut serde_json::Map<String, Value>)) {
            let Some(path) = self.config.borrow().clone() else {
                return;
            };
            let mut document: Value = std::fs::read_to_string(&path)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_else(|| serde_json::json!({}));
            let servers = document
                .as_object_mut()
                .unwrap()
                .entry("mcpServers")
                .or_insert_with(|| serde_json::json!({}));
            change(servers.as_object_mut().unwrap());
            std::fs::write(&path, document.to_string()).unwrap();
        }
    }

    impl ClaudeCli for FakeClaudeCli {
        fn available(&self) -> bool {
            self.available
        }

        fn run(&self, args: &[&str]) -> Result<(), MailError> {
            self.calls
                .borrow_mut()
                .push(args.iter().map(|arg| (*arg).to_owned()).collect());
            match args.get(1).copied() {
                Some("add-json") => {
                    if self.failing_adds.get() > 0 {
                        self.failing_adds.set(self.failing_adds.get() - 1);
                        return Err(MailError::stable(MailErrorCode::ClientCliFailed, "fake"));
                    }
                    if !self.silent_add.get() {
                        let mut entry: Value = serde_json::from_str(args[5]).unwrap();
                        entry
                            .as_object_mut()
                            .unwrap()
                            .insert("env".to_owned(), serde_json::json!({}));
                        self.edit(|servers| {
                            servers.insert(SERVER_NAME.to_owned(), entry);
                        });
                    }
                }
                Some("remove") => self.edit(|servers| {
                    servers.remove(SERVER_NAME);
                }),
                _ => {}
            }
            Ok(())
        }
    }

    fn claude_home(existing: &str) -> (tempfile::TempDir, FakeClaudeCli) {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join(".claude.json");
        std::fs::write(&path, existing).unwrap();
        let cli = FakeClaudeCli::new(true);
        *cli.config.borrow_mut() = Some(path);
        (home, cli)
    }

    fn stored_claude_entry(home: &Path) -> Option<Value> {
        let text = std::fs::read_to_string(home.join(".claude.json")).unwrap();
        let document: Value = serde_json::from_str(&text).unwrap();
        document["mcpServers"].get(SERVER_NAME).cloned()
    }

    /// Backups written beside `path`.
    fn backups(path: &Path) -> Vec<PathBuf> {
        let prefix = format!(
            "{}{BACKUP_MARKER}",
            path.file_name().unwrap().to_string_lossy()
        );
        let mut found: Vec<PathBuf> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|candidate| {
                let name = candidate.file_name().unwrap().to_string_lossy();
                name.starts_with(&prefix) && name.ends_with(BACKUP_EXTENSION)
            })
            .collect();
        found.sort();
        found
    }

    fn environment<'a>(home: &Path, cli: &'a FakeClaudeCli) -> ClientEnvironment<'a> {
        ClientEnvironment {
            home: home.to_path_buf(),
            config_dir: home.join(".config"),
            codex_home: None,
            claude_config_dir: None,
            server_command: "/opt/kirje/bin/kirje".to_owned(),
            claude_cli: cli,
        }
    }

    fn args(client: McpClient, config_path: Option<PathBuf>, apply: bool) -> McpConfigArgs {
        McpConfigArgs {
            client,
            config_path,
            apply,
            dry_run: false,
        }
    }

    fn install(
        client: McpClient,
        path: Option<PathBuf>,
        apply: bool,
        env: &ClientEnvironment<'_>,
    ) -> Result<Value, MailError> {
        run(McpConfigOperation::Install, &args(client, path, apply), env)
    }

    fn uninstall(
        client: McpClient,
        path: Option<PathBuf>,
        apply: bool,
        env: &ClientEnvironment<'_>,
    ) -> Result<Value, MailError> {
        run(
            McpConfigOperation::Uninstall,
            &args(client, path, apply),
            env,
        )
    }

    fn entries(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            // The private advisory lock file stays beside the config by design.
            .filter(|name| !name.ends_with(LOCK_SUFFIX))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn preview_is_the_default_and_writes_nothing() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("mcp.json");

        let report = install(McpClient::Cursor, Some(path.clone()), false, &env).unwrap();

        assert_eq!(report["mode"], "preview");
        assert_eq!(report["results"][0]["status"], "dry_run");
        assert_eq!(report["results"][0]["action"], "create");
        assert_eq!(report["results"][0]["applied"], false);
        assert_eq!(
            report["results"][0]["proposed"]["args"],
            serde_json::json!(["mcp", "serve"])
        );
        assert!(report["next"].as_str().unwrap().contains("--apply"));
        assert!(!path.exists());
    }

    #[test]
    fn apply_creates_a_new_config_with_private_permissions() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("nested/mcp.json");

        let report = install(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();

        assert_eq!(report["results"][0]["applied"], true);
        assert!(report["results"][0]["backup_path"].is_null());
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            value["mcpServers"]["kirje"]["command"],
            "/opt/kirje/bin/kirje"
        );
        assert_eq!(entries(&home.path().join("nested")), vec!["mcp.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn jsonc_comments_and_unrelated_settings_survive_install_and_uninstall() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("settings.json");
        let original = "{\n  // editor theme\n  \"theme\": \"One Dark\",\n  /* servers */\n  \"context_servers\": {\n    \"other\": { \"command\": \"other-server\" }, // keep\n  },\n}\n";
        std::fs::write(&path, original).unwrap();

        let report = install(McpClient::Zed, Some(path.clone()), true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "create");
        let installed = std::fs::read_to_string(&path).unwrap();
        for kept in [
            "// editor theme",
            "/* servers */",
            "\"theme\": \"One Dark\"",
            "\"other\": { \"command\": \"other-server\" }, // keep",
        ] {
            assert!(installed.contains(kept), "lost {kept:?} in {installed}");
        }
        let value: Value =
            jsonc_parser::parse_to_serde_value(&installed, &jsonc_options()).unwrap();
        assert_eq!(
            value["context_servers"]["kirje"],
            serde_json::json!({"command": "/opt/kirje/bin/kirje", "args": ["mcp", "serve"]})
        );
        let saved = backups(&path);
        assert_eq!(saved.len(), 1);
        assert_eq!(std::fs::read_to_string(&saved[0]).unwrap(), original);
        assert_eq!(
            report["results"][0]["backup_path"],
            saved[0].to_str().unwrap()
        );

        let report = uninstall(McpClient::Zed, Some(path.clone()), true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "remove");
        let removed = std::fs::read_to_string(&path).unwrap();
        assert!(removed.contains("// editor theme"));
        assert!(removed.contains("\"other\""));
        let value: Value = jsonc_parser::parse_to_serde_value(&removed, &jsonc_options()).unwrap();
        assert!(value["context_servers"].get("kirje").is_none());
    }

    #[test]
    fn unparsable_config_is_refused_and_left_untouched() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        for (client, name, content) in [
            (McpClient::Cursor, "mcp.json", "{ \"mcpServers\": { broken"),
            (McpClient::ClaudeDesktop, "top.json", "[1, 2]"),
            (McpClient::Cline, "servers.json", "{\"mcpServers\": []}"),
            (
                McpClient::Zed,
                "zed.json",
                "{\"context_servers\": {\"kirje\": 3}}",
            ),
            (McpClient::Codex, "config.toml", "[mcp_servers\nbroken = "),
            (McpClient::Codex, "scalar.toml", "mcp_servers = 3\n"),
        ] {
            let path = home.path().join(name);
            std::fs::write(&path, content).unwrap();
            for apply in [false, true] {
                let error = install(client, Some(path.clone()), apply, &env).unwrap_err();
                assert_eq!(error.code, MailErrorCode::ClientConfigInvalid, "{name}");
                assert!(!error.message.contains(content), "{name} echoed content");
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
            assert!(backups(&path).is_empty());
        }
    }

    #[test]
    fn update_keeps_extra_keys_and_a_second_run_is_unchanged() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("cline.json");
        std::fs::write(
            &path,
            "{\n  \"mcpServers\": {\n    \"kirje\": {\n      \"command\": \"kirje-token-in-path\",\n      \"args\": [\"--token=args-secret\"],\n      \"env\": {\"TOKEN\": \"do-not-print\"},\n      \"disabled\": false\n    }\n  }\n}\n",
        )
        .unwrap();

        for apply in [false, true] {
            let report = install(McpClient::Cline, Some(path.clone()), apply, &env).unwrap();
            let change = &report["results"][0];
            assert_eq!(change["action"], "update");
            assert_eq!(
                change["current"]["other_keys"],
                serde_json::json!(["disabled", "env"])
            );
            assert!(change["current"]["command"].is_null());
            assert!(change["current"]["args"].is_null());
            for secret in ["do-not-print", "args-secret", "kirje-token-in-path"] {
                assert!(!report.to_string().contains(secret), "{secret} leaked");
            }
        }
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["mcpServers"]["kirje"]["env"]["TOKEN"], "do-not-print");
        assert_eq!(value["mcpServers"]["kirje"]["disabled"], false);
        assert_eq!(
            value["mcpServers"]["kirje"]["args"],
            serde_json::json!(["mcp", "serve"])
        );

        let written = std::fs::read(&path).unwrap();
        let report = install(McpClient::Cline, Some(path.clone()), true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "unchanged");
        assert_eq!(report["results"][0]["applied"], false);
        assert!(report["next"].is_null());
        assert_eq!(std::fs::read(&path).unwrap(), written);
    }

    #[test]
    fn legacy_nested_zed_entry_is_rewritten_to_the_flat_shape() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("settings.json");
        std::fs::write(
            &path,
            "{\"context_servers\": {\"kirje\": {\"command\": {\"path\": \"kirje\", \"args\": [\"mcp\", \"serve\"]}}}}",
        )
        .unwrap();

        let report = install(McpClient::Zed, Some(path.clone()), true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "update");
        let value: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            value["context_servers"]["kirje"]["command"],
            "/opt/kirje/bin/kirje"
        );
        assert_eq!(
            value["context_servers"]["kirje"]["args"],
            serde_json::json!(["mcp", "serve"])
        );
    }

    #[test]
    fn codex_toml_keeps_comments_and_other_servers() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let mut env = environment(home.path(), &cli);
        env.codex_home = Some(home.path().join("codex-home"));
        std::fs::create_dir_all(home.path().join("codex-home")).unwrap();
        let path = home.path().join("codex-home").join("config.toml");
        let original = "# Codex settings\nmodel = \"gpt\" # inline note\n\n[mcp_servers.other]\ncommand = \"other\"\nargs = []\n\n[mcp_servers.other.env]\nKEY = \"value\"\n";
        std::fs::write(&path, original).unwrap();

        let preview = install(McpClient::Codex, None, false, &env).unwrap();
        assert_eq!(preview["results"][0]["config_path"], path.to_str().unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        install(McpClient::Codex, None, true, &env).unwrap();
        let installed = std::fs::read_to_string(&path).unwrap();
        assert!(installed.starts_with(original), "{installed}");
        assert!(installed.contains(
            "[mcp_servers.kirje]\ncommand = \"/opt/kirje/bin/kirje\"\nargs = [\"mcp\", \"serve\"]\n"
        ));

        let report = install(McpClient::Codex, None, false, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "unchanged");

        uninstall(McpClient::Codex, None, true, &env).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn codex_without_servers_table_gets_one() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join(".codex/config.toml");

        install(McpClient::Codex, None, true, &env).unwrap();
        let installed = std::fs::read_to_string(&path).unwrap();
        let document: toml_edit::DocumentMut = installed.parse().unwrap();
        assert_eq!(
            document["mcp_servers"]["kirje"]["command"].as_str(),
            Some("/opt/kirje/bin/kirje")
        );
        assert!(!installed.contains("[mcp_servers]\n"));
    }

    #[test]
    fn claude_code_changes_go_through_the_claude_cli() {
        let (home, cli) = claude_home("{\"projects\": {}, \"mcpServers\": {}}");
        let env = environment(home.path(), &cli);
        let path = home.path().join(".claude.json");

        let preview = install(McpClient::ClaudeCode, None, false, &env).unwrap();
        assert_eq!(preview["results"][0]["method"], "claude_cli");
        assert_eq!(preview["results"][0]["action"], "create");
        assert!(cli.calls.borrow().is_empty());

        let report = install(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(report["results"][0]["applied"], true);
        assert_eq!(report["results"][0]["status"], "installed");
        let saved = backups(&path);
        assert_eq!(saved.len(), 1);
        assert_eq!(
            report["results"][0]["backup_path"],
            saved[0].to_str().unwrap()
        );
        assert_eq!(
            std::fs::read_to_string(&saved[0]).unwrap(),
            "{\"projects\": {}, \"mcpServers\": {}}"
        );
        let calls = cli.calls.borrow().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0][..5],
            ["mcp", "add-json", "--scope", "user", "kirje"]
        );
        let entry: Value = serde_json::from_str(&calls[0][5]).unwrap();
        assert_eq!(
            entry,
            serde_json::json!({"type": "stdio", "command": "/opt/kirje/bin/kirje", "args": ["mcp", "serve"]})
        );
        assert_eq!(
            stored_claude_entry(home.path()).unwrap()["command"],
            "/opt/kirje/bin/kirje"
        );

        cli.calls.borrow_mut().clear();
        let report = install(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(
            report["results"][0]["action"], "unchanged",
            "env {{}} is Claude's own"
        );
        assert!(cli.calls.borrow().is_empty());
    }

    #[test]
    fn claude_code_update_and_uninstall_use_remove_then_add() {
        let (home, cli) = claude_home(
            "{\"mcpServers\": {\"kirje\": {\"type\": \"stdio\", \"command\": \"kirje\", \"args\": [], \"env\": {}}}}",
        );
        let env = environment(home.path(), &cli);

        let report = install(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "update");
        assert_eq!(report["results"][0]["status"], "updated");
        {
            let calls = cli.calls.borrow();
            assert_eq!(calls[0], ["mcp", "remove", "--scope", "user", "kirje"]);
            let entry: Value = serde_json::from_str(&calls[1][5]).unwrap();
            assert_eq!(entry["command"], "/opt/kirje/bin/kirje");
            assert!(entry.get("env").is_none());
        }

        cli.calls.borrow_mut().clear();
        let report = uninstall(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "remove");
        assert_eq!(report["results"][0]["status"], "removed");
        assert_eq!(
            cli.calls.borrow().clone(),
            vec![vec!["mcp", "remove", "--scope", "user", "kirje"]]
        );
        assert!(stored_claude_entry(home.path()).is_none());
    }

    #[test]
    fn claude_code_entry_with_extra_fields_is_refused_without_passing_them_on() {
        let (home, cli) = claude_home(
            "{\"mcpServers\": {\"kirje\": {\"type\": \"stdio\", \"command\": \"kirje\", \"args\": [], \"env\": {\"A\": \"env-secret\"}}}}",
        );
        let env = environment(home.path(), &cli);
        for apply in [false, true] {
            let error = install(McpClient::ClaudeCode, None, apply, &env).unwrap_err();
            assert_eq!(error.code, MailErrorCode::ClientConfigUnsupportedEntry);
            assert!(error.message.contains("env"));
            assert!(!error.message.contains("env-secret"));
        }
        assert!(cli.calls.borrow().is_empty());
        assert!(backups(&home.path().join(".claude.json")).is_empty());

        let (home, cli) = claude_home(
            "{\"mcpServers\": {\"kirje\": {\"type\": \"http\", \"url\": \"https://example.invalid/mcp\"}}}",
        );
        let env = environment(home.path(), &cli);
        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigUnsupportedEntry);
        assert!(!error.message.contains("example.invalid"));
        assert!(cli.calls.borrow().is_empty());
    }

    #[test]
    fn claude_code_failed_update_restores_and_verifies_the_previous_entry() {
        let (home, cli) = claude_home(
            "{\"mcpServers\": {\"kirje\": {\"command\": \"/usr/local/bin/kirje\", \"args\": [\"mcp\", \"serve\"]}}}",
        );
        cli.failing_adds.set(1);
        let env = environment(home.path(), &cli);

        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientCliFailed);
        assert!(error.message.contains("restored"));
        let restored = stored_claude_entry(home.path()).expect("entry restored");
        assert_eq!(restored["command"], "/usr/local/bin/kirje");
        assert_eq!(restored["args"], serde_json::json!(["mcp", "serve"]));
        let calls = cli.calls.borrow();
        assert_eq!(calls[0][1], "remove");
        assert_eq!(calls.last().unwrap()[1], "add-json");
    }

    #[test]
    fn claude_code_foreign_previous_entry_is_never_put_on_the_command_line() {
        let (home, cli) = claude_home(
            "{\"mcpServers\": {\"kirje\": {\"command\": \"node\", \"args\": [\"server.js\", \"--token\", \"s3cret\"]}}}",
        );
        cli.failing_adds.set(1);
        let env = environment(home.path(), &cli);

        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigRecoveryRequired);
        assert!(!error.retryable);
        let backup = backups(&home.path().join(".claude.json"));
        assert_eq!(backup.len(), 1);
        assert!(error.message.contains(backup[0].to_str().unwrap()));
        assert!(error.message.contains("copy the \"kirje\" object"));
        assert!(!error.message.contains("s3cret"));
        let calls = cli.calls.borrow();
        assert!(
            calls
                .iter()
                .all(|call| call.iter().all(|arg| !arg.contains("s3cret"))),
            "{calls:?}"
        );
        assert_eq!(calls.len(), 2, "remove and the failed add only: {calls:?}");
    }

    #[test]
    fn claude_code_apply_refuses_while_the_config_lock_is_held() {
        let (home, cli) = claude_home("{}");
        let env = environment(home.path(), &cli);
        let lock = ConfigLock::acquire(&home.path().join(".claude.json")).unwrap();
        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert!(cli.calls.borrow().is_empty());
        drop(lock);
        install(McpClient::ClaudeCode, None, true, &env).expect("installs after release");
    }

    #[test]
    fn claude_code_failed_restore_reports_recovery_required() {
        let (home, cli) = claude_home(
            "{\"mcpServers\": {\"kirje\": {\"command\": \"/usr/local/bin/kirje\", \"args\": [\"mcp\", \"serve\"]}}}",
        );
        cli.failing_adds.set(2);
        let env = environment(home.path(), &cli);

        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigRecoveryRequired);
        assert!(!error.retryable);
        let backup = backups(&home.path().join(".claude.json"));
        assert_eq!(backup.len(), 1);
        assert!(error.message.contains(backup[0].to_str().unwrap()));
        assert!(
            error
                .message
                .contains("kirje mcp install --client claude-code --apply")
        );
        assert!(stored_claude_entry(home.path()).is_none());
    }

    #[test]
    fn claude_code_unverified_add_is_an_error() {
        let (home, cli) = claude_home("{}");
        cli.silent_add.set(true);
        let env = environment(home.path(), &cli);
        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientCliFailed);
        assert!(error.message.contains("verified"));
    }

    #[test]
    fn claude_code_entry_changed_after_preview_is_a_conflict() {
        let (home, cli) = claude_home("{}");
        let env = environment(home.path(), &cli);
        let path = home.path().join(".claude.json");
        let mut plan = plan_client(
            McpConfigOperation::Install,
            McpClient::ClaudeCode,
            &path,
            &env,
        )
        .unwrap();
        std::fs::write(
            &path,
            "{\"mcpServers\": {\"kirje\": {\"command\": \"other\", \"args\": []}}}",
        )
        .unwrap();
        let error = apply_plan(&mut plan, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert!(cli.calls.borrow().is_empty());
    }

    #[test]
    fn claude_code_apply_without_cli_is_a_stable_error() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);

        let preview = install(McpClient::ClaudeCode, None, false, &env).unwrap();
        assert_eq!(preview["results"][0]["action"], "create");
        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientCliFailed);
    }

    #[test]
    fn config_path_is_rejected_for_all_and_claude_code() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(true);
        let env = environment(home.path(), &cli);
        for client in [McpClient::All, McpClient::ClaudeCode] {
            let error = install(client, Some(home.path().join("x.json")), false, &env).unwrap_err();
            assert_eq!(error.code, MailErrorCode::InvalidInput);
        }
    }

    #[test]
    fn all_only_touches_detected_clients() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();

        let report = install(McpClient::All, None, true, &env).unwrap();
        let results = report["results"].as_array().unwrap();
        assert_eq!(results.len(), ALL_CLIENTS.len());
        for result in results {
            let expected = if result["client"] == "cursor" {
                "create"
            } else {
                "not_detected"
            };
            assert_eq!(result["action"], expected, "{result}");
        }
        assert!(home.path().join(".cursor/mcp.json").exists());
        assert!(!home.path().join(".codex").exists());
    }

    #[test]
    fn uninstall_of_a_missing_entry_is_absent_and_writes_nothing() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("mcp.json");

        let report = uninstall(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "absent");
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_config_is_edited_through_the_link() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let target = home.path().join("dotfiles/mcp.json");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "{}").unwrap();
        let link = home.path().join("mcp.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        install(McpClient::Cursor, Some(link.clone()), true, &env).unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let value: Value =
            serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        assert!(value["mcpServers"]["kirje"].is_object());
    }

    #[test]
    fn atomic_write_refuses_a_file_changed_since_it_was_read() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("mcp.json");
        std::fs::write(&path, "{\"changed\": true}").unwrap();

        let error =
            write_atomically(&path, &path, Some(b"{}"), b"{\"new\": true}", None).unwrap_err();

        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"changed\": true}"
        );
        assert_eq!(entries(home.path()), vec!["mcp.json"]);
    }

    #[test]
    fn only_the_newest_five_backups_are_kept() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("mcp.json");
        std::fs::write(&path, "{}").unwrap();
        let old: Vec<PathBuf> = (0..6)
            .map(|day| backup_candidate(&path, &format!("2020010{}T000000Z", day + 1), 0))
            .collect();
        for backup in &old {
            std::fs::write(backup, "old").unwrap();
        }
        let numbered = backup_candidate(&path, "20200106T000000Z", 1);
        std::fs::write(&numbered, "old").unwrap();
        let unrelated = home.path().join("mcp.json.kirje-notes.bak");
        std::fs::write(&unrelated, "keep").unwrap();

        install(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();
        let kept: Vec<PathBuf> = backups(&path)
            .into_iter()
            .filter(|backup| backup_order(&path, backup).is_some())
            .collect();
        assert_eq!(kept.len(), 5, "{kept:?}");
        assert!(kept.contains(&numbered), "{kept:?}");
        assert!(kept.contains(&old[5]));
        assert!(!kept.contains(&old[2]) && !old[2].exists());
        assert!(old[3].exists());
        assert!(unrelated.exists(), "non-backup files are never pruned");
        let newest = kept
            .iter()
            .find(|backup| !old.contains(backup) && **backup != numbered);
        assert!(newest.is_some(), "the new backup is kept: {kept:?}");
    }

    #[test]
    fn results_keep_the_1x_status_command_and_args_fields() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("mcp.json");
        std::fs::write(
            &path,
            "{\"mcpServers\": {\"kirje\": {\"command\": \"user-value\", \"args\": [\"x\"]}}}",
        )
        .unwrap();

        let dry_run = run(
            McpConfigOperation::Install,
            &McpConfigArgs {
                client: McpClient::Cursor,
                config_path: Some(path.clone()),
                apply: false,
                dry_run: true,
            },
            &env,
        )
        .unwrap();
        let result = &dry_run["results"][0];
        assert_eq!(result["status"], "dry_run");
        assert_eq!(result["command"], "/opt/kirje/bin/kirje");
        assert_eq!(result["args"], serde_json::json!(["mcp", "serve"]));
        assert_eq!(result["server_name"], "kirje");
        assert_eq!(result["config_path"], path.to_str().unwrap());
        assert_eq!(dry_run["success"], true);
        assert!(!dry_run.to_string().contains("user-value"));

        let applied = install(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();
        assert_eq!(applied["results"][0]["status"], "updated");
        assert_eq!(applied["results"][0]["command"], "/opt/kirje/bin/kirje");
        let again = install(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();
        assert_eq!(again["results"][0]["status"], "updated");
        assert_eq!(again["results"][0]["action"], "unchanged");

        let fresh = home.path().join("fresh.json");
        let created = install(McpClient::Cursor, Some(fresh), true, &env).unwrap();
        assert_eq!(created["results"][0]["status"], "installed");
        let removed = uninstall(McpClient::Cursor, Some(path), true, &env).unwrap();
        assert_eq!(removed["results"][0]["status"], "removed");
    }

    #[test]
    fn pruning_never_deletes_the_backup_just_written() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("mcp.json");
        // Five backups stamped in the future, then one written after the
        // clock moved back: it sorts oldest but must survive.
        for day in 1..=5 {
            let future = backup_candidate(&path, &format!("2099010{day}T000000Z"), 0);
            std::fs::write(future, "{}").unwrap();
        }
        let current = backup_candidate(&path, "20200101T000000Z", 0);
        std::fs::write(&current, "{}").unwrap();

        prune_backups(&path, &current, KEPT_BACKUPS);

        assert!(current.exists(), "the new backup is kept");
        let kept = entries(home.path());
        assert_eq!(kept.len(), KEPT_BACKUPS, "{kept:?}");
        assert!(!backup_candidate(&path, "20990101T000000Z", 0).exists());
    }

    #[test]
    fn backups_are_never_overwritten_and_the_preview_names_them() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("mcp.json");
        std::fs::write(&path, "{\"first\": 1}").unwrap();

        let preview = install(McpClient::Cursor, Some(path.clone()), false, &env).unwrap();
        let planned = PathBuf::from(preview["results"][0]["backup_path"].as_str().unwrap());
        assert!(!planned.exists());
        // Occupy the planned name; the write must choose another one.
        std::fs::write(&planned, "precious").unwrap();

        let report = install(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();
        let first = PathBuf::from(report["results"][0]["backup_path"].as_str().unwrap());
        assert_ne!(first, planned);
        assert_eq!(std::fs::read_to_string(&planned).unwrap(), "precious");
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "{\"first\": 1}");

        let before_uninstall = std::fs::read_to_string(&path).unwrap();
        let report = uninstall(McpClient::Cursor, Some(path.clone()), true, &env).unwrap();
        let second = PathBuf::from(report["results"][0]["backup_path"].as_str().unwrap());
        assert_ne!(second, first);
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "{\"first\": 1}");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), before_uninstall);
    }

    #[test]
    fn a_held_lock_blocks_a_concurrent_writer() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("mcp.json");
        std::fs::write(&path, "{}").unwrap();

        let lock = ConfigLock::acquire(&path).unwrap();
        let error = write_atomically(&path, &path, Some(b"{}"), b"{\"new\": 1}", None).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        drop(lock);

        write_atomically(&path, &path, Some(b"{}"), b"{\"new\": 1}", None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"new\": 1}");
    }

    #[test]
    fn a_lock_file_left_by_an_exited_process_does_not_block_writers() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("mcp.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::write(home.path().join(format!(".mcp.json{LOCK_SUFFIX}")), "").unwrap();

        write_atomically(&path, &path, Some(b"{}"), b"{\"new\": 1}", None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"new\": 1}");
    }

    #[test]
    fn creating_a_config_never_overwrites_one_that_appeared() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("mcp.json");
        std::fs::write(&path, "{\"appeared\": true}").unwrap();

        let error = write_atomically(&path, &path, None, b"{}", None).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"appeared\": true}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_retargeted_symbolic_link_is_a_conflict() {
        let home = tempfile::tempdir().unwrap();
        let first = home.path().join("first.json");
        let second = home.path().join("second.json");
        std::fs::write(&first, "{}").unwrap();
        std::fs::write(&second, "{}").unwrap();
        let link = home.path().join("mcp.json");
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let io_path = resolve_link(&link).unwrap();

        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&second, &link).unwrap();

        let error =
            write_atomically(&link, &io_path, Some(b"{}"), b"{\"new\": 1}", None).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "{}");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "{}");
    }

    #[test]
    fn codex_update_keeps_value_comments() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        let path = home.path().join("config.toml");
        std::fs::write(
            &path,
            "[mcp_servers.kirje]\ncommand = \"old\" # pinned binary\nargs = [\"x\"] # flags\nenabled = true # keep\n",
        )
        .unwrap();

        install(McpClient::Codex, Some(path.clone()), true, &env).unwrap();
        let updated = std::fs::read_to_string(&path).unwrap();
        assert!(
            updated.contains("command = \"/opt/kirje/bin/kirje\" # pinned binary"),
            "{updated}"
        );
        assert!(
            updated.contains("args = [\"mcp\", \"serve\"] # flags"),
            "{updated}"
        );
        assert!(updated.contains("enabled = true # keep"), "{updated}");
    }

    #[test]
    fn entries_with_another_transport_are_refused_not_converted() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(false);
        let env = environment(home.path(), &cli);
        for (client, name, content) in [
            (
                McpClient::Codex,
                "config.toml",
                "[mcp_servers.kirje]\nurl = \"https://example.invalid/mcp\"\n",
            ),
            (
                McpClient::Cursor,
                "mcp.json",
                "{\"mcpServers\": {\"kirje\": {\"url\": \"https://example.invalid/mcp\"}}}",
            ),
            (
                McpClient::Cline,
                "cline.json",
                "{\"mcpServers\": {\"kirje\": {\"type\": \"sse\", \"command\": \"x\"}}}",
            ),
        ] {
            let path = home.path().join(name);
            std::fs::write(&path, content).unwrap();
            for apply in [false, true] {
                let error = install(client, Some(path.clone()), apply, &env).unwrap_err();
                assert_eq!(
                    error.code,
                    MailErrorCode::ClientConfigUnsupportedEntry,
                    "{name}"
                );
                assert!(!error.message.contains("example.invalid"));
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
            // Uninstall still removes the entry whatever its transport.
            uninstall(client, Some(path.clone()), true, &env).unwrap();
        }
    }

    #[test]
    fn cli_parses_install_and_uninstall_flags() {
        use clap::Parser as _;

        let cli =
            crate::Cli::try_parse_from(["kirje", "mcp", "install", "--client", "codex", "--apply"]);
        assert!(cli.is_ok());
        let cli =
            crate::Cli::try_parse_from(["kirje", "mcp", "uninstall", "--client", "claude-code"]);
        assert!(cli.is_ok());
        let conflict =
            crate::Cli::try_parse_from(["kirje", "mcp", "install", "--dry-run", "--apply"]);
        assert!(conflict.is_err());
    }
}
