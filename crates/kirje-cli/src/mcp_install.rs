//! `kirje mcp install` and `kirje mcp uninstall`.
//!
//! Every run previews first. Only `--apply` writes. File-backed clients are
//! edited in place with format-preserving parsers (JSONC through a concrete
//! syntax tree, TOML through `toml_edit`), so comments, ordering, and unrelated
//! entries survive. A configuration that cannot be parsed is never rewritten.
//! Writes go through a temporary file in the same directory and an atomic
//! rename, after a private `.kirje.bak` copy of the previous file. Claude Code
//! owns `~/.claude.json` while it runs, so Kirje changes it only through the
//! official `claude mcp` command.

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
const BACKUP_SUFFIX: &str = ".kirje.bak";
const MAX_CLI_DIAGNOSTIC_CHARS: usize = 512;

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
}

#[derive(Serialize)]
struct McpConfigChange {
    client: McpClient,
    config_path: PathBuf,
    method: ChangeMethod,
    server_name: &'static str,
    action: ChangeAction,
    applied: bool,
    backup_path: Option<PathBuf>,
    current: Option<EntryView>,
    proposed: Option<EntryView>,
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
        let diagnostic: String = String::from_utf8_lossy(&output.stderr)
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("")
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_CLI_DIAGNOSTIC_CHARS)
            .collect();
        Err(MailError::stable(
            MailErrorCode::ClientCliFailed,
            format!("`claude mcp` exited with {}: {diagnostic}", output.status),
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
            McpClient::Cursor => self.home.join(".cursor/mcp.json"),
            McpClient::Zed => {
                if cfg!(target_os = "macos") {
                    self.home.join(".config/zed/settings.json")
                } else if cfg!(windows) {
                    self.config_dir.join("Zed/settings.json")
                } else {
                    self.config_dir.join("zed/settings.json")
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
                Ok(path) => plans.push(not_detected(client, path)),
                Err(_) => plans.push(not_detected(client, PathBuf::new())),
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

fn not_detected(client: McpClient, path: PathBuf) -> ClientPlan {
    ClientPlan {
        change: McpConfigChange {
            client,
            config_path: path.clone(),
            method: method_for(client),
            server_name: SERVER_NAME,
            action: ChangeAction::NotDetected,
            applied: false,
            backup_path: None,
            current: None,
            proposed: None,
        },
        io_path: path,
        original: None,
        updated: None,
        cli_entry: None,
        current_cli_entry: None,
    }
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

    let mut plan = ClientPlan {
        change: McpConfigChange {
            client,
            config_path: path.clone(),
            method: method_for(client),
            server_name: SERVER_NAME,
            action: ChangeAction::Absent,
            applied: false,
            backup_path: None,
            current: None,
            proposed: None,
        },
        io_path,
        original,
        updated: None,
        cli_entry: None,
        current_cli_entry: None,
    };

    let edit = match client.format() {
        ConfigFormat::McpServersJson => edit_json(text, "mcpServers", operation, command, &args),
        ConfigFormat::ZedJson => edit_json(text, "context_servers", operation, command, &args),
        ConfigFormat::CodexToml => edit_toml(text, operation, command, &args),
        ConfigFormat::ClaudeCli => {
            return plan_claude_cli(plan, text, operation, command, &args);
        }
    }
    .map_err(|reason| invalid_config(&path, &reason))?;

    plan.change.action = edit.action;
    plan.change.current = edit.current;
    plan.change.proposed = edit.proposed;
    plan.updated = edit.updated;
    Ok(plan)
}

fn plan_claude_cli(
    mut plan: ClientPlan,
    text: &str,
    operation: McpConfigOperation,
    command: &str,
    args: &[String],
) -> Result<ClientPlan, MailError> {
    let current = if text.trim().is_empty() {
        None
    } else {
        let document: Value =
            jsonc_parser::parse_to_serde_value(text, &jsonc_options()).map_err(|error| {
                invalid_config(
                    &plan.change.config_path,
                    &format!(
                        "could not be parsed (line {}, column {}); nothing was changed",
                        error.line_display(),
                        error.column_display()
                    ),
                )
            })?;
        document
            .get("mcpServers")
            .and_then(|servers| servers.get(SERVER_NAME))
            .cloned()
    };
    let view = current.as_ref().map(EntryView::from_json);
    let (action, proposed, entry) = match (operation, &current, &view) {
        (McpConfigOperation::Install, Some(_), Some(view)) if view.matches(command, args) => {
            (ChangeAction::Unchanged, Some(view.clone()), None)
        }
        (McpConfigOperation::Install, existing, _) => {
            let mut entry = existing
                .as_ref()
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_else(|| {
                    let mut entry = serde_json::Map::new();
                    entry.insert("type".to_owned(), Value::from("stdio"));
                    entry
                });
            entry.insert("command".to_owned(), Value::from(command));
            entry.insert("args".to_owned(), Value::from(args.to_vec()));
            let entry = Value::Object(entry);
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
    plan.change.current = view;
    plan.change.proposed = proposed;
    plan.cli_entry = entry;
    plan.current_cli_entry = current;
    Ok(plan)
}

fn apply_plan(plan: &mut ClientPlan, environment: &ClientEnvironment<'_>) -> Result<(), MailError> {
    match plan.change.method {
        ChangeMethod::File => {
            let updated = plan.updated.as_deref().ok_or_else(|| {
                MailError::stable(MailErrorCode::Internal, "planned change has no content")
            })?;
            plan.change.backup_path =
                write_atomically(&plan.io_path, plan.original.as_deref(), updated.as_bytes())?;
        }
        ChangeMethod::ClaudeCli => {
            if !environment.claude_cli.available() {
                return Err(MailError::stable(
                    MailErrorCode::ClientCliFailed,
                    "the `claude` command was not found on PATH; install Claude Code first",
                ));
            }
            if let Some(original) = plan.original.as_deref() {
                plan.change.backup_path = Some(write_backup(&plan.io_path, original)?);
            }
            apply_claude_cli(plan, environment.claude_cli)?;
        }
    }
    plan.change.applied = true;
    Ok(())
}

fn apply_claude_cli(plan: &ClientPlan, cli: &dyn ClaudeCli) -> Result<(), MailError> {
    let remove = ["mcp", "remove", "--scope", "user", SERVER_NAME];
    match plan.change.action {
        ChangeAction::Remove => cli.run(&remove),
        ChangeAction::Create | ChangeAction::Update => {
            let entry = plan.cli_entry.as_ref().ok_or_else(|| {
                MailError::stable(MailErrorCode::Internal, "planned change has no entry")
            })?;
            let json = entry.to_string();
            let add = [
                "mcp",
                "add-json",
                "--scope",
                "user",
                SERVER_NAME,
                json.as_str(),
            ];
            if plan.change.action == ChangeAction::Update {
                cli.run(&remove)?;
                if let Err(error) = cli.run(&add) {
                    if let Some(previous) = &plan.current_cli_entry {
                        let previous = previous.to_string();
                        let _ = cli.run(&[
                            "mcp",
                            "add-json",
                            "--scope",
                            "user",
                            SERVER_NAME,
                            previous.as_str(),
                        ]);
                    }
                    return Err(error);
                }
                Ok(())
            } else {
                cli.run(&add)
            }
        }
        _ => Ok(()),
    }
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
) -> Result<EditOutcome, String> {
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
                    "has a \"kirje\" entry that is not an object; nothing was changed".to_owned(),
                );
            }
            property.to_serde_value()
        }
        None => None,
    };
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
) -> Result<EditOutcome, String> {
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
                Some(entry) => Some(EntryView::from_toml(entry.as_table_like().ok_or(
                    "has an \"mcp_servers.kirje\" value that is not a table; nothing was changed",
                )?)),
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
            entry.insert("command", toml_edit::value(command));
            entry.insert("args", toml_edit::Item::Value(toml_args(args)));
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

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(BACKUP_SUFFIX);
    path.with_file_name(name)
}

/// Write `bytes` as a private backup beside `path`.
fn write_backup(path: &Path, bytes: &[u8]) -> Result<PathBuf, MailError> {
    let backup = backup_path(path);
    if std::fs::symlink_metadata(&backup).is_ok_and(|metadata| !metadata.is_file()) {
        return Err(write_error(&backup, "replace non-file backup"));
    }
    let directory = backup.parent().unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::Builder::new()
        .prefix(".kirje-backup-")
        .tempfile_in(directory)
        .map_err(|_| write_error(&backup, "create backup"))?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| write_error(&backup, "write backup"))?;
    set_private_permissions(temporary.as_file(), None)
        .map_err(|_| write_error(&backup, "secure backup"))?;
    temporary
        .persist(&backup)
        .map_err(|_| write_error(&backup, "write backup"))?;
    Ok(backup)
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
fn set_private_permissions(
    _file: &std::fs::File,
    _original: Option<&std::fs::Metadata>,
) -> std::io::Result<()> {
    Ok(())
}

/// Replace `path` atomically after checking it still holds `original`.
///
/// The previous contents are copied to `<name>.kirje.bak` first. The new file
/// is written to a temporary file in the same directory, synchronized, and
/// renamed over the target, so readers see either the old or the new file.
fn write_atomically(
    path: &Path,
    original: Option<&[u8]>,
    bytes: &[u8],
) -> Result<Option<PathBuf>, MailError> {
    let conflict = || {
        MailError::stable(
            MailErrorCode::ClientConfigConflict,
            format!(
                "client configuration {} changed after it was read; rerun the command",
                path.display()
            ),
        )
    };
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if read_optional(path)?.as_deref() != original {
        return Err(conflict());
    }
    if original.is_none() {
        std::fs::create_dir_all(&directory)
            .map_err(|_| write_error(&directory, "create directory"))?;
    }
    let backup = original
        .map(|original| write_backup(path, original))
        .transpose()?;
    let metadata = std::fs::metadata(path).ok();

    let mut temporary = tempfile::Builder::new()
        .prefix(".kirje-")
        .suffix(".tmp")
        .tempfile_in(&directory)
        .map_err(|_| write_error(path, "create temporary file for"))?;
    temporary
        .write_all(bytes)
        .map_err(|_| write_error(path, "write"))?;
    set_private_permissions(temporary.as_file(), metadata.as_ref())
        .map_err(|_| write_error(path, "set permissions on"))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| write_error(path, "synchronize"))?;
    if read_optional(path)?.as_deref() != original {
        return Err(conflict());
    }
    temporary
        .persist(path)
        .map_err(|_| write_error(path, "replace"))?;
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(&directory) {
        let _ = handle.sync_all();
    }
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    struct FakeClaudeCli {
        available: bool,
        fail_add: bool,
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl FakeClaudeCli {
        fn new(available: bool) -> Self {
            Self {
                available,
                fail_add: false,
                calls: RefCell::new(Vec::new()),
            }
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
            if self.fail_add && args.get(1) == Some(&"add-json") {
                return Err(MailError::stable(MailErrorCode::ClientCliFailed, "fake"));
            }
            Ok(())
        }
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
        assert_eq!(
            std::fs::read_to_string(backup_path(&path)).unwrap(),
            original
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
            assert!(!backup_path(&path).exists());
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
            "{\n  \"mcpServers\": {\n    \"kirje\": {\n      \"command\": \"kirje\",\n      \"args\": [\"old\"],\n      \"env\": {\"TOKEN\": \"do-not-print\"},\n      \"disabled\": false\n    }\n  }\n}\n",
        )
        .unwrap();

        let report = install(McpClient::Cline, Some(path.clone()), true, &env).unwrap();
        let change = &report["results"][0];
        assert_eq!(change["action"], "update");
        assert_eq!(
            change["current"]["other_keys"],
            serde_json::json!(["disabled", "env"])
        );
        assert!(!report.to_string().contains("do-not-print"));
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
        let path = home.path().join("codex-home/config.toml");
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
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(true);
        let env = environment(home.path(), &cli);
        let path = home.path().join(".claude.json");
        std::fs::write(&path, "{\"projects\": {}, \"mcpServers\": {}}").unwrap();

        let preview = install(McpClient::ClaudeCode, None, false, &env).unwrap();
        assert_eq!(preview["results"][0]["method"], "claude_cli");
        assert_eq!(preview["results"][0]["action"], "create");
        assert!(cli.calls.borrow().is_empty());

        let report = install(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(report["results"][0]["applied"], true);
        assert_eq!(
            report["results"][0]["backup_path"],
            backup_path(&path).to_str().unwrap()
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
            std::fs::read_to_string(&path).unwrap(),
            "{\"projects\": {}, \"mcpServers\": {}}"
        );
    }

    #[test]
    fn claude_code_update_and_uninstall_use_remove_then_add() {
        let home = tempfile::tempdir().unwrap();
        let cli = FakeClaudeCli::new(true);
        let env = environment(home.path(), &cli);
        std::fs::write(
            home.path().join(".claude.json"),
            "{\"mcpServers\": {\"kirje\": {\"type\": \"stdio\", \"command\": \"kirje\", \"args\": [], \"env\": {\"A\": \"secret\"}}}}",
        )
        .unwrap();

        let report = install(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "update");
        assert!(!report.to_string().contains("secret"));
        {
            let calls = cli.calls.borrow();
            assert_eq!(calls[0], ["mcp", "remove", "--scope", "user", "kirje"]);
            let entry: Value = serde_json::from_str(&calls[1][5]).unwrap();
            assert_eq!(entry["env"]["A"], "secret");
            assert_eq!(entry["command"], "/opt/kirje/bin/kirje");
        }

        cli.calls.borrow_mut().clear();
        let report = uninstall(McpClient::ClaudeCode, None, true, &env).unwrap();
        assert_eq!(report["results"][0]["action"], "remove");
        assert_eq!(
            cli.calls.borrow().clone(),
            vec![vec!["mcp", "remove", "--scope", "user", "kirje"]]
        );
    }

    #[test]
    fn claude_code_failed_update_restores_the_previous_entry() {
        let home = tempfile::tempdir().unwrap();
        let mut cli = FakeClaudeCli::new(true);
        cli.fail_add = true;
        let env = environment(home.path(), &cli);
        std::fs::write(
            home.path().join(".claude.json"),
            "{\"mcpServers\": {\"kirje\": {\"command\": \"old\", \"args\": []}}}",
        )
        .unwrap();

        let error = install(McpClient::ClaudeCode, None, true, &env).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ClientCliFailed);
        let calls = cli.calls.borrow();
        assert_eq!(calls.len(), 3);
        let restored: Value = serde_json::from_str(&calls[2][5]).unwrap();
        assert_eq!(restored["command"], "old");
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

        let error = write_atomically(&path, Some(b"{}"), b"{\"new\": true}").unwrap_err();

        assert_eq!(error.code, MailErrorCode::ClientConfigConflict);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"changed\": true}"
        );
        assert_eq!(entries(home.path()), vec!["mcp.json"]);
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
