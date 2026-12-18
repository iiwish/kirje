use assert_cmd::Command;

/// Integration tests never touch the developer's or CI's OS credential store:
/// every configuration they create selects the plaintext file backend unless
/// a test is explicitly about the keychain default, and those tests only
/// assert backend status without reading or writing an entry.
const FILE_BACKEND_CONFIG: &str = "version = 1\ncredential_backend = \"file\"\n";

fn write_file_backend_config(path: &std::path::Path) {
    std::fs::write(path, FILE_BACKEND_CONFIG).expect("file-backend config");
}

#[test]
fn provider_registry_is_inspectable_without_configuration_or_credentials() {
    let list = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(["provider", "list"])
        .output()
        .expect("provider list");
    assert!(list.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&list.stdout).expect("provider list JSON");
    assert_eq!(list_json["data"]["schema_version"], 1);
    assert!(
        list_json["data"]["returned"]
            .as_u64()
            .is_some_and(|count| count <= 128)
    );

    let show = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(["provider", "show", "163.com"])
        .output()
        .expect("provider show");
    assert!(show.status.success());
    let show_json: serde_json::Value =
        serde_json::from_slice(&show.stdout).expect("provider show JSON");
    assert_eq!(show_json["data"]["id"], "netease-163");
    assert!(
        show_json["data"]["endpoints"]
            .as_array()
            .expect("endpoints")
            .iter()
            .any(|endpoint| endpoint["protocol"] == "pop3" && endpoint["runtime_default"] == false)
    );
}

#[test]
fn account_add_and_list_share_a_versioned_json_contract() {
    let directory = tempfile::tempdir().expect("temp dir");
    let config = directory.path().join("accounts.toml");
    write_file_backend_config(&config);

    let added = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "account",
            "add",
            "personal",
            "agent@163.com",
        ])
        .output()
        .expect("run account add");
    assert!(added.status.success());
    let added_json: serde_json::Value =
        serde_json::from_slice(&added.stdout).expect("account add JSON");
    assert_eq!(added_json["ok"], true);
    assert_eq!(added_json["data"]["incoming"]["host"], "imap.163.com");
    assert_eq!(added_json["data"]["outgoing"]["host"], "smtp.163.com");
    assert_eq!(added_json["data"]["outgoing"]["port"], 465);

    let listed = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "account",
            "list",
        ])
        .output()
        .expect("run account list");
    assert!(listed.status.success());
    let listed_json: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("account list JSON");
    assert_eq!(
        listed_json["contract_version"],
        added_json["contract_version"]
    );
    assert_eq!(listed_json["data"][0]["id"], "personal");

    let duplicate = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "account",
            "add",
            "personal",
            "agent@163.com",
        ])
        .output()
        .expect("run duplicate account add");
    assert_eq!(duplicate.status.code(), Some(1));
    let duplicate_json: serde_json::Value =
        serde_json::from_slice(&duplicate.stdout).expect("duplicate JSON");
    assert_eq!(duplicate_json["error"]["code"], "account_already_exists");
}

#[test]
fn secret_input_is_rejected_outside_a_tty_and_never_echoed() {
    let directory = tempfile::tempdir().expect("temp dir");
    let config = directory.path().join("accounts.toml");
    write_file_backend_config(&config);
    Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "account",
            "add",
            "personal",
            "agent@163.com",
        ])
        .assert()
        .success();

    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "secret",
            "set",
            "personal",
        ])
        .write_stdin("must-not-leak")
        .output()
        .expect("run secret set");
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(!stdout.contains("must-not-leak"));
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("error JSON");
    assert_eq!(json["error"]["code"], "invalid_input");
}

#[test]
fn malformed_commands_return_json_and_exit_two() {
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(["message", "read", "--uid", "not-a-number"])
        .output()
        .expect("run malformed command");
    assert_eq!(output.status.code(), Some(2));
    let json: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("invalid input JSON");
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "invalid_input");
}

#[test]
fn empty_local_index_status_and_search_need_no_secret() {
    let directory = tempfile::tempdir().expect("temp dir");
    let config = directory.path().join("accounts.toml");
    write_file_backend_config(&config);
    let index = directory.path().join("index.sqlite3");
    Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "--index",
            index.to_str().expect("index path"),
            "account",
            "add",
            "personal",
            "agent@163.com",
        ])
        .assert()
        .success();

    let status = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "--index",
            index.to_str().expect("index path"),
            "sync",
            "status",
            "--account",
            "personal",
            "--mailbox",
            "INBOX",
        ])
        .output()
        .expect("sync status");
    assert!(status.status.success());
    let status_json: serde_json::Value =
        serde_json::from_slice(&status.stdout).expect("status JSON");
    assert!(status_json["data"].is_null());

    let search = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "--index",
            index.to_str().expect("index path"),
            "message",
            "search-local",
            "--account",
            "personal",
            "--mailbox",
            "INBOX",
        ])
        .output()
        .expect("local search");
    assert!(search.status.success());
    let search_json: serde_json::Value =
        serde_json::from_slice(&search.stdout).expect("search JSON");
    assert_eq!(search_json["data"]["returned"], 0);
    assert_eq!(search_json["data"]["untrusted"], true);

    let thread = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "--config",
            config.to_str().expect("config path"),
            "--index",
            index.to_str().expect("index path"),
            "message",
            "thread",
            "--account",
            "personal",
            "--mailbox",
            "INBOX",
            "--uid",
            "1",
        ])
        .output()
        .expect("thread query");
    assert!(thread.status.success());
    let thread_json: serde_json::Value =
        serde_json::from_slice(&thread.stdout).expect("thread JSON");
    assert!(thread_json["data"].is_null());
}

#[test]
fn relative_config_and_index_paths_are_supported() {
    let directory = tempfile::tempdir().expect("temp dir");
    write_file_backend_config(&directory.path().join("accounts.toml"));
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .current_dir(directory.path())
        .args([
            "--config",
            "accounts.toml",
            "--index",
            "index.sqlite3",
            "account",
            "add",
            "personal",
            "agent@163.com",
        ])
        .output()
        .expect("relative account add");

    assert!(output.status.success());
    assert!(directory.path().join("accounts.toml").is_file());
    assert!(directory.path().join("index.sqlite3").is_file());
}

#[test]
#[allow(clippy::too_many_lines)]
fn send_plan_is_local_and_approval_rejects_piped_input() {
    let directory = tempfile::tempdir().expect("temp dir");
    let config = directory.path().join("accounts.toml");
    write_file_backend_config(&config);
    let index = directory.path().join("index.sqlite3");
    let outbox = directory.path().join("outbox.sqlite3");
    let request = directory.path().join("send.json");
    std::fs::write(
        &request,
        r#"{
            "account_id":"personal",
            "to":[{"name":null,"email":"agent@163.com"}],
            "cc":[],
            "bcc":[],
            "subject":"CLI governed send",
            "text":"local planning only",
            "html":null
        }"#,
    )
    .expect("request");
    let common = [
        "--config",
        config.to_str().expect("config"),
        "--index",
        index.to_str().expect("index"),
        "--outbox",
        outbox.to_str().expect("outbox"),
    ];
    Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["account", "add", "personal", "agent@163.com"])
        .assert()
        .success();

    // Verify default policy is read-only for remote writes (FR-014)
    let default_policy = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["policy", "show", "personal"])
        .output()
        .expect("policy show");
    assert!(default_policy.status.success());
    let policy_json: serde_json::Value =
        serde_json::from_slice(&default_policy.stdout).expect("policy JSON");
    assert_eq!(policy_json["data"]["allow_remote_write"], false);

    // Unconfigured/read-only policy rejects send planning
    let rejected_plan = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args([
            "send",
            "plan",
            "--input",
            request.to_str().expect("request"),
        ])
        .output()
        .expect("plan rejected");
    assert_eq!(rejected_plan.status.code(), Some(1));
    let rej_json: serde_json::Value =
        serde_json::from_slice(&rejected_plan.stdout).expect("rej JSON");
    assert_eq!(rej_json["error"]["code"], "unsupported_capability");

    // Widening policy requires a human terminal; the operator edits the
    // private configuration directly in this non-interactive test.
    let mut document = std::fs::read_to_string(&config)
        .expect("config")
        .replace("policies = []\n", "");
    document.push_str("\n[[policies]]\naccount_id = \"personal\"\nallow_remote_write = true\n");
    std::fs::write(&config, document).expect("write policy");

    let planned = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args([
            "send",
            "plan",
            "--input",
            request.to_str().expect("request"),
        ])
        .output()
        .expect("plan");
    assert!(planned.status.success());
    let planned: serde_json::Value = serde_json::from_slice(&planned.stdout).expect("plan JSON");
    let plan_id = planned["data"]["id"].as_str().expect("plan id");
    assert_eq!(planned["data"]["status"], "planned");

    let approval = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["send", "approve", plan_id])
        .write_stdin(plan_id)
        .output()
        .expect("approve");
    assert_eq!(approval.status.code(), Some(2));
    let approval: serde_json::Value =
        serde_json::from_slice(&approval.stdout).expect("approval JSON");
    assert_eq!(approval["error"]["code"], "invalid_input");

    let status = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["send", "show", plan_id])
        .output()
        .expect("show");
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).expect("status JSON");
    assert_eq!(status["data"]["status"], "planned");

    let apply = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["send", "apply", plan_id])
        .output()
        .expect("apply");
    assert_eq!(apply.status.code(), Some(1));
    let apply: serde_json::Value = serde_json::from_slice(&apply.stdout).expect("apply JSON");
    assert_eq!(apply["error"]["code"], "send_plan_state");

    let reconcile = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["send", "reconcile", plan_id, "--assertion", "manual test"])
        .output()
        .expect("reconcile");
    assert_eq!(reconcile.status.code(), Some(1));
    let reconcile: serde_json::Value =
        serde_json::from_slice(&reconcile.stdout).expect("reconcile JSON");
    assert_eq!(reconcile["error"]["code"], "send_plan_state");
}

#[test]
fn attachment_import_is_local_and_returns_a_bounded_summary() {
    let directory = tempfile::tempdir().expect("temp dir");
    let file = directory.path().join("note.txt");
    std::fs::write(&file, "hello from a file").expect("attachment");
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args([
            "attachment",
            "import",
            file.to_str().expect("file"),
            "--mime-type",
            "text/plain",
        ])
        .output()
        .expect("import");
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("import JSON");
    assert_eq!(json["data"]["attachment"]["filename"], "note.txt");
    assert_eq!(json["data"]["summary"]["size"], 17);
    assert_eq!(json["data"]["summary"]["text_preview"], "hello from a file");
    assert_eq!(json["data"]["untrusted"], true);
}

#[test]
fn schema_command_matches_stable_contract_golden() {
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(["schema"])
        .output()
        .expect("schema");
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("schema JSON");
    assert_eq!(json["contract_version"], "2026-09-04.1");
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["name"], "kirje");
    assert_eq!(json["data"]["version"], env!("CARGO_PKG_VERSION"));

    let commands = json["data"]["commands"].as_array().expect("commands array");
    let names: Vec<&str> = commands
        .iter()
        .map(|cmd| cmd["name"].as_str().expect("name"))
        .collect();

    assert!(names.contains(&"schema"));
    assert!(names.contains(&"doctor"));
    assert!(names.contains(&"account discover <email>"));
    assert!(names.contains(&"provider list|show <id-or-domain>"));
    assert!(names.contains(&"account add|list|status|check"));
    assert!(names.contains(&"secret set|delete <account-id>"));
    assert!(names.contains(&"secret migrate --to <keychain|file>"));
    assert!(names.contains(&"mailbox list"));
    assert!(names.contains(&"message search|read"));
    assert!(names.contains(&"message search-local"));
    assert!(names.contains(&"sync run|status"));
    assert!(names.contains(&"attachment import|read"));
    assert!(names.contains(&"send plan|from-draft|show|list"));
    assert!(names.contains(&"send approve <plan-id>"));
    assert!(names.contains(&"send apply <plan-id>"));
    assert!(names.contains(&"send reconcile <plan-id> --assertion <text>"));
    assert!(names.contains(&"draft create|show|list|update|discard"));
    assert!(names.contains(&"operation plan|show|list|audit"));
    assert!(names.contains(&"operation approve|apply"));
    assert!(names.contains(&"send request-approval <plan-id>"));
    assert!(names.contains(&"operation request-approval <operation-id>"));
    assert!(names.contains(&"policy show|set|enable <account>"));
    assert!(names.contains(&"mcp serve"));

    let exit_codes = json["data"]["stable_exit_codes"]
        .as_array()
        .expect("exit codes");
    let codes: Vec<i64> = exit_codes
        .iter()
        .map(|ec| ec["code"].as_i64().expect("code"))
        .collect();
    assert_eq!(codes, vec![0, 1, 2]);
}

fn policy_fixture() -> (tempfile::TempDir, Vec<String>) {
    fixture_with_account("personal", true)
}

/// A fixture with no `credential_backend` setting, so the keychain is the
/// default backend. Tests using it must only assert backend status and must
/// never read or write a credential.
fn keychain_default_fixture() -> (tempfile::TempDir, Vec<String>) {
    fixture_with_account("personal", false)
}

/// A keychain-default fixture whose only account id cannot collide with a
/// real account, for the ignored end-to-end migration into the real OS
/// credential store.
fn isolated_credential_fixture() -> (tempfile::TempDir, Vec<String>) {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    fixture_with_account(&format!("kirje-test-{}-{nanos}", std::process::id()), false)
}

fn fixture_with_account(account_id: &str, file_backend: bool) -> (tempfile::TempDir, Vec<String>) {
    let directory = tempfile::tempdir().expect("temp dir");
    if file_backend {
        write_file_backend_config(&directory.path().join("accounts.toml"));
    }
    let common = vec![
        "--config".to_owned(),
        directory
            .path()
            .join("accounts.toml")
            .to_str()
            .expect("config")
            .to_owned(),
        "--index".to_owned(),
        directory
            .path()
            .join("index.sqlite3")
            .to_str()
            .expect("index")
            .to_owned(),
        "--outbox".to_owned(),
        directory
            .path()
            .join("outbox.sqlite3")
            .to_str()
            .expect("outbox")
            .to_owned(),
    ];
    Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["account", "add", account_id, "agent@163.com"])
        .assert()
        .success();
    (directory, common)
}

fn policy_show(common: &[String]) -> serde_json::Value {
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["policy", "show", "personal"])
        .output()
        .expect("policy show");
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).expect("policy JSON")
}

#[test]
fn widening_policy_requires_a_human_terminal() {
    let (directory, common) = policy_fixture();

    let enable = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["policy", "enable", "personal"])
        .write_stdin("personal\n")
        .output()
        .expect("policy enable");
    assert_eq!(enable.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&enable.stdout).expect("JSON");
    assert_eq!(json["error"]["code"], "human_presence_required");
    assert_eq!(json["error"]["retryable"], false);

    let policy = directory.path().join("policy.json");
    std::fs::write(
        &policy,
        r#"{"account_id":"personal","allow_remote_write":true}"#,
    )
    .expect("policy input");
    let set = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["policy", "set", "personal", "--input"])
        .arg(&policy)
        .output()
        .expect("policy set");
    assert_eq!(set.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&set.stdout).expect("JSON");
    assert_eq!(json["error"]["code"], "human_presence_required");

    assert_eq!(policy_show(&common)["data"]["allow_remote_write"], false);
}

#[test]
fn tightening_policy_needs_no_terminal() {
    let (directory, common) = policy_fixture();
    let config = directory.path().join("accounts.toml");
    let mut document = std::fs::read_to_string(&config)
        .expect("config")
        .replace("policies = []\n", "");
    document.push_str(
        "\n[[policies]]\naccount_id = \"personal\"\nallow_remote_write = true\nallowed_operations = [\"set_read\", \"delete\"]\n",
    );
    std::fs::write(&config, document).expect("write policy");

    let policy = directory.path().join("policy.json");
    std::fs::write(
        &policy,
        r#"{"account_id":"personal","allow_remote_write":true,"allowed_operations":["set_read"],"max_recipients_per_send":5}"#,
    )
    .expect("policy input");
    let narrowed = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["policy", "set", "personal", "--input"])
        .arg(&policy)
        .output()
        .expect("policy set");
    assert!(narrowed.status.success(), "{narrowed:?}");
    let shown = policy_show(&common);
    assert_eq!(
        shown["data"]["allowed_operations"],
        serde_json::json!(["set_read"])
    );

    std::fs::write(
        &policy,
        r#"{"account_id":"personal","allow_remote_write":false}"#,
    )
    .expect("policy input");
    let disabled = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["policy", "set", "personal", "--input"])
        .arg(&policy)
        .output()
        .expect("policy set");
    assert!(disabled.status.success());
    assert_eq!(policy_show(&common)["data"]["allow_remote_write"], false);
}

fn doctor(common: &[String]) -> serde_json::Value {
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(common)
        .args(["doctor"])
        .output()
        .expect("doctor");
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).expect("doctor JSON")
}

#[test]
fn doctor_reports_the_default_keychain_backend() {
    // Status only: doctor reads one fixed, nonexistent probe entry and never
    // writes. Without a usable OS store
    // (for example Linux CI without Secret Service) doctor reports the
    // backend as unavailable instead of failing.
    let (_directory, common) = keychain_default_fixture();
    let report = doctor(&common);
    assert_eq!(report["data"]["credential_backend"], "keychain");
    assert_eq!(report["data"]["credential_backend_source"], "default");
    assert_eq!(report["data"]["credential_store"], "os_native");
    assert!(report["data"]["credential_store_backend_available"].is_boolean());
    assert_eq!(report["data"]["credentials_file"]["exists"], false);
    assert_eq!(report["data"]["warnings"], serde_json::json!([]));
}

#[test]
fn doctor_reports_an_invalid_credentials_file_as_unavailable() {
    let (directory, common) = policy_fixture();
    let report = doctor(&common);
    assert_eq!(report["data"]["credentials_file_state"], "missing");

    std::fs::write(directory.path().join("credentials.toml"), "not = [valid").expect("write");
    let report = doctor(&common);
    assert_eq!(report["data"]["credential_backend"], "file");
    assert_eq!(report["data"]["credential_backend_source"], "configured");
    assert_eq!(report["data"]["credentials_file"]["exists"], true);
    assert_eq!(report["data"]["credentials_file_state"], "invalid");
    assert_eq!(report["data"]["credential_store_backend_available"], false);
    let warnings = report["data"]["warnings"].to_string();
    assert!(
        warnings.contains("not a valid credentials file"),
        "{warnings}"
    );

    std::fs::write(directory.path().join("credentials.toml"), "version = 1\n").expect("write");
    let report = doctor(&common);
    assert_eq!(report["data"]["credentials_file_state"], "accessible");
    assert_eq!(report["data"]["credential_store_backend_available"], true);
}

#[test]
fn legacy_credentials_file_is_kept_and_reported() {
    // No backend setting and an existing file: the file backend stays active.
    // Nothing here touches the OS credential store.
    let (directory, common) = keychain_default_fixture();
    std::fs::write(directory.path().join("credentials.toml"), "version = 1\n")
        .expect("legacy file");

    let report = doctor(&common);
    assert_eq!(report["data"]["credential_backend"], "file");
    assert_eq!(
        report["data"]["credential_backend_source"],
        "legacy_file_detected"
    );
    assert_eq!(report["data"]["credential_store"], "private_file");
    let warnings = report["data"]["warnings"].to_string();
    assert!(
        warnings.contains("kirje secret migrate --to keychain"),
        "{warnings}"
    );
}

/// End-to-end migration into the real OS credential store.
///
/// Ignored by default: it writes to and deletes from the developer's real
/// keychain (under a unique throwaway account id) and fails where no OS store
/// exists, such as Linux CI without Secret Service. The migration logic,
/// including overwrite and deletion previews, is covered by the in-memory
/// keychain tests in `kirje-runtime`. Run it manually with:
///
/// `cargo test -p kirje-cli --test cli_contract -- --ignored legacy_credentials_file_migrates_into_the_real_keychain`
#[test]
#[ignore = "writes to the real OS credential store; run manually with --ignored"]
fn legacy_credentials_file_migrates_into_the_real_keychain() {
    let (directory, common) = isolated_credential_fixture();
    let credentials = directory.path().join("credentials.toml");
    std::fs::write(&credentials, "version = 1\n").expect("legacy file");

    let migrated = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["secret", "migrate", "--to", "keychain"])
        .output()
        .expect("migrate");
    assert!(migrated.status.success(), "{migrated:?}");
    let migrated: serde_json::Value = serde_json::from_slice(&migrated.stdout).expect("JSON");
    assert_eq!(migrated["data"]["from"], "file");
    assert_eq!(migrated["data"]["to"], "keychain");
    assert_eq!(migrated["data"]["credentials_file_removed"], true);
    assert_eq!(
        migrated["data"]["preflight"]["confirmation_required"],
        false
    );
    assert!(!credentials.exists());

    let report = doctor(&common);
    assert_eq!(report["data"]["credential_backend"], "keychain");
    assert_eq!(report["data"]["credential_backend_source"], "configured");
}

#[test]
fn migrating_to_plaintext_file_requires_a_human_terminal() {
    // Refused at the terminal check, before any credential is read.
    let (directory, common) = keychain_default_fixture();
    let output = Command::cargo_bin("kirje")
        .expect("kirje binary")
        .args(&common)
        .args(["secret", "migrate", "--to", "file"])
        .write_stdin("file\n")
        .output()
        .expect("migrate");
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(json["error"]["code"], "human_presence_required");
    assert!(!directory.path().join("credentials.toml").exists());
    assert_eq!(
        doctor(&common)["data"]["credential_backend_source"],
        "default"
    );
}
