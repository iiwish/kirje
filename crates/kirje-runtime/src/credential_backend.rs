//! Credential backend selection, diagnostics, and migration.
//!
//! The OS credential store is the default backend. A private plaintext file is
//! an explicit, user-chosen backend. An installation that already has a
//! `credentials.toml` and no explicit setting keeps using that file until the
//! user migrates; Kirje never migrates silently. Exactly one backend is read
//! and written at a time, and it is resolved from the configuration on every
//! access so long-running processes follow a migration.
//!
//! Credential writes and migrations are serialized across processes through a
//! private lock file next to the configuration.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use kirje_core::{MailError, MailErrorCode};
use kirje_local_io::{PrivateLock, lock_private, open_parent};
use schemars::JsonSchema;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};

use crate::{
    AccountRepository as _, CredentialsDocument, FileSecretStore, KeyringSecretStore, SecretStore,
    TomlAccountRepository, secret_store_error,
};

const CREDENTIALS_FILE_NAME: &str = "credentials.toml";
const CREDENTIALS_LOCK_FILE_NAME: &str = ".kirje-credentials.lock";

/// Where account credentials are stored.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialBackend {
    /// The operating-system credential store (macOS Keychain, Windows
    /// Credential Manager, Secret Service).
    Keychain,
    /// A private plaintext `credentials.toml` file with mode `0600`.
    File,
}

impl CredentialBackend {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keychain => "keychain",
            Self::File => "file",
        }
    }
}

/// Why the active backend was selected.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialBackendSource {
    /// `credential_backend` is set in the account configuration.
    Configured,
    /// No setting, but an existing `credentials.toml` keeps the file backend.
    LegacyFileDetected,
    /// No setting and no credentials file: the OS credential store.
    Default,
}

/// Condition of the plaintext credentials file, read without exposing values.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialsFileState {
    /// No credentials file exists.
    Missing,
    /// The file exists but cannot be read or is not a valid credentials file.
    Invalid,
    /// The file exists and parses as a credentials file.
    Accessible,
}

/// Active backend diagnostics. Never contains credential values.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct CredentialBackendStatus {
    pub backend: CredentialBackend,
    pub source: CredentialBackendSource,
    pub credentials_file: String,
    pub credentials_file_exists: bool,
    pub credentials_file_state: CredentialsFileState,
}

/// Result of moving credentials between backends. Never contains values.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct CredentialMigrationReport {
    pub from: CredentialBackend,
    pub to: CredentialBackend,
    /// Whether credentials moved to a different backend.
    pub changed: bool,
    pub migrated_accounts: Vec<String>,
    /// Configured accounts that had no credential in the source backend.
    pub accounts_without_credential: Vec<String>,
    /// Accounts whose source copy could not be deleted after migration.
    pub source_cleanup_failed: Vec<String>,
    pub credentials_file_removed: bool,
    /// Accounts with no source credential whose stale copy in the target
    /// backend was deleted so the target matches the source exactly.
    #[serde(default)]
    pub target_copies_removed: Vec<String>,
    /// Accounts whose source credential changed after the migration was
    /// committed; the source copy was kept and the account needs `secret set`.
    #[serde(default)]
    pub source_changed_accounts: Vec<String>,
}

/// Held while credentials are written or migrated. Released when dropped.
#[derive(Debug)]
pub struct CredentialLock {
    _lock: PrivateLock,
}

/// Resolves and migrates the credential backend for one configuration path.
#[derive(Clone)]
pub struct CredentialBackendService {
    repository: TomlAccountRepository,
    file: FileSecretStore,
    credentials_path: PathBuf,
    keychain: Arc<dyn SecretStore>,
}

/// What a failed migration must undo in the target backend.
enum TargetUndo {
    /// Per-account writes in a store: the original value, or `None` when the
    /// account had no credential before the migration.
    Store(Vec<(String, Option<SecretString>)>),
    /// The whole credentials file: its previous document, or `None` when it
    /// did not exist.
    File(Option<CredentialsDocument>),
}

impl CredentialBackendService {
    /// Use the OS credential store as the keychain backend.
    #[must_use]
    pub fn local(config_path: PathBuf) -> Self {
        Self::new(config_path, Arc::new(KeyringSecretStore))
    }

    #[must_use]
    pub fn new(config_path: PathBuf, keychain: Arc<dyn SecretStore>) -> Self {
        let credentials_path = credentials_path_for(&config_path);
        Self {
            repository: TomlAccountRepository::new(config_path),
            file: FileSecretStore::new(credentials_path.clone()),
            credentials_path,
            keychain,
        }
    }

    /// Report the active backend without reading any credential value.
    ///
    /// # Errors
    ///
    /// Returns configuration read errors.
    pub fn status(&self) -> Result<CredentialBackendStatus, MailError> {
        let configured = self.repository.credential_backend()?;
        let credentials_file_exists = self.credentials_path.exists();
        let credentials_file_state = if credentials_file_exists {
            self.file.state()
        } else {
            CredentialsFileState::Missing
        };
        let (backend, source) = match configured {
            Some(backend) => (backend, CredentialBackendSource::Configured),
            None if credentials_file_exists => (
                CredentialBackend::File,
                CredentialBackendSource::LegacyFileDetected,
            ),
            None => (
                CredentialBackend::Keychain,
                CredentialBackendSource::Default,
            ),
        };
        Ok(CredentialBackendStatus {
            backend,
            source,
            credentials_file: self.credentials_path.display().to_string(),
            credentials_file_exists,
            credentials_file_state,
        })
    }

    /// The store that is active right now. Long-lived callers should use
    /// [`Self::shared_active_store`], which re-resolves on every access.
    ///
    /// # Errors
    ///
    /// Returns configuration read errors.
    pub fn active_store(&self) -> Result<Arc<dyn SecretStore>, MailError> {
        Ok(self.store(self.status()?.backend))
    }

    /// A store that resolves the active backend from the configuration on
    /// every access and serializes writes with migrations.
    #[must_use]
    pub fn shared_active_store(&self) -> Arc<dyn SecretStore> {
        Arc::new(ActiveSecretStore {
            service: self.clone(),
        })
    }

    /// Block until the cross-process credential lock is held.
    ///
    /// # Errors
    ///
    /// Returns a credential-store error when the lock file cannot be opened.
    pub fn lock(&self) -> Result<CredentialLock, MailError> {
        let lock_path = self.credentials_path.parent().map_or_else(
            || PathBuf::from(CREDENTIALS_LOCK_FILE_NAME),
            |parent| parent.join(CREDENTIALS_LOCK_FILE_NAME),
        );
        if let Some(parent) = lock_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|_| secret_store_error())?;
        }
        let parent = open_parent(&lock_path).map_err(|_| secret_store_error())?;
        let lock = lock_private(&parent).map_err(|_| secret_store_error())?;
        Ok(CredentialLock { _lock: lock })
    }

    fn store(&self, backend: CredentialBackend) -> Arc<dyn SecretStore> {
        match backend {
            CredentialBackend::Keychain => Arc::clone(&self.keychain),
            CredentialBackend::File => Arc::new(self.file.clone()),
        }
    }

    /// Make `to` hold exactly the source credentials, verify every account,
    /// persist the explicit setting, then delete the source copies.
    ///
    /// The whole migration holds the credential lock. Every target account's
    /// previous state is captured first; a failure before the setting is
    /// persisted undoes only this migration's writes and restores overwritten
    /// or deleted values. A plaintext target file is built and verified in a
    /// temporary file before it is atomically put in place.
    ///
    /// # Errors
    ///
    /// Returns configuration or credential-store errors. When the rollback
    /// itself fails, the error message names the affected accounts.
    pub fn migrate(&self, to: CredentialBackend) -> Result<CredentialMigrationReport, MailError> {
        let _lock = self.lock()?;
        let status = self.status()?;
        let from = status.backend;
        let configured_ids: BTreeSet<String> = self
            .repository
            .list()?
            .into_iter()
            .map(|account| account.id)
            .collect();

        if from == to {
            if status.source != CredentialBackendSource::Configured {
                self.repository.set_credential_backend(to)?;
            }
            let source = self.store(from);
            let mut without = Vec::new();
            for id in &configured_ids {
                if !source.contains(id)? {
                    without.push(id.clone());
                }
            }
            return Ok(CredentialMigrationReport {
                from,
                to,
                changed: false,
                migrated_accounts: Vec::new(),
                accounts_without_credential: without,
                source_cleanup_failed: Vec::new(),
                credentials_file_removed: false,
                target_copies_removed: Vec::new(),
                source_changed_accounts: Vec::new(),
            });
        }

        let source = self.store(from);
        let target = self.store(to);
        // One side is always the file; include every id it holds so stale
        // copies are moved or removed rather than left behind.
        let mut ids = configured_ids.clone();
        ids.extend(self.file.account_ids()?);

        let snapshot = read_snapshot(source.as_ref(), &ids)?;
        let without: Vec<String> = configured_ids
            .iter()
            .filter(|id| !snapshot.contains_key(*id))
            .cloned()
            .collect();

        let (undo, removed) = match to {
            CredentialBackend::File => self.write_file_target(&snapshot)?,
            CredentialBackend::Keychain => {
                let mut undo = Vec::new();
                let mut removed = Vec::new();
                if let Err(error) =
                    write_store_target(target.as_ref(), &ids, &snapshot, &mut undo, &mut removed)
                {
                    return Err(self.rollback(target.as_ref(), TargetUndo::Store(undo), error));
                }
                (TargetUndo::Store(undo), removed)
            }
        };

        let committed = self
            .verify_target(to, target.as_ref(), &ids, &snapshot)
            .and_then(|()| verify_source_unchanged(source.as_ref(), &ids, &snapshot))
            .and_then(|()| self.repository.set_credential_backend(to));
        if let Err(error) = committed {
            return Err(self.rollback(target.as_ref(), undo, error));
        }

        let mut cleanup_failed = Vec::new();
        let mut source_changed = Vec::new();
        for (id, value) in &snapshot {
            match read_optional(source.as_ref(), id) {
                Ok(Some(current)) if same(&current, value) => {
                    if source.delete(id).is_err() {
                        cleanup_failed.push(id.clone());
                    }
                }
                Ok(_) => source_changed.push(id.clone()),
                Err(_) => cleanup_failed.push(id.clone()),
            }
        }
        let credentials_file_removed =
            from == CredentialBackend::File && self.file.remove_if_empty().unwrap_or(false);

        Ok(CredentialMigrationReport {
            from,
            to,
            changed: true,
            migrated_accounts: snapshot.into_keys().collect(),
            accounts_without_credential: without,
            source_cleanup_failed: cleanup_failed,
            credentials_file_removed,
            target_copies_removed: removed,
            source_changed_accounts: source_changed,
        })
    }

    /// Replace the credentials file with exactly `snapshot`, verified in a
    /// temporary file before the atomic rename.
    fn write_file_target(
        &self,
        snapshot: &BTreeMap<String, SecretString>,
    ) -> Result<(TargetUndo, Vec<String>), MailError> {
        let (original, identity) = self.file.read()?;
        let removed = original
            .credentials
            .keys()
            .filter(|id| !snapshot.contains_key(*id))
            .cloned()
            .collect();
        let document = CredentialsDocument {
            version: 1,
            credentials: snapshot
                .iter()
                .map(|(id, value)| (id.clone(), value.expose_secret().to_owned()))
                .collect(),
        };
        self.file.replace_verified(&document, identity)?;
        Ok((TargetUndo::File(identity.map(|_| original)), removed))
    }

    fn verify_target(
        &self,
        to: CredentialBackend,
        target: &dyn SecretStore,
        ids: &BTreeSet<String>,
        snapshot: &BTreeMap<String, SecretString>,
    ) -> Result<(), MailError> {
        let matches = match to {
            CredentialBackend::File => {
                let (document, identity) = self.file.read()?;
                identity.is_some()
                    && document.credentials.len() == snapshot.len()
                    && snapshot.iter().all(|(id, value)| {
                        document
                            .credentials
                            .get(id)
                            .is_some_and(|stored| stored == value.expose_secret())
                    })
            }
            CredentialBackend::Keychain => {
                let mut all = true;
                for id in ids {
                    let stored = read_optional(target, id)?;
                    all &= match (snapshot.get(id), stored) {
                        (Some(expected), Some(stored)) => same(expected, &stored),
                        (None, None) => true,
                        _ => false,
                    };
                }
                all
            }
        };
        if matches {
            Ok(())
        } else {
            Err(verification_error())
        }
    }

    /// Undo this migration's target changes and describe the outcome in the
    /// returned error. Never includes credential values.
    fn rollback(&self, target: &dyn SecretStore, undo: TargetUndo, error: MailError) -> MailError {
        let failed: Vec<String> = match undo {
            TargetUndo::Store(changes) => changes
                .into_iter()
                .rev()
                .filter_map(|(id, original)| {
                    let restored = match &original {
                        Some(value) => target.set(&id, value).and_then(|()| {
                            target.get(&id).and_then(|stored| {
                                if same(&stored, value) {
                                    Ok(())
                                } else {
                                    Err(verification_error())
                                }
                            })
                        }),
                        None => match target.delete(&id) {
                            Err(error) if error.code != MailErrorCode::SecretMissing => Err(error),
                            _ => Ok(()),
                        },
                    };
                    restored.is_err().then_some(id)
                })
                .collect(),
            TargetUndo::File(original) => match self.file.restore(original.as_ref()) {
                Ok(()) => Vec::new(),
                Err(_) => vec![CREDENTIALS_FILE_NAME.to_owned()],
            },
        };
        if failed.is_empty() {
            return error;
        }
        let mut failed = failed;
        failed.sort();
        MailError::new(
            error.code,
            format!(
                "{}; rollback could not restore the target credential for: {}",
                error.message,
                failed.join(", ")
            ),
            false,
        )
    }
}

/// A [`SecretStore`] that resolves the active backend from the configuration
/// on every call, so a long-running process follows `kirje secret migrate`.
/// Writes hold the cross-process credential lock.
struct ActiveSecretStore {
    service: CredentialBackendService,
}

impl SecretStore for ActiveSecretStore {
    fn set(&self, account_id: &str, secret: &SecretString) -> Result<(), MailError> {
        let _lock = self.service.lock()?;
        self.service.active_store()?.set(account_id, secret)
    }

    fn get(&self, account_id: &str) -> Result<SecretString, MailError> {
        self.service.active_store()?.get(account_id)
    }

    fn contains(&self, account_id: &str) -> Result<bool, MailError> {
        self.service.active_store()?.contains(account_id)
    }

    fn delete(&self, account_id: &str) -> Result<(), MailError> {
        let _lock = self.service.lock()?;
        self.service.active_store()?.delete(account_id)
    }
}

/// Read every source credential once. Nothing has been changed yet, so any
/// store error aborts the migration directly.
fn read_snapshot(
    source: &dyn SecretStore,
    ids: &BTreeSet<String>,
) -> Result<BTreeMap<String, SecretString>, MailError> {
    let mut snapshot = BTreeMap::new();
    for id in ids {
        if let Some(value) = read_optional(source, id)? {
            snapshot.insert(id.clone(), value);
        }
    }
    Ok(snapshot)
}

/// Make a per-account store hold exactly `snapshot` for `ids`, recording only
/// the changes that actually happened so a rollback never touches anything
/// else.
fn write_store_target(
    target: &dyn SecretStore,
    ids: &BTreeSet<String>,
    snapshot: &BTreeMap<String, SecretString>,
    undo: &mut Vec<(String, Option<SecretString>)>,
    removed: &mut Vec<String>,
) -> Result<(), MailError> {
    for id in ids {
        let original = read_optional(target, id)?;
        match (snapshot.get(id), original) {
            (Some(value), original) => {
                if original
                    .as_ref()
                    .is_some_and(|original| same(original, value))
                {
                    continue;
                }
                target.set(id, value)?;
                undo.push((id.clone(), original));
                let stored = target.get(id)?;
                if !same(&stored, value) {
                    return Err(verification_error());
                }
            }
            (None, Some(original)) => {
                match target.delete(id) {
                    Ok(()) => {}
                    Err(error) if error.code == MailErrorCode::SecretMissing => continue,
                    Err(error) => return Err(error),
                }
                undo.push((id.clone(), Some(original)));
                removed.push(id.clone());
            }
            (None, None) => {}
        }
    }
    Ok(())
}

fn verify_source_unchanged(
    source: &dyn SecretStore,
    ids: &BTreeSet<String>,
    snapshot: &BTreeMap<String, SecretString>,
) -> Result<(), MailError> {
    for id in ids {
        let unchanged = match (snapshot.get(id), read_optional(source, id)?) {
            (Some(expected), Some(current)) => same(expected, &current),
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            return Err(MailError::new(
                MailErrorCode::SecretStoreUnavailable,
                "source credentials changed during migration; nothing was changed, retry the migration",
                false,
            ));
        }
    }
    Ok(())
}

fn read_optional(store: &dyn SecretStore, id: &str) -> Result<Option<SecretString>, MailError> {
    match store.get(id) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.code == MailErrorCode::SecretMissing => Ok(None),
        Err(error) => Err(error),
    }
}

fn same(left: &SecretString, right: &SecretString) -> bool {
    left.expose_secret() == right.expose_secret()
}

fn verification_error() -> MailError {
    MailError::new(
        MailErrorCode::SecretStoreUnavailable,
        "credential verification failed after migration; nothing was changed",
        false,
    )
}

/// The plaintext credentials file that belongs to a configuration path.
#[must_use]
pub fn credentials_path_for(config_path: &Path) -> PathBuf {
    config_path.parent().map_or_else(
        || PathBuf::from(CREDENTIALS_FILE_NAME),
        |parent| parent.join(CREDENTIALS_FILE_NAME),
    )
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, sync::Mutex};

    use kirje_core::{CredentialKind, Endpoint, MailAccountConfig, Protocol, TransportSecurity};
    use secrecy::SecretString;

    use super::*;

    type SetHook = Box<dyn Fn(&str) + Send + Sync>;

    #[derive(Default)]
    struct MemoryKeychain {
        values: Mutex<BTreeMap<String, String>>,
        fail_set: bool,
        /// Account ids whose `set` always fails.
        fail_set_ids: BTreeSet<String>,
        /// 1-based `set` call numbers that fail.
        fail_set_calls: BTreeSet<usize>,
        set_calls: Mutex<usize>,
        /// Account ids whose `get` fails with a store error.
        fail_get_ids: BTreeSet<String>,
        /// 1-based `get` call numbers that fail with a store error.
        fail_get_calls: BTreeSet<usize>,
        get_calls: Mutex<usize>,
        /// Runs after every successful `set`, simulating another writer.
        on_set: Option<SetHook>,
    }

    fn store_error() -> MailError {
        MailError::new(MailErrorCode::SecretStoreUnavailable, "locked", false)
    }

    impl SecretStore for MemoryKeychain {
        fn set(&self, account_id: &str, secret: &SecretString) -> Result<(), MailError> {
            let call = {
                let mut calls = self.set_calls.lock().expect("lock");
                *calls += 1;
                *calls
            };
            if self.fail_set
                || self.fail_set_ids.contains(account_id)
                || self.fail_set_calls.contains(&call)
            {
                return Err(store_error());
            }
            self.values
                .lock()
                .expect("lock")
                .insert(account_id.to_owned(), secret.expose_secret().to_owned());
            if let Some(hook) = &self.on_set {
                hook(account_id);
            }
            Ok(())
        }

        fn get(&self, account_id: &str) -> Result<SecretString, MailError> {
            let call = {
                let mut calls = self.get_calls.lock().expect("lock");
                *calls += 1;
                *calls
            };
            if self.fail_get_ids.contains(account_id) || self.fail_get_calls.contains(&call) {
                return Err(store_error());
            }
            self.values
                .lock()
                .expect("lock")
                .get(account_id)
                .cloned()
                .map(SecretString::from)
                .ok_or_else(|| MailError::new(MailErrorCode::SecretMissing, "missing", false))
        }

        fn contains(&self, account_id: &str) -> Result<bool, MailError> {
            Ok(self.values.lock().expect("lock").contains_key(account_id))
        }

        fn delete(&self, account_id: &str) -> Result<(), MailError> {
            self.values
                .lock()
                .expect("lock")
                .remove(account_id)
                .map(|_| ())
                .ok_or_else(|| MailError::new(MailErrorCode::SecretMissing, "missing", false))
        }
    }

    fn account(id: &str) -> MailAccountConfig {
        MailAccountConfig {
            id: id.to_owned(),
            email: format!("{id}@163.com"),
            username: format!("{id}@163.com"),
            incoming: Endpoint {
                protocol: Protocol::Imap,
                host: "imap.163.com".to_owned(),
                port: 993,
                security: TransportSecurity::ImplicitTls,
            },
            outgoing: None,
            credential_kind: CredentialKind::AppPassword,
        }
    }

    struct Fixture {
        directory: tempfile::TempDir,
        keychain: Arc<MemoryKeychain>,
        service: CredentialBackendService,
    }

    fn fixture_with(keychain: MemoryKeychain) -> Fixture {
        let directory = tempfile::tempdir().expect("temp dir");
        let config = directory.path().join("accounts.toml");
        let repository = TomlAccountRepository::new(config.clone());
        repository.create(account("work")).expect("work");
        repository.create(account("home")).expect("home");
        let keychain = Arc::new(keychain);
        let service = CredentialBackendService::new(config, keychain.clone());
        Fixture {
            directory,
            keychain,
            service,
        }
    }

    fn fixture() -> Fixture {
        fixture_with(MemoryKeychain::default())
    }

    fn credentials_file(fixture: &Fixture) -> PathBuf {
        fixture.directory.path().join("credentials.toml")
    }

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[test]
    fn new_installations_default_to_the_os_credential_store() {
        let fixture = fixture();
        let status = fixture.service.status().expect("status");
        assert_eq!(status.backend, CredentialBackend::Keychain);
        assert_eq!(status.source, CredentialBackendSource::Default);

        fixture
            .service
            .active_store()
            .expect("store")
            .set("work", &secret("app-password"))
            .expect("set");
        assert!(fixture.keychain.contains("work").expect("contains"));
        assert!(
            !credentials_file(&fixture).exists(),
            "keychain writes must not create a plaintext file"
        );
    }

    #[test]
    fn existing_credentials_file_keeps_the_file_backend_without_migration() {
        let fixture = fixture();
        FileSecretStore::new(credentials_file(&fixture))
            .set("work", &secret("legacy"))
            .expect("legacy file");

        let status = fixture.service.status().expect("status");
        assert_eq!(status.backend, CredentialBackend::File);
        assert_eq!(status.source, CredentialBackendSource::LegacyFileDetected);
        assert!(status.credentials_file_exists);

        let store = fixture.service.active_store().expect("store");
        assert_eq!(store.get("work").expect("get").expose_secret(), "legacy");
        store.set("home", &secret("second")).expect("set");
        assert!(
            fixture.keychain.values.lock().expect("lock").is_empty(),
            "file backend must not also write the keychain"
        );
    }

    #[test]
    fn explicit_setting_wins_over_a_present_file() {
        let fixture = fixture();
        FileSecretStore::new(credentials_file(&fixture))
            .set("work", &secret("legacy"))
            .expect("legacy file");
        TomlAccountRepository::new(fixture.directory.path().join("accounts.toml"))
            .set_credential_backend(CredentialBackend::Keychain)
            .expect("configure");
        let status = fixture.service.status().expect("status");
        assert_eq!(status.backend, CredentialBackend::Keychain);
        assert_eq!(status.source, CredentialBackendSource::Configured);
    }

    #[test]
    fn migrating_file_to_keychain_moves_values_and_removes_the_file() {
        let fixture = fixture();
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("work", &secret("work-secret")).expect("work");
        file.set("orphan", &secret("orphan-secret"))
            .expect("orphan");

        let report = fixture
            .service
            .migrate(CredentialBackend::Keychain)
            .expect("migrate");
        assert!(report.changed);
        assert_eq!(report.from, CredentialBackend::File);
        assert_eq!(report.to, CredentialBackend::Keychain);
        assert_eq!(report.migrated_accounts, vec!["orphan", "work"]);
        assert_eq!(report.accounts_without_credential, vec!["home"]);
        assert!(report.source_cleanup_failed.is_empty());
        assert!(report.credentials_file_removed);
        assert!(!credentials_file(&fixture).exists());

        let serialized = serde_json::to_string(&report).expect("json");
        assert!(!serialized.contains("work-secret"));
        assert!(!serialized.contains("orphan-secret"));

        assert_eq!(
            fixture.keychain.get("work").expect("get").expose_secret(),
            "work-secret"
        );
        let status = fixture.service.status().expect("status");
        assert_eq!(status.backend, CredentialBackend::Keychain);
        assert_eq!(status.source, CredentialBackendSource::Configured);
    }

    #[test]
    fn migrating_keychain_to_file_moves_values_and_clears_the_keychain() {
        let fixture = fixture();
        fixture
            .keychain
            .set("work", &secret("work-secret"))
            .expect("set");

        let report = fixture
            .service
            .migrate(CredentialBackend::File)
            .expect("migrate");
        assert!(report.changed);
        assert_eq!(report.migrated_accounts, vec!["work"]);
        assert_eq!(report.accounts_without_credential, vec!["home"]);
        assert!(!fixture.keychain.contains("work").expect("contains"));
        assert_eq!(
            FileSecretStore::new(credentials_file(&fixture))
                .get("work")
                .expect("file")
                .expose_secret(),
            "work-secret"
        );
        assert_eq!(
            fixture.service.status().expect("status").backend,
            CredentialBackend::File
        );
    }

    #[test]
    fn failed_migration_changes_nothing() {
        let fixture = fixture_with(MemoryKeychain {
            fail_set: true,
            ..MemoryKeychain::default()
        });
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("work", &secret("work-secret")).expect("work");

        let error = fixture
            .service
            .migrate(CredentialBackend::Keychain)
            .unwrap_err();
        assert_eq!(error.code, MailErrorCode::SecretStoreUnavailable);
        assert_eq!(
            file.get("work").expect("kept").expose_secret(),
            "work-secret"
        );
        let status = fixture.service.status().expect("status");
        assert_eq!(status.backend, CredentialBackend::File);
        assert_eq!(status.source, CredentialBackendSource::LegacyFileDetected);
    }

    #[test]
    fn migrating_to_the_active_backend_pins_the_setting_without_moving_values() {
        let fixture = fixture();
        fixture
            .keychain
            .set("work", &secret("work-secret"))
            .expect("set");
        let report = fixture
            .service
            .migrate(CredentialBackend::Keychain)
            .expect("migrate");
        assert!(!report.changed);
        assert_eq!(report.accounts_without_credential, vec!["home"]);
        assert_eq!(
            fixture.service.status().expect("status").source,
            CredentialBackendSource::Configured
        );
        assert!(fixture.keychain.contains("work").expect("still there"));
    }

    fn keychain_value(fixture: &Fixture, id: &str) -> Option<String> {
        fixture
            .keychain
            .values
            .lock()
            .expect("lock")
            .get(id)
            .cloned()
    }

    fn seed_keychain(keychain: &MemoryKeychain, values: &[(&str, &str)]) {
        let mut map = keychain.values.lock().expect("lock");
        for (id, value) in values {
            map.insert((*id).to_owned(), (*value).to_owned());
        }
    }

    #[test]
    fn failed_migration_preserves_existing_target_credentials() {
        let keychain = MemoryKeychain {
            fail_set_ids: BTreeSet::from(["work".to_owned()]),
            ..MemoryKeychain::default()
        };
        seed_keychain(&keychain, &[("home", "home-old"), ("work", "work-old")]);
        let fixture = fixture_with(keychain);
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("home", &secret("home-new")).expect("home");
        file.set("work", &secret("work-new")).expect("work");

        let error = fixture
            .service
            .migrate(CredentialBackend::Keychain)
            .unwrap_err();
        assert_eq!(error.code, MailErrorCode::SecretStoreUnavailable);
        assert_eq!(
            keychain_value(&fixture, "home").as_deref(),
            Some("home-old")
        );
        assert_eq!(
            keychain_value(&fixture, "work").as_deref(),
            Some("work-old")
        );
        assert_eq!(file.get("home").expect("kept").expose_secret(), "home-new");
        assert_eq!(file.get("work").expect("kept").expose_secret(), "work-new");
    }

    #[test]
    fn failed_rollback_is_reported_without_values() {
        // set #1 writes home, set #2 (work) fails, set #3 (restore home) fails.
        let keychain = MemoryKeychain {
            fail_set_calls: BTreeSet::from([2, 3]),
            ..MemoryKeychain::default()
        };
        seed_keychain(&keychain, &[("home", "home-old")]);
        let fixture = fixture_with(keychain);
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("home", &secret("home-new")).expect("home");
        file.set("work", &secret("work-new")).expect("work");

        let error = fixture
            .service
            .migrate(CredentialBackend::Keychain)
            .unwrap_err();
        assert!(
            error.message.contains("rollback") && error.message.contains("home"),
            "rollback failure must name the account: {}",
            error.message
        );
        assert!(!error.message.contains("home-old"));
        assert!(!error.message.contains("home-new"));
        assert!(!error.message.contains("work-new"));
    }

    #[test]
    fn failed_migration_to_file_leaves_no_credentials_file() {
        let keychain = MemoryKeychain {
            fail_get_ids: BTreeSet::from(["work".to_owned()]),
            ..MemoryKeychain::default()
        };
        seed_keychain(
            &keychain,
            &[("home", "home-secret"), ("work", "work-secret")],
        );
        let fixture = fixture_with(keychain);

        fixture
            .service
            .migrate(CredentialBackend::File)
            .unwrap_err();
        assert!(
            !credentials_file(&fixture).exists(),
            "a failed migration must not leave a credentials file behind"
        );
        let status = fixture.service.status().expect("status");
        assert_eq!(status.backend, CredentialBackend::Keychain);
        assert_eq!(status.source, CredentialBackendSource::Default);
        assert_eq!(
            keychain_value(&fixture, "home").as_deref(),
            Some("home-secret")
        );
    }

    #[test]
    fn failure_after_the_file_is_placed_restores_the_previous_file_state() {
        // Gets 1-2 snapshot home and work; get 3 is the final source check.
        let keychain = MemoryKeychain {
            fail_get_calls: BTreeSet::from([3]),
            ..MemoryKeychain::default()
        };
        seed_keychain(
            &keychain,
            &[("home", "home-secret"), ("work", "work-secret")],
        );
        let fixture = fixture_with(keychain);
        fixture
            .service
            .migrate(CredentialBackend::File)
            .unwrap_err();
        assert!(!credentials_file(&fixture).exists());
        assert_eq!(
            fixture.service.status().expect("status").source,
            CredentialBackendSource::Default
        );

        // With an explicit keychain setting and a pre-existing file, the old
        // file content comes back byte-for-byte equivalent.
        let keychain = MemoryKeychain {
            fail_get_calls: BTreeSet::from([3]),
            ..MemoryKeychain::default()
        };
        seed_keychain(&keychain, &[("work", "work-secret")]);
        let fixture = fixture_with(keychain);
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("home", &secret("stale-home")).expect("home");
        TomlAccountRepository::new(fixture.directory.path().join("accounts.toml"))
            .set_credential_backend(CredentialBackend::Keychain)
            .expect("configure");
        fixture
            .service
            .migrate(CredentialBackend::File)
            .unwrap_err();
        assert_eq!(file.account_ids().expect("ids"), vec!["home"]);
        assert_eq!(
            file.get("home").expect("home").expose_secret(),
            "stale-home"
        );
        assert_eq!(
            fixture.service.status().expect("status").backend,
            CredentialBackend::Keychain
        );
        assert_eq!(
            keychain_value(&fixture, "work").as_deref(),
            Some("work-secret")
        );
    }

    #[test]
    fn migration_removes_stale_target_copies_of_deleted_accounts() {
        let keychain = MemoryKeychain::default();
        seed_keychain(&keychain, &[("home", "stale-home")]);
        let fixture = fixture_with(keychain);
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("work", &secret("work-secret")).expect("work");

        let report = fixture
            .service
            .migrate(CredentialBackend::Keychain)
            .expect("migrate");
        assert_eq!(report.migrated_accounts, vec!["work"]);
        assert_eq!(report.target_copies_removed, vec!["home"]);
        assert_eq!(keychain_value(&fixture, "home"), None);
        assert_eq!(
            keychain_value(&fixture, "work").as_deref(),
            Some("work-secret")
        );
    }

    #[test]
    fn migration_to_file_drops_stale_entries_from_an_existing_file() {
        let keychain = MemoryKeychain::default();
        seed_keychain(&keychain, &[("work", "work-secret")]);
        let fixture = fixture_with(keychain);
        let file = FileSecretStore::new(credentials_file(&fixture));
        file.set("home", &secret("stale-home")).expect("home");
        file.set("work", &secret("stale-work")).expect("work");
        TomlAccountRepository::new(fixture.directory.path().join("accounts.toml"))
            .set_credential_backend(CredentialBackend::Keychain)
            .expect("configure");

        let report = fixture
            .service
            .migrate(CredentialBackend::File)
            .expect("migrate");
        assert_eq!(report.migrated_accounts, vec!["work"]);
        assert_eq!(report.target_copies_removed, vec!["home"]);
        assert_eq!(file.account_ids().expect("ids"), vec!["work"]);
        assert_eq!(
            file.get("work").expect("work").expose_secret(),
            "work-secret"
        );
        assert_eq!(keychain_value(&fixture, "work"), None);
    }

    #[test]
    fn migration_aborts_when_the_source_changes_before_commit() {
        let directory = tempfile::tempdir().expect("temp dir");
        let credentials = directory.path().join("credentials.toml");
        let hook_file = FileSecretStore::new(credentials.clone());
        let keychain = MemoryKeychain {
            on_set: Some(Box::new(move |id| {
                if id == "work" {
                    hook_file
                        .set("work", &SecretString::from("changed".to_owned()))
                        .expect("concurrent writer");
                }
            })),
            ..MemoryKeychain::default()
        };
        let config = directory.path().join("accounts.toml");
        let repository = TomlAccountRepository::new(config.clone());
        repository.create(account("work")).expect("work");
        let keychain = Arc::new(keychain);
        let service = CredentialBackendService::new(config, keychain.clone());
        let file = FileSecretStore::new(credentials);
        file.set("work", &secret("original")).expect("work");

        service.migrate(CredentialBackend::Keychain).unwrap_err();
        assert_eq!(file.get("work").expect("kept").expose_secret(), "changed");
        assert!(keychain.values.lock().expect("lock").is_empty());
        assert_eq!(
            service.status().expect("status").backend,
            CredentialBackend::File
        );
    }

    #[test]
    fn secret_writes_wait_for_the_migration_lock() {
        let fixture = fixture();
        let store = fixture.service.shared_active_store();
        let guard = fixture.service.lock().expect("lock");
        let (sender, receiver) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            store.set("work", &secret("value")).expect("set");
            sender.send(()).expect("send");
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            receiver.try_recv().is_err(),
            "a credential write must wait while the lock is held"
        );
        drop(guard);
        writer.join().expect("writer");
        receiver.recv().expect("completed");
        assert_eq!(keychain_value(&fixture, "work").as_deref(), Some("value"));
    }

    #[test]
    fn shared_active_store_follows_a_backend_migration() {
        let fixture = fixture();
        let store = fixture.service.shared_active_store();
        store.set("work", &secret("work-secret")).expect("set");
        assert_eq!(
            keychain_value(&fixture, "work").as_deref(),
            Some("work-secret")
        );

        fixture
            .service
            .migrate(CredentialBackend::File)
            .expect("migrate");
        assert_eq!(
            store.get("work").expect("get").expose_secret(),
            "work-secret"
        );
        store.set("home", &secret("home-secret")).expect("set");
        assert_eq!(keychain_value(&fixture, "home"), None);
        assert_eq!(
            FileSecretStore::new(credentials_file(&fixture))
                .get("home")
                .expect("file")
                .expose_secret(),
            "home-secret"
        );
    }

    #[test]
    fn status_distinguishes_missing_invalid_and_accessible_credentials_files() {
        let fixture = fixture();
        assert_eq!(
            fixture
                .service
                .status()
                .expect("status")
                .credentials_file_state,
            CredentialsFileState::Missing
        );
        std::fs::write(credentials_file(&fixture), "not = [valid").expect("write");
        let status = fixture.service.status().expect("status");
        assert_eq!(status.credentials_file_state, CredentialsFileState::Invalid);
        assert_eq!(status.backend, CredentialBackend::File);
        std::fs::remove_file(credentials_file(&fixture)).expect("remove");
        FileSecretStore::new(credentials_file(&fixture))
            .set("work", &secret("value"))
            .expect("set");
        assert_eq!(
            fixture
                .service
                .status()
                .expect("status")
                .credentials_file_state,
            CredentialsFileState::Accessible
        );
    }
}
