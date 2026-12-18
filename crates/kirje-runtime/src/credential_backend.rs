//! Credential backend selection, diagnostics, and migration.
//!
//! The OS credential store is the default backend. A private plaintext file is
//! an explicit, user-chosen backend. An installation that already has a
//! `credentials.toml` and no explicit setting keeps using that file until the
//! user migrates; Kirje never migrates silently. Exactly one backend is read
//! and written at a time.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};

use kirje_core::{MailError, MailErrorCode};
use schemars::JsonSchema;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};

use crate::{
    AccountRepository as _, FileSecretStore, KeyringSecretStore, SecretStore, TomlAccountRepository,
};

const CREDENTIALS_FILE_NAME: &str = "credentials.toml";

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

/// Active backend diagnostics. Never contains credential values.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct CredentialBackendStatus {
    pub backend: CredentialBackend,
    pub source: CredentialBackendSource,
    pub credentials_file: String,
    pub credentials_file_exists: bool,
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
}

/// Resolves and migrates the credential backend for one configuration path.
pub struct CredentialBackendService {
    repository: TomlAccountRepository,
    file: FileSecretStore,
    credentials_path: PathBuf,
    keychain: Arc<dyn SecretStore>,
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

    /// Report the active backend without reading any credential.
    ///
    /// # Errors
    ///
    /// Returns configuration read errors.
    pub fn status(&self) -> Result<CredentialBackendStatus, MailError> {
        let configured = self.repository.credential_backend()?;
        let credentials_file_exists = self.credentials_path.exists();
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
        })
    }

    /// The single store that reads and writes credentials.
    ///
    /// # Errors
    ///
    /// Returns configuration read errors.
    pub fn active_store(&self) -> Result<Arc<dyn SecretStore>, MailError> {
        Ok(self.store(self.status()?.backend))
    }

    fn store(&self, backend: CredentialBackend) -> Arc<dyn SecretStore> {
        match backend {
            CredentialBackend::Keychain => Arc::clone(&self.keychain),
            CredentialBackend::File => Arc::new(self.file.clone()),
        }
    }

    /// Move every credential to `to`, persist the explicit setting, then
    /// delete the source copies. A failure before the setting is persisted
    /// removes the partial copies and leaves the source untouched.
    ///
    /// # Errors
    ///
    /// Returns configuration or credential-store errors.
    pub fn migrate(&self, to: CredentialBackend) -> Result<CredentialMigrationReport, MailError> {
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
            });
        }

        let source = self.store(from);
        let target = self.store(to);
        let mut ids = configured_ids.clone();
        if from == CredentialBackend::File {
            ids.extend(self.file.account_ids()?);
        }

        let mut copied: Vec<String> = Vec::new();
        let mut without = Vec::new();
        for id in &ids {
            let secret = match source.get(id) {
                Ok(secret) => secret,
                Err(error) if error.code == MailErrorCode::SecretMissing => {
                    if configured_ids.contains(id) {
                        without.push(id.clone());
                    }
                    continue;
                }
                Err(error) => {
                    rollback(target.as_ref(), &copied);
                    return Err(error);
                }
            };
            let verified = target.set(id, &secret).and_then(|()| target.get(id));
            match verified {
                Ok(stored) if stored.expose_secret() == secret.expose_secret() => {
                    copied.push(id.clone());
                }
                Ok(_) => {
                    copied.push(id.clone());
                    rollback(target.as_ref(), &copied);
                    return Err(MailError::new(
                        MailErrorCode::SecretStoreUnavailable,
                        "credential verification failed after migration; nothing was changed",
                        false,
                    ));
                }
                Err(error) => {
                    copied.push(id.clone());
                    rollback(target.as_ref(), &copied);
                    return Err(error);
                }
            }
        }

        if let Err(error) = self.repository.set_credential_backend(to) {
            rollback(target.as_ref(), &copied);
            return Err(error);
        }

        let mut cleanup_failed = Vec::new();
        for id in &copied {
            if source.delete(id).is_err() {
                cleanup_failed.push(id.clone());
            }
        }
        let credentials_file_removed =
            from == CredentialBackend::File && self.file.remove_if_empty()?;

        Ok(CredentialMigrationReport {
            from,
            to,
            changed: true,
            migrated_accounts: copied,
            accounts_without_credential: without,
            source_cleanup_failed: cleanup_failed,
            credentials_file_removed,
        })
    }
}

fn rollback(target: &dyn SecretStore, copied: &[String]) {
    for id in copied {
        let _ = target.delete(id);
    }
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

    #[derive(Default)]
    struct MemoryKeychain {
        values: Mutex<BTreeMap<String, String>>,
        fail_set: bool,
    }

    impl SecretStore for MemoryKeychain {
        fn set(&self, account_id: &str, secret: &SecretString) -> Result<(), MailError> {
            if self.fail_set {
                return Err(MailError::new(
                    MailErrorCode::SecretStoreUnavailable,
                    "locked",
                    false,
                ));
            }
            self.values
                .lock()
                .expect("lock")
                .insert(account_id.to_owned(), secret.expose_secret().to_owned());
            Ok(())
        }

        fn get(&self, account_id: &str) -> Result<SecretString, MailError> {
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
}
