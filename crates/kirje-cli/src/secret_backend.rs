//! `kirje secret migrate` and credential-backend diagnostics.

use kirje_core::MailError;
use kirje_runtime::{
    CredentialBackend, CredentialBackendSource, CredentialBackendStatus, CredentialsFileState,
};

use crate::terminal::{HumanTerminal, confirm_typed, require_human_presence};

/// Moving credentials into a plaintext file lowers protection, so the human
/// must confirm it at a terminal. Moving into the OS store needs no prompt.
///
/// # Errors
///
/// Returns `human_presence_required` outside a terminal, or `invalid_input`
/// when the confirmation does not match.
pub fn confirm_backend_migration(
    terminal: &dyn HumanTerminal,
    to: CredentialBackend,
) -> Result<(), MailError> {
    if to != CredentialBackend::File {
        return Ok(());
    }
    require_human_presence(terminal, "storing credentials in a plaintext file")?;
    terminal.show(
        "Credentials will be moved out of the OS credential store into a private plaintext file (mode 0600). Any process running as your user can read that file.",
    );
    confirm_typed(
        terminal,
        "Type 'file' to store credentials in a plaintext file: ",
        "file",
        "credential backend confirmation did not match 'file'",
    )
}

/// Human-readable warnings for `kirje doctor`.
#[must_use]
pub fn backend_warnings(status: &CredentialBackendStatus) -> Vec<String> {
    let mut warnings = Vec::new();
    if status.credentials_file_state == CredentialsFileState::Invalid {
        let effect = if status.backend == CredentialBackend::File {
            "credentials cannot be read until it is repaired"
        } else {
            "it is not used by the keychain backend"
        };
        warnings.push(format!(
            "the plaintext credentials file exists but is not a valid credentials file ({effect}); repair it from a backup or delete it and re-run `kirje secret set`"
        ));
    }
    if status.backend == CredentialBackend::File {
        let reason = match status.source {
            CredentialBackendSource::LegacyFileDetected => {
                "an existing credentials file was found and no backend is configured"
            }
            _ => "the file backend is configured",
        };
        warnings.push(format!(
            "credentials are stored in a plaintext file ({reason}); run `kirje secret migrate --to keychain` to move them into the OS credential store"
        ));
    } else if status.credentials_file_exists {
        warnings.push(
            "a plaintext credentials file exists but is not used by the keychain backend; review and delete it"
                .to_owned(),
        );
    }
    warnings
}

#[cfg(test)]
mod tests {
    use kirje_core::MailErrorCode;

    use super::*;
    use crate::terminal::fake::FakeTerminal;

    #[test]
    fn keychain_migration_needs_no_terminal() {
        let terminal = FakeTerminal::new(false, &[]);
        confirm_backend_migration(&terminal, CredentialBackend::Keychain).expect("allowed");
        assert!(terminal.prompts.borrow().is_empty());
    }

    #[test]
    fn file_migration_requires_terminal_and_typed_confirmation() {
        let terminal = FakeTerminal::new(false, &["file"]);
        let error = confirm_backend_migration(&terminal, CredentialBackend::File).unwrap_err();
        assert_eq!(error.code, MailErrorCode::HumanPresenceRequired);

        let terminal = FakeTerminal::new(true, &["yes"]);
        let error = confirm_backend_migration(&terminal, CredentialBackend::File).unwrap_err();
        assert_eq!(error.code, MailErrorCode::InvalidInput);

        let terminal = FakeTerminal::new(true, &["file"]);
        confirm_backend_migration(&terminal, CredentialBackend::File).expect("confirmed");
    }

    fn status(
        backend: CredentialBackend,
        source: CredentialBackendSource,
        exists: bool,
    ) -> CredentialBackendStatus {
        CredentialBackendStatus {
            backend,
            source,
            credentials_file: "/tmp/credentials.toml".to_owned(),
            credentials_file_exists: exists,
            credentials_file_state: if exists {
                CredentialsFileState::Accessible
            } else {
                CredentialsFileState::Missing
            },
        }
    }

    #[test]
    fn invalid_credentials_file_always_warns() {
        for backend in [CredentialBackend::File, CredentialBackend::Keychain] {
            let mut invalid = status(backend, CredentialBackendSource::Configured, true);
            invalid.credentials_file_state = CredentialsFileState::Invalid;
            let warnings = backend_warnings(&invalid);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.contains("not a valid credentials file")),
                "{warnings:?}"
            );
        }
    }

    #[test]
    fn file_backend_always_warns_with_a_remedy() {
        for source in [
            CredentialBackendSource::Configured,
            CredentialBackendSource::LegacyFileDetected,
        ] {
            let warnings = backend_warnings(&status(CredentialBackend::File, source, true));
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("kirje secret migrate --to keychain"));
        }
        assert!(
            backend_warnings(&status(
                CredentialBackend::Keychain,
                CredentialBackendSource::Default,
                false
            ))
            .is_empty()
        );
        assert_eq!(
            backend_warnings(&status(
                CredentialBackend::Keychain,
                CredentialBackendSource::Configured,
                true
            ))
            .len(),
            1
        );
    }
}
