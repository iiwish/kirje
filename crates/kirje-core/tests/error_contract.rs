use kirje_core::{MailError, MailErrorCode};

const SECURITY_ERROR_NAMES: &[&str] = &[
    "account_already_exists",
    "account_identity_conflict",
    "account_update_conflict",
    "config_store_identity_conflict",
    "config_migration_failed",
    "config_version_unsupported",
    "config_concurrent_update",
    "credential_legacy_quarantined",
    "credential_reentry_required",
    "credential_binding_invalid",
    "credential_cleanup_invalid",
    "secure_file_semantics_unsupported",
    "owner_authorization_required",
    "owner_trust_not_configured",
    "owner_recovery_required",
    "owner_key_inactive",
    "trust_epoch_stale",
    "trust_bundle_mismatch",
    "clock_rollback_detected",
    "authorization_required",
    "authorization_expired",
    "authorization_invalidated",
    "authorization_malformed",
    "authorization_signature_invalid",
    "authorization_replayed",
    "authorization_context_stale",
    "grant_already_used",
    "effect_already_claimed",
    "effect_already_invoked",
    "authority_projection_conflict",
    "unsupported_capability",
    "input_not_regular_file",
    "input_link_rejected",
    "input_document_incomplete",
    "input_nesting_limit",
    "mcp_frame_too_large",
    "mcp_request_id_invalid",
    "mcp_duplicate_request_id",
    "mcp_session_busy",
    "mcp_output_too_large",
    "remote_response_too_large",
    "remote_capability_incomplete",
];

#[test]
fn security_error_catalog_and_retryability_are_stable() {
    let codes = MailErrorCode::SECURITY_CONTRACT_CODES;
    assert_eq!(codes.len(), SECURITY_ERROR_NAMES.len());

    for (code, expected) in codes.iter().copied().zip(SECURITY_ERROR_NAMES) {
        assert_eq!(code.to_string(), *expected);
        assert_eq!(
            serde_json::to_string(&code).unwrap(),
            format!("\"{expected}\"")
        );
        assert!(!code.retryable_by_default());
        assert!(!MailError::stable(code, "bounded diagnostic").retryable);
        assert!(!MailError::new(code, "bounded diagnostic", true).retryable);
    }
}
