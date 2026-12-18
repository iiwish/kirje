use kirje_core::{
    AccountPolicy, MailAddress, MailError, MailErrorCode, MailOperationKind, SendAttachment,
    SendRequest, SentFilingPolicy,
};

fn read_only() -> AccountPolicy {
    AccountPolicy::default_read_only("work")
}

fn governed() -> AccountPolicy {
    AccountPolicy::default_governed("work")
}

#[test]
fn enabling_remote_write_widens_the_policy() {
    assert!(governed().widens(&read_only()));
    assert!(!read_only().widens(&governed()));
    assert!(!governed().widens(&governed()));
    assert!(!read_only().widens(&read_only()));
}

#[test]
fn operation_set_changes_are_classified_by_effective_permissions() {
    let mut narrow = governed();
    narrow.allowed_operations = vec![MailOperationKind::SetRead];

    let mut wider = narrow.clone();
    wider.allowed_operations.push(MailOperationKind::Delete);
    assert!(wider.widens(&narrow), "adding an operation widens");
    assert!(!narrow.widens(&wider), "removing an operation narrows");

    // An empty operation list permits every operation.
    let mut unrestricted = narrow.clone();
    unrestricted.allowed_operations.clear();
    assert!(unrestricted.widens(&narrow));
    assert!(!narrow.widens(&unrestricted));
}

#[test]
fn allowlist_and_limit_changes_are_classified() {
    let mut base = governed();
    base.recipient_allowlist = vec!["@example.org".to_owned()];
    base.mailbox_allowlist = vec!["INBOX".to_owned()];

    let mut more_recipients = base.clone();
    more_recipients
        .recipient_allowlist
        .push("@example.net".to_owned());
    assert!(more_recipients.widens(&base));

    let mut any_recipient = base.clone();
    any_recipient.recipient_allowlist.clear();
    assert!(any_recipient.widens(&base));
    assert!(!base.widens(&any_recipient));

    let mut same_case_insensitive = base.clone();
    same_case_insensitive.recipient_allowlist = vec![" @EXAMPLE.org ".to_owned()];
    same_case_insensitive.mailbox_allowlist = vec!["inbox".to_owned()];
    assert!(!same_case_insensitive.widens(&base));

    let mut more_mailboxes = base.clone();
    more_mailboxes.mailbox_allowlist.push("Archive".to_owned());
    assert!(more_mailboxes.widens(&base));

    let mut higher_limit = base.clone();
    higher_limit.max_recipients_per_send = Some(51);
    assert!(higher_limit.widens(&base));
    let mut lower_limit = base.clone();
    lower_limit.max_recipients_per_send = Some(5);
    assert!(!lower_limit.widens(&base));
    let mut no_limit = base.clone();
    no_limit.max_recipients_per_send = None;
    assert!(no_limit.widens(&base));

    let mut bigger_send = base.clone();
    bigger_send.max_send_bytes = Some(20 * 1024 * 1024);
    assert!(bigger_send.widens(&base));
    let mut unlimited_send = base.clone();
    unlimited_send.max_send_bytes = None;
    assert!(unlimited_send.widens(&base));
}

#[test]
fn disabled_remote_write_never_widens_regardless_of_other_fields() {
    let mut disabled = read_only();
    disabled.allowed_operations.clear();
    disabled.max_recipients_per_send = None;
    disabled.max_send_bytes = None;
    assert!(!disabled.widens(&governed()));
    assert!(!disabled.widens(&read_only()));
}

#[test]
fn human_presence_and_approval_surface_codes_are_stable_and_not_retryable() {
    for (code, name) in [
        (
            MailErrorCode::HumanPresenceRequired,
            "human_presence_required",
        ),
        (
            MailErrorCode::ApprovalSurfaceUnavailable,
            "approval_surface_unavailable",
        ),
        (
            MailErrorCode::OperationKindMismatch,
            "operation_kind_mismatch",
        ),
        (
            MailErrorCode::ApprovalReviewIncomplete,
            "approval_review_incomplete",
        ),
        (
            MailErrorCode::ClientConfigUnsupportedEntry,
            "client_config_unsupported_entry",
        ),
        (
            MailErrorCode::ClientConfigRecoveryRequired,
            "client_config_recovery_required",
        ),
    ] {
        assert_eq!(code.to_string(), name);
        assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{name}\""));
        assert!(!MailError::new(code, "bounded", true).retryable);
    }
}

#[test]
fn narrowing_a_domain_rule_to_one_mailbox_in_that_domain_is_not_widening() {
    let mut domain = governed();
    domain.recipient_allowlist = vec!["@example.org".to_owned()];

    for narrower in ["alice@example.org", " Alice@EXAMPLE.org ", "@example.org"] {
        let mut single = domain.clone();
        single.recipient_allowlist = vec![narrower.to_owned()];
        assert!(!single.widens(&domain), "{narrower} is inside @example.org");
    }

    let mut bare_domain = governed();
    bare_domain.recipient_allowlist = vec!["example.org".to_owned()];
    let mut single = bare_domain.clone();
    single.recipient_allowlist = vec!["bob@example.org".to_owned()];
    assert!(!single.widens(&bare_domain));

    for wider in [
        "alice@example.net",
        "alice@sub.example.org",
        "@sub.example.org",
    ] {
        let mut other = domain.clone();
        other.recipient_allowlist = vec![wider.to_owned()];
        assert!(other.widens(&domain), "{wider} is outside @example.org");
    }

    let mut exact = governed();
    exact.recipient_allowlist = vec!["alice@example.org".to_owned()];
    assert!(
        domain.widens(&exact),
        "a domain rule covers more than one mailbox"
    );
}

fn send_request(text: &str, attachment_base64: Option<&str>) -> SendRequest {
    SendRequest {
        account_id: "work".to_owned(),
        to: vec![MailAddress {
            name: None,
            email: "to@example.org".to_owned(),
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "s".to_owned(),
        text: Some(text.to_owned()),
        html: None,
        in_reply_to: Vec::new(),
        references: Vec::new(),
        attachments: attachment_base64
            .map(|content| SendAttachment {
                filename: "a.bin".to_owned(),
                mime_type: "application/octet-stream".to_owned(),
                content_base64: content.to_owned(),
            })
            .into_iter()
            .collect(),
        filing_policy: SentFilingPolicy::default(),
    }
}

#[test]
fn max_send_bytes_is_enforced_on_the_estimated_message_size() {
    let request = send_request(&"x".repeat(1_000), Some("aGVsbG8gd29ybGQ="));
    let estimate = request.estimated_message_bytes();
    assert!(
        estimate >= 1_000 + 16,
        "estimate counts body and encoded attachment"
    );

    let mut policy = governed();
    policy.max_send_bytes = Some(estimate);
    policy.check_send(&request).expect("exactly at the limit");

    policy.max_send_bytes = Some(estimate - 1);
    let error = policy.check_send(&request).unwrap_err();
    assert_eq!(error.code, MailErrorCode::ResourceLimit);
    assert!(!error.retryable);

    policy.max_send_bytes = None;
    policy.check_send(&request).expect("no limit");

    // Multi-byte text counts UTF-8 bytes, not characters.
    assert!(send_request("邮件", None).estimated_message_bytes() >= 6);
}

#[test]
fn default_send_limit_covers_the_largest_accepted_attachment_total() {
    let encoded_attachments = (kirje_core::MAX_TOTAL_ATTACHMENT_BYTES as u64).div_ceil(3) * 4;
    assert!(kirje_core::DEFAULT_MAX_SEND_BYTES > encoded_attachments + 1024 * 1024);
}
