use kirje_core::{AccountPolicy, MailError, MailErrorCode, MailOperationKind};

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
    ] {
        assert_eq!(code.to_string(), name);
        assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{name}\""));
        assert!(!MailError::new(code, "bounded", true).retryable);
    }
}
