use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    MailError, MailErrorCode, MailOperationKind, MailboxOperationRequest, SendRequest, digest_json,
};

/// Default `max_send_bytes`: the base64-encoded maximum attachment total
/// (`MAX_TOTAL_ATTACHMENT_BYTES`, about 10.7 MiB) plus room for bodies and
/// headers, so a default policy never rejects a request the input limits
/// accept.
pub const DEFAULT_MAX_SEND_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountPolicy {
    pub account_id: String,
    #[serde(default)]
    pub allow_remote_write: bool,
    #[serde(default)]
    pub allowed_operations: Vec<MailOperationKind>,
    #[serde(default)]
    pub recipient_allowlist: Vec<String>,
    #[serde(default)]
    pub mailbox_allowlist: Vec<String>,
    #[serde(default)]
    pub max_recipients_per_send: Option<u16>,
    #[serde(default)]
    pub max_send_bytes: Option<u64>,
}

impl AccountPolicy {
    /// Validate the policy fields before storage or activation.
    ///
    /// # Errors
    ///
    /// Returns [`MailErrorCode::InvalidInput`] if the account identifier is empty.
    pub fn validate(&self) -> Result<(), MailError> {
        if self.account_id.trim().is_empty() {
            return Err(MailError::invalid_input("account id cannot be empty"));
        }
        Ok(())
    }

    /// Return the safe default read-only policy for a newly created or unconfigured account.
    #[must_use]
    pub fn default_read_only(account_id: impl Into<String>) -> Self {
        Self {
            account_id: account_id.into(),
            allow_remote_write: false,
            allowed_operations: Vec::new(),
            recipient_allowlist: Vec::new(),
            mailbox_allowlist: Vec::new(),
            max_recipients_per_send: Some(50),
            max_send_bytes: Some(DEFAULT_MAX_SEND_BYTES),
        }
    }

    /// Return a governed read-write policy where remote operations are permitted.
    #[must_use]
    pub fn default_governed(account_id: impl Into<String>) -> Self {
        Self {
            account_id: account_id.into(),
            allow_remote_write: true,
            allowed_operations: vec![
                MailOperationKind::SetRead,
                MailOperationKind::SetStarred,
                MailOperationKind::Move,
                MailOperationKind::Archive,
                MailOperationKind::Delete,
            ],
            recipient_allowlist: Vec::new(),
            mailbox_allowlist: Vec::new(),
            max_recipients_per_send: Some(50),
            max_send_bytes: Some(DEFAULT_MAX_SEND_BYTES),
        }
    }

    /// Return whether replacing `current` with `self` grants any permission
    /// that `current` does not.
    ///
    /// Widening includes enabling remote writes, permitting an additional
    /// operation, recipient rule, or mailbox, and raising or removing a limit.
    /// Empty operation and allowlist sets mean "unrestricted", and `None`
    /// limits mean "unlimited". A policy with remote writes disabled grants no
    /// remote permission and therefore never widens. Callers must require human
    /// presence before persisting a widening change.
    #[must_use]
    pub fn widens(&self, current: &Self) -> bool {
        if !self.allow_remote_write {
            return false;
        }
        if !current.allow_remote_write {
            return true;
        }
        let operations_widen = restriction_widens(
            &self.allowed_operations,
            &current.allowed_operations,
            |candidate, existing| candidate == existing,
        );
        let recipients_widen = restriction_widens(
            &self.recipient_allowlist,
            &current.recipient_allowlist,
            |candidate, existing| {
                RecipientRule::parse(existing).covers(&RecipientRule::parse(candidate))
            },
        );
        let mailboxes_widen = restriction_widens(
            &self.mailbox_allowlist,
            &current.mailbox_allowlist,
            |candidate, existing| candidate.eq_ignore_ascii_case(existing),
        );
        operations_widen
            || recipients_widen
            || mailboxes_widen
            || limit_widens(
                self.max_recipients_per_send.map(u64::from),
                current.max_recipients_per_send.map(u64::from),
            )
            || limit_widens(self.max_send_bytes, current.max_send_bytes)
    }

    /// Compute the immutable SHA256 digest of this policy.
    ///
    /// # Errors
    ///
    /// Returns serialization errors if the policy cannot be formatted as JSON.
    pub fn digest(&self) -> Result<String, MailError> {
        let (_, sha256) = digest_json(self)?;
        Ok(sha256)
    }

    /// Evaluate whether a send request complies with this account policy.
    ///
    /// # Errors
    ///
    /// Returns [`MailErrorCode::UnsupportedCapability`] if remote write is disabled or a recipient is forbidden,
    /// or [`MailErrorCode::ResourceLimit`] if the recipient count or the
    /// [`SendRequest::estimated_message_bytes`] exceed the policy limits.
    pub fn check_send(&self, request: &SendRequest) -> Result<(), MailError> {
        if !self.allow_remote_write {
            return Err(MailError::new(
                MailErrorCode::UnsupportedCapability,
                format!(
                    "account '{}' policy forbids remote write: send is disabled",
                    self.account_id
                ),
                false,
            ));
        }

        let total_recipients = request.to.len() + request.cc.len() + request.bcc.len();
        if let Some(limit) = self.max_recipients_per_send
            && total_recipients > usize::from(limit)
        {
            return Err(MailError::new(
                MailErrorCode::ResourceLimit,
                format!(
                    "send request has {total_recipients} recipients, exceeding the policy limit of {limit}"
                ),
                false,
            ));
        }

        if let Some(limit) = self.max_send_bytes {
            let estimated = request.estimated_message_bytes();
            if estimated > limit {
                return Err(MailError::new(
                    MailErrorCode::ResourceLimit,
                    format!(
                        "send request is about {estimated} bytes, exceeding the policy limit of {limit} bytes"
                    ),
                    false,
                ));
            }
        }

        if !self.recipient_allowlist.is_empty() {
            let all_recipients = request.to.iter().chain(&request.cc).chain(&request.bcc);

            for recipient in all_recipients {
                let allowed = self
                    .recipient_allowlist
                    .iter()
                    .any(|rule| RecipientRule::parse(rule).matches(&recipient.email));

                if !allowed {
                    return Err(MailError::new(
                        MailErrorCode::UnsupportedCapability,
                        format!(
                            "recipient '{}' is not permitted by account policy",
                            recipient.email
                        ),
                        false,
                    ));
                }
            }
        }

        Ok(())
    }

    /// Evaluate whether a mailbox mutation complies with this account policy.
    ///
    /// # Errors
    ///
    /// Returns [`MailErrorCode::UnsupportedCapability`] if remote write is disabled or the operation/mailbox is forbidden.
    pub fn check_mail_operation(&self, request: &MailboxOperationRequest) -> Result<(), MailError> {
        if !self.allow_remote_write {
            return Err(MailError::new(
                MailErrorCode::UnsupportedCapability,
                format!(
                    "account '{}' policy forbids remote write: mailbox mutation is disabled",
                    self.account_id
                ),
                false,
            ));
        }

        if !self.allowed_operations.is_empty() && !self.allowed_operations.contains(&request.kind) {
            return Err(MailError::new(
                MailErrorCode::UnsupportedCapability,
                format!(
                    "operation '{:?}' is not permitted by account policy",
                    request.kind
                ),
                false,
            ));
        }

        if !self.mailbox_allowlist.is_empty() {
            let mailbox = &request.reference.mailbox;
            let source_allowed = self
                .mailbox_allowlist
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(mailbox));
            if !source_allowed {
                return Err(MailError::new(
                    MailErrorCode::UnsupportedCapability,
                    format!("mailbox '{mailbox}' is not permitted by account policy"),
                    false,
                ));
            }

            if let Some(destination) = &request.destination {
                let dest_allowed = self
                    .mailbox_allowlist
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(destination));
                if !dest_allowed {
                    return Err(MailError::new(
                        MailErrorCode::UnsupportedCapability,
                        format!(
                            "destination mailbox '{destination}' is not permitted by account policy"
                        ),
                        false,
                    ));
                }
            }
        }

        Ok(())
    }
}

/// One recipient allowlist entry, normalized exactly as enforcement reads it.
///
/// `@domain` and a bare `domain` both admit every address whose text ends with
/// `@domain`; any other value containing `@` admits that exact address. All
/// comparisons are ASCII case-insensitive after trimming.
enum RecipientRule {
    /// Admits addresses ending with this suffix, which starts with `@`.
    Suffix(String),
    /// Admits exactly this address.
    Exact(String),
}

impl RecipientRule {
    fn parse(rule: &str) -> Self {
        let rule = rule.trim().to_ascii_lowercase();
        if rule.starts_with('@') {
            Self::Suffix(rule)
        } else if rule.contains('@') {
            Self::Exact(rule)
        } else {
            Self::Suffix(format!("@{rule}"))
        }
    }

    fn matches(&self, email: &str) -> bool {
        let email = email.to_ascii_lowercase();
        match self {
            Self::Suffix(suffix) => email.ends_with(suffix.as_str()),
            Self::Exact(exact) => email == *exact,
        }
    }

    /// Whether every address `other` admits is also admitted by `self`.
    fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Suffix(outer), Self::Suffix(inner)) => inner.ends_with(outer.as_str()),
            (Self::Suffix(_), Self::Exact(address)) => self.matches(address),
            (Self::Exact(outer), Self::Exact(inner)) => outer == inner,
            (Self::Exact(_), Self::Suffix(_)) => false,
        }
    }
}

/// An empty restriction set means "unrestricted". A candidate set widens the
/// current one when it lifts the restriction or adds an item not already
/// permitted.
fn restriction_widens<T>(candidate: &[T], current: &[T], same: impl Fn(&T, &T) -> bool) -> bool {
    if current.is_empty() {
        return false;
    }
    if candidate.is_empty() {
        return true;
    }
    candidate
        .iter()
        .any(|item| !current.iter().any(|existing| same(item, existing)))
}

/// `None` means "unlimited".
fn limit_widens(candidate: Option<u64>, current: Option<u64>) -> bool {
    match (candidate, current) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(candidate), Some(current)) => candidate > current,
    }
}
