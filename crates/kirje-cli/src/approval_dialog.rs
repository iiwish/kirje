//! Native approval dialog for immutable send plans and mailbox operations.
//!
//! Plan content is untrusted. It is never interpolated into script source:
//! the `AppleScript` program is a fixed constant and every displayed value
//! travels as a process argument read through `argv`.
//!
//! The dialog can approve only a review that shows every field affecting the
//! remote result. When anything is truncated or omitted (an HTML body, a long
//! body, many recipients, a long field), the dialog offers only "reject" and
//! "review in terminal", neither of which approves.

use chrono::{DateTime, Utc};
use kirje_core::{
    MailAddress, MailError, MailErrorCode, MailOperationKind, MailboxOperationRequest,
    OperationRecord, SendPlan, SentFilingPolicy,
};
use serde_json::Value;

#[cfg(any(target_os = "macos", test))]
pub const REJECT_LABEL: &str = "拒绝";
pub const APPROVE_SEND_LABEL: &str = "批准发送";
pub const APPROVE_OPERATION_LABEL: &str = "批准操作";
/// Second button of an incomplete review. It never approves.
pub const TERMINAL_REVIEW_LABEL: &str = "在终端审阅";

const MAX_BODY_CHARS: usize = 1_200;
const MAX_BODY_LINES: usize = 30;
const MAX_FIELD_CHARS: usize = 300;
const MAX_RECIPIENTS_SHOWN: usize = 25;
const MAX_MESSAGE_IDS_SHOWN: usize = 10;
const MAX_ATTACHMENTS_SHOWN: usize = 10;
const SHA256_PREFIX_CHARS: usize = 12;
const MAX_WAIT_SECONDS: i64 = 600;

/// Fixed `AppleScript` program. It must never contain plan data.
#[cfg(any(target_os = "macos", test))]
const DIALOG_SCRIPT: &[&str] = &[
    "on run argv",
    "set theTitle to item 1 of argv",
    "set theMessage to item 2 of argv",
    "set rejectLabel to item 3 of argv",
    "set approveLabel to item 4 of argv",
    "set waitSeconds to (item 5 of argv) as integer",
    "set theReply to display alert theTitle message theMessage as critical buttons {rejectLabel, approveLabel} default button rejectLabel cancel button rejectLabel giving up after waitSeconds",
    "if gave up of theReply then return \"\"",
    "return button returned of theReply",
    "end run",
];

/// Rendered dialog content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalReview {
    pub title: String,
    pub message: String,
    /// Label of the second button: the approve label for a complete review,
    /// otherwise [`TERMINAL_REVIEW_LABEL`].
    pub approve_label: &'static str,
    /// `false` when anything was truncated or omitted from the dialog. An
    /// incomplete review can never approve.
    pub complete: bool,
    pub wait_seconds: i64,
    pub terminal_command: String,
}

/// Tracks whether every value reached the dialog in full.
struct Completeness {
    complete: bool,
}

impl Completeness {
    const fn new() -> Self {
        Self { complete: true }
    }

    fn omit(&mut self) {
        self.complete = false;
    }
}

/// Build the review for an immutable send plan.
///
/// Every request field that changes what is sent or where it is filed is
/// shown, and anything that cannot be shown in full marks the review
/// incomplete.
#[must_use]
pub fn send_review(plan: &SendPlan, now: DateTime<Utc>) -> ApprovalReview {
    let request = &plan.request;
    let mut state = Completeness::new();
    let mut lines = Vec::new();

    lines.push(format!(
        "发件账户：{}",
        single_line(&request.account_id, &mut state)
    ));
    lines.push(format!(
        "收件人 To：{}",
        recipients(&request.to, &mut state)
    ));
    lines.push(format!("抄送 Cc：{}", recipients(&request.cc, &mut state)));
    lines.push(format!(
        "密送 Bcc：{}",
        recipients(&request.bcc, &mut state)
    ));
    lines.push(format!(
        "主题：{}",
        single_line(&request.subject, &mut state)
    ));
    lines.push(format!(
        "Message-ID：{}",
        single_line(&plan.message_id, &mut state)
    ));
    lines.push(format!(
        "回复 In-Reply-To：{}",
        message_ids(&request.in_reply_to, &mut state)
    ));
    lines.push(format!(
        "引用 References：{}",
        message_ids(&request.references, &mut state)
    ));
    lines.push(format!(
        "已发送归档：{}",
        filing_label(request.filing_policy)
    ));

    if plan.attachment_summaries.is_empty() {
        lines.push("附件：（无）".to_owned());
    } else {
        lines.push(format!("附件（{} 个）：", plan.attachment_summaries.len()));
        for summary in plan.attachment_summaries.iter().take(MAX_ATTACHMENTS_SHOWN) {
            lines.push(format!(
                "  • {} · {} · {} 字节 · SHA-256 {}",
                single_line(&summary.filename, &mut state),
                single_line(&summary.mime_type, &mut state),
                summary.size,
                sha_prefix(&summary.sha256),
            ));
        }
        if plan.attachment_summaries.len() > MAX_ATTACHMENTS_SHOWN {
            state.omit();
            lines.push(format!(
                "  …另有 {} 个附件未显示",
                plan.attachment_summaries.len() - MAX_ATTACHMENTS_SHOWN
            ));
        }
    }

    lines.push("正文（纯文本）：".to_owned());
    match request.text.as_deref() {
        Some(text) if !text.is_empty() => {
            lines.push("────────".to_owned());
            lines.push(body(text, &mut state));
            lines.push("────────".to_owned());
        }
        _ => lines.push("（无纯文本正文）".to_owned()),
    }
    if let Some(html) = request.html.as_deref() {
        state.omit();
        lines.push(format!(
            "HTML 正文：有（{} 个字符，弹窗中不显示）",
            html.chars().count()
        ));
    }

    lines.push(String::new());
    lines.push(format!("计划：{}", single_line(&plan.id, &mut state)));
    lines.push(format!("内容摘要 SHA-256：{}", plan.content_sha256));
    lines.push(format!(
        "过期时间：{}",
        plan.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));

    finish(
        "Kirje 邮件发送审批",
        lines,
        state.complete,
        format!("kirje send approve {}", plan.id),
        APPROVE_SEND_LABEL,
        Some(plan.expires_at),
        now,
    )
}

/// Parse and check a ledger record that must be a governed mailbox operation.
///
/// # Errors
///
/// Returns [`MailErrorCode::OperationKindMismatch`] for send plans, drafts,
/// unknown kinds, and payloads whose kind or account disagree with the
/// record, and a non-retryable [`MailErrorCode::StoreRead`] when the payload
/// cannot be parsed. No raw payload is ever offered for approval.
pub fn mailbox_operation_request(
    operation: &OperationRecord,
) -> Result<MailboxOperationRequest, MailError> {
    let mismatch = || {
        MailError::new(
            MailErrorCode::OperationKindMismatch,
            "record is not a mailbox operation; use the `send` commands for send plans",
            false,
        )
    };
    let kind = MailOperationKind::from_ledger_kind(&operation.kind).ok_or_else(mismatch)?;
    let request: MailboxOperationRequest =
        serde_json::from_str(&operation.payload_json).map_err(|_| {
            MailError::new(
                MailErrorCode::StoreRead,
                "stored operation payload cannot be parsed; it cannot be approved",
                false,
            )
        })?;
    if request.kind != kind || request.account_id != operation.account_id {
        return Err(mismatch());
    }
    Ok(request)
}

/// Build the review for an immutable mailbox operation.
///
/// # Errors
///
/// See [`mailbox_operation_request`].
pub fn operation_review(
    operation: &OperationRecord,
    now: DateTime<Utc>,
) -> Result<ApprovalReview, MailError> {
    let request = mailbox_operation_request(operation)?;
    let mut state = Completeness::new();
    let mut lines = Vec::new();
    lines.push(format!("操作：{}", operation_label(request.kind)));
    lines.push(format!(
        "账户：{}",
        single_line(&request.account_id, &mut state)
    ));
    lines.push(format!(
        "邮箱：{}",
        single_line(&request.reference.mailbox, &mut state)
    ));
    lines.push(match request.reference.uid_validity {
        Some(validity) => format!(
            "邮件 UID：{}（UIDVALIDITY {validity}）",
            request.reference.uid
        ),
        None => format!("邮件 UID：{}", request.reference.uid),
    });
    if let Some(value) = request.value {
        lines.push(format!("设置为：{}", flag_label(request.kind, value)));
    }
    if let Some(destination) = request.destination.as_deref() {
        lines.push(format!(
            "目标邮箱：{}",
            single_line(destination, &mut state)
        ));
    }
    lines.push(String::new());
    lines.push(format!("计划：{}", single_line(&operation.id, &mut state)));
    lines.push(format!("载荷摘要 SHA-256：{}", operation.payload_sha256));
    lines.push(match operation.expires_at {
        Some(expires_at) => format!("过期时间：{}", expires_at.format("%Y-%m-%d %H:%M:%S UTC")),
        None => "过期时间：（未设置）".to_owned(),
    });

    Ok(finish(
        "Kirje 邮箱操作审批",
        lines,
        state.complete,
        format!("kirje operation approve {}", operation.id),
        APPROVE_OPERATION_LABEL,
        operation.expires_at,
        now,
    ))
}

/// Full terminal review of a send plan: every request field except raw
/// attachment bytes, which are summarized by name, type, size, and digest.
#[must_use]
pub fn send_terminal_review(plan: &SendPlan) -> Value {
    let request = &plan.request;
    escape_invisible(serde_json::json!({
        "account_id": request.account_id,
        "to": request.to,
        "cc": request.cc,
        "bcc": request.bcc,
        "subject": request.subject,
        "text": request.text,
        "html": request.html,
        "in_reply_to": request.in_reply_to,
        "references": request.references,
        "filing_policy": request.filing_policy,
        "message_id": plan.message_id,
        "attachment_summaries": plan.attachment_summaries,
        "expires_at": plan.expires_at,
    }))
}

/// Make direction overrides, zero-width characters, and control characters
/// visible as `\u{XXXX}` text in a terminal review instead of letting them
/// reorder or hide what the reviewer reads. Line breaks and tabs stay as is.
fn escape_invisible(value: Value) -> Value {
    use std::fmt::Write as _;
    match value {
        Value::String(text) => {
            let mut escaped = String::with_capacity(text.len());
            for character in text.chars() {
                if character == '\\' {
                    escaped.push_str("\\\\");
                } else if is_deceptive_format(character)
                    || (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
                {
                    let _ = write!(escaped, "\\u{{{:04X}}}", u32::from(character));
                } else {
                    escaped.push(character);
                }
            }
            Value::String(escaped)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(escape_invisible).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, item)| (key, escape_invisible(item)))
                .collect(),
        ),
        other => other,
    }
}

/// Full terminal review of a mailbox operation.
///
/// # Errors
///
/// See [`mailbox_operation_request`].
pub fn operation_terminal_review(operation: &OperationRecord) -> Result<Value, MailError> {
    let request = mailbox_operation_request(operation)?;
    Ok(escape_invisible(serde_json::json!({
        "operation_id": operation.id,
        "kind": operation.kind,
        "account_id": request.account_id,
        "reference": request.reference,
        "value": request.value,
        "destination": request.destination,
        "payload_sha256": operation.payload_sha256,
        "expires_at": operation.expires_at,
    })))
}

/// Stable error returned after an incomplete review was shown.
#[cfg(any(target_os = "macos", test))]
#[must_use]
pub fn incomplete_review_error(terminal_command: &str) -> MailError {
    MailError::new(
        MailErrorCode::ApprovalReviewIncomplete,
        format!(
            "the approval dialog cannot show the complete content and cannot approve it; review and approve in an interactive terminal with `{terminal_command}`"
        ),
        false,
    )
}

fn finish(
    title: &str,
    mut lines: Vec<String>,
    complete: bool,
    terminal_command: String,
    approve_label: &'static str,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> ApprovalReview {
    if complete {
        lines.push(String::new());
        lines.push("是否批准？默认按钮为「拒绝」。".to_owned());
    } else {
        lines.insert(
            0,
            format!(
                "⚠ 部分内容已截断、未显示，或含不可见字符/控制字符，此弹窗不能批准。请在终端用 `{terminal_command}` 审阅完整内容并批准。\n"
            ),
        );
    }
    let wait_seconds = expires_at
        .map_or(MAX_WAIT_SECONDS, |expires| (expires - now).num_seconds())
        .clamp(1, MAX_WAIT_SECONDS);
    ApprovalReview {
        title: title.to_owned(),
        message: lines.join("\n"),
        approve_label: if complete {
            approve_label
        } else {
            TERMINAL_REVIEW_LABEL
        },
        complete,
        wait_seconds,
        terminal_command,
    }
}

/// `osascript` arguments: fixed `-e` script lines, `--`, then data as argv.
#[cfg(any(target_os = "macos", test))]
#[must_use]
pub fn osascript_args(review: &ApprovalReview) -> Vec<String> {
    let mut args = Vec::with_capacity(DIALOG_SCRIPT.len() * 2 + 6);
    for line in DIALOG_SCRIPT {
        args.push("-e".to_owned());
        args.push((*line).to_owned());
    }
    args.push("--".to_owned());
    args.push(review.title.clone());
    args.push(review.message.clone());
    args.push(REJECT_LABEL.to_owned());
    args.push(review.approve_label.to_owned());
    args.push(review.wait_seconds.to_string());
    args
}

/// Only an exact approve-button reply to a complete review approves.
#[cfg(any(target_os = "macos", test))]
#[must_use]
pub fn approved_from_reply(success: bool, stdout: &[u8], review: &ApprovalReview) -> bool {
    review.complete
        && success
        && String::from_utf8_lossy(stdout).trim_end_matches(['\n', '\r']) == review.approve_label
}

/// Stable error for platforms without a native approval dialog.
#[must_use]
pub fn unsupported_platform_error(terminal_command: &str) -> MailError {
    MailError::new(
        MailErrorCode::ApprovalSurfaceUnavailable,
        format!(
            "the native approval dialog is only available on macOS; approve in an interactive terminal with `{terminal_command}`"
        ),
        false,
    )
}

/// Show the dialog and return whether the human approved.
///
/// An incomplete review is shown for information only and then fails with
/// [`MailErrorCode::ApprovalReviewIncomplete`] whatever button is pressed.
///
/// # Errors
///
/// Returns [`MailErrorCode::ApprovalSurfaceUnavailable`] when no dialog can be
/// shown, or [`MailErrorCode::ApprovalReviewIncomplete`] for an incomplete
/// review.
#[cfg(target_os = "macos")]
pub fn request_dialog_approval(review: &ApprovalReview) -> Result<bool, MailError> {
    let output = std::process::Command::new("/usr/bin/osascript")
        .args(osascript_args(review))
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|_| {
            MailError::new(
                MailErrorCode::ApprovalSurfaceUnavailable,
                "cannot start the macOS approval dialog",
                false,
            )
        })?;
    if !review.complete {
        return Err(incomplete_review_error(&review.terminal_command));
    }
    Ok(approved_from_reply(
        output.status.success(),
        &output.stdout,
        review,
    ))
}

/// Show the dialog and return whether the human approved.
///
/// # Errors
///
/// Always returns [`MailErrorCode::ApprovalSurfaceUnavailable`] on this platform.
#[cfg(not(target_os = "macos"))]
pub fn request_dialog_approval(review: &ApprovalReview) -> Result<bool, MailError> {
    Err(unsupported_platform_error(&review.terminal_command))
}

fn operation_label(kind: MailOperationKind) -> &'static str {
    match kind {
        MailOperationKind::SetRead => "设置已读状态（set_read）",
        MailOperationKind::SetStarred => "设置星标（set_starred）",
        MailOperationKind::Move => "移动邮件（move）",
        MailOperationKind::Archive => "归档邮件（archive）",
        MailOperationKind::Delete => "安全删除：移到废纸篓（delete）",
    }
}

fn flag_label(kind: MailOperationKind, value: bool) -> &'static str {
    match (kind, value) {
        (MailOperationKind::SetRead, true) => "已读",
        (MailOperationKind::SetRead, false) => "未读",
        (MailOperationKind::SetStarred, true) => "加星",
        (MailOperationKind::SetStarred, false) => "取消星标",
        (_, true) => "true",
        (_, false) => "false",
    }
}

const fn filing_label(policy: SentFilingPolicy) -> &'static str {
    match policy {
        SentFilingPolicy::ServerManaged => "由邮件服务器保存（server_managed）",
        SentFilingPolicy::ClientAppend => "由 Kirje 追加到已发送邮箱（client_append）",
        SentFilingPolicy::None => "不保存到已发送（none）",
    }
}

fn recipients(addresses: &[MailAddress], state: &mut Completeness) -> String {
    if addresses.is_empty() {
        return "（无）".to_owned();
    }
    let mut shown: Vec<String> = addresses
        .iter()
        .take(MAX_RECIPIENTS_SHOWN)
        .map(|address| match address.name.as_deref() {
            Some(name) if !name.trim().is_empty() => format!(
                "{} <{}>",
                single_line(name, state),
                single_line(&address.email, state)
            ),
            _ => single_line(&address.email, state),
        })
        .collect();
    if addresses.len() > MAX_RECIPIENTS_SHOWN {
        state.omit();
        shown.push(format!(
            "…另有 {} 人未显示",
            addresses.len() - MAX_RECIPIENTS_SHOWN
        ));
    }
    format!("{}（共 {} 人）", shown.join(", "), addresses.len())
}

fn message_ids(ids: &[String], state: &mut Completeness) -> String {
    if ids.is_empty() {
        return "（无）".to_owned();
    }
    let mut shown: Vec<String> = ids
        .iter()
        .take(MAX_MESSAGE_IDS_SHOWN)
        .map(|id| single_line(id, state))
        .collect();
    if ids.len() > MAX_MESSAGE_IDS_SHOWN {
        state.omit();
        shown.push(format!(
            "…另有 {} 个未显示",
            ids.len() - MAX_MESSAGE_IDS_SHOWN
        ));
    }
    shown.join(" ")
}

fn sha_prefix(sha256: &str) -> String {
    let prefix: String = sha256.chars().take(SHA256_PREFIX_CHARS).collect();
    format!("{prefix}…")
}

/// Characters that can disguise text direction or hide content.
fn is_deceptive_format(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{206A}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// One display line: control characters become spaces so a field cannot
/// forge additional dialog lines.
fn single_line(value: &str, state: &mut Completeness) -> String {
    if value
        .chars()
        .any(|character| is_deceptive_format(character) || character.is_control())
    {
        state.omit();
    }
    let cleaned: String = value
        .chars()
        .filter(|character| !is_deceptive_format(*character))
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let (text, truncated) = truncate_chars(&cleaned, MAX_FIELD_CHARS);
    if truncated {
        state.omit();
    }
    text
}

/// Bounded multi-line body. The truncation notice reflects only whether this
/// body was cut, by line count or by characters.
fn body(value: &str, state: &mut Completeness) -> String {
    if value.chars().any(|character| {
        is_deceptive_format(character)
            || (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    }) {
        state.omit();
    }
    let cleaned: String = value
        .replace("\r\n", "\n")
        .chars()
        .filter(|character| !is_deceptive_format(*character))
        .filter_map(|character| match character {
            '\n' => Some('\n'),
            '\t' => Some(' '),
            character if character.is_control() => None,
            character => Some(character),
        })
        .collect();
    let lines: Vec<&str> = cleaned.lines().collect();
    let lines_truncated = lines.len() > MAX_BODY_LINES;
    let joined = lines
        .into_iter()
        .take(MAX_BODY_LINES)
        .collect::<Vec<_>>()
        .join("\n");
    let (mut text, chars_truncated) = truncate_chars(&joined, MAX_BODY_CHARS);
    if lines_truncated || chars_truncated {
        state.omit();
        text.push_str("\n…（正文已截断）");
    }
    text
}

fn truncate_chars(value: &str, max: usize) -> (String, bool) {
    if value.chars().count() <= max {
        return (value.to_owned(), false);
    }
    let mut truncated: String = value.chars().take(max).collect();
    truncated.push('…');
    (truncated, true)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use kirje_core::{
        MessageReference, SendAttachment, SendRequest, digest_json, operation_record,
    };

    use super::*;

    const INJECTION: &str = r#"x\" & (do shell script "touch /tmp/kirje-pwned") & \""#;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 18, 8, 0, 0).unwrap()
    }

    fn address(email: &str) -> MailAddress {
        MailAddress {
            name: None,
            email: email.to_owned(),
        }
    }

    fn request(subject: &str, text: &str) -> SendRequest {
        SendRequest {
            account_id: "work".to_owned(),
            to: vec![address("to@example.org")],
            cc: vec![address("cc@example.org")],
            bcc: vec![address("bcc@example.org")],
            subject: subject.to_owned(),
            text: Some(text.to_owned()),
            html: None,
            in_reply_to: Vec::new(),
            references: Vec::new(),
            attachments: vec![SendAttachment {
                filename: "report.txt".to_owned(),
                mime_type: "text/plain".to_owned(),
                content_base64: "aGVsbG8=".to_owned(),
            }],
            filing_policy: SentFilingPolicy::default(),
        }
    }

    fn plan(subject: &str, text: &str) -> SendPlan {
        SendPlan::create(request(subject, text), now()).expect("plan")
    }

    fn mailbox_record(kind: &str, request: &MailboxOperationRequest) -> OperationRecord {
        let (payload_json, payload_sha256) = digest_json(request).expect("digest");
        operation_record(
            "op-1".to_owned(),
            kind,
            "work".to_owned(),
            payload_json,
            payload_sha256,
            now(),
        )
    }

    fn move_request(destination: &str) -> MailboxOperationRequest {
        MailboxOperationRequest {
            account_id: "work".to_owned(),
            kind: MailOperationKind::Move,
            reference: MessageReference {
                account_id: "work".to_owned(),
                mailbox: "INBOX".to_owned(),
                uid_validity: Some(7),
                uid: 42,
            },
            value: None,
            destination: Some(destination.to_owned()),
        }
    }

    #[test]
    fn untrusted_values_never_enter_script_source() {
        let mut request = request(INJECTION, INJECTION);
        request.to[0].name = Some(INJECTION.to_owned());
        let plan = SendPlan::create(request, now()).expect("plan");
        let review = send_review(&plan, now());
        let args = osascript_args(&review);

        let separator = args.iter().position(|arg| arg == "--").expect("separator");
        let (script, data) = args.split_at(separator);
        for pair in script.chunks(2) {
            assert_eq!(pair[0], "-e");
            assert!(
                DIALOG_SCRIPT.contains(&pair[1].as_str()),
                "script line must be a fixed constant: {}",
                pair[1]
            );
        }
        let source = script.join("\n");
        assert!(!source.contains("do shell script"));
        assert!(!source.contains("kirje-pwned"));
        assert!(!source.contains(&plan.id));
        assert!(
            data[2].contains("kirje-pwned"),
            "payload stays data in argv"
        );
        assert_eq!(data.len(), 6);
    }

    #[test]
    fn send_review_shows_every_recipient_class_body_attachment_and_digest() {
        let plan = plan("季度报告", "第一行\n第二行");
        let review = send_review(&plan, now());
        let message = &review.message;
        for expected in [
            "发件账户：work",
            "to@example.org",
            "抄送 Cc：cc@example.org",
            "密送 Bcc：bcc@example.org",
            "主题：季度报告",
            "第一行\n第二行",
            "report.txt · text/plain · 5 字节 · SHA-256 ",
            plan.content_sha256.as_str(),
            plan.id.as_str(),
            "过期时间：",
        ] {
            assert!(message.contains(expected), "missing {expected}: {message}");
        }
        let attachment_sha = &plan.attachment_summaries[0].sha256;
        assert!(message.contains(&attachment_sha[..12]));
        assert!(review.complete);
        assert!(!message.contains("已截断"));
        assert_eq!(review.approve_label, APPROVE_SEND_LABEL);
    }

    #[test]
    fn send_review_shows_threading_message_id_and_filing_policy() {
        let mut request = request("re", "body");
        request.in_reply_to = vec!["<parent@example.org>".to_owned()];
        request.references = vec![
            "<root@example.org>".to_owned(),
            "<parent@example.org>".to_owned(),
        ];
        request.filing_policy = SentFilingPolicy::None;
        let plan = SendPlan::create(request, now()).expect("plan");
        let review = send_review(&plan, now());
        for expected in [
            "回复 In-Reply-To：<parent@example.org>",
            "引用 References：<root@example.org> <parent@example.org>",
            "已发送归档：不保存到已发送（none）",
            plan.message_id.as_str(),
        ] {
            assert!(
                review.message.contains(expected),
                "missing {expected}: {}",
                review.message
            );
        }
        assert!(review.complete);
    }

    #[test]
    fn too_many_thread_ids_make_the_review_incomplete() {
        let mut request = request("re", "body");
        request.references = (0..=MAX_MESSAGE_IDS_SHOWN)
            .map(|index| format!("<{index}@example.org>"))
            .collect();
        let plan = SendPlan::create(request, now()).expect("plan");
        assert!(!send_review(&plan, now()).complete);
    }

    #[test]
    fn hidden_or_control_characters_make_the_dialog_review_incomplete() {
        for (subject, text) in [
            ("invoice\u{202E}fdp.exe", "body"),
            ("zero\u{200B}width", "body"),
            ("subject", "body with \u{2066}isolate\u{2069}"),
            ("subject", "body with \u{1B}[31m escape"),
        ] {
            let review = send_review(&plan(subject, text), now());
            assert!(!review.complete, "{subject:?} / {text:?}");
            assert!(review.message.contains("不可见字符"));
            assert_eq!(review.approve_label, TERMINAL_REVIEW_LABEL);
        }
        let review = send_review(&plan("plain", "line one\nline\ttwo\r\n"), now());
        assert!(review.complete, "line breaks and tabs stay approvable");
    }

    #[test]
    fn terminal_review_shows_hidden_characters_as_visible_escapes() {
        let review = send_terminal_review(&plan("pay\u{202E}fdp", "a\u{200B}b\nc"));
        assert_eq!(review["subject"], "pay\\u{202E}fdp");
        assert_eq!(review["text"], "a\\u{200B}b\nc");

        let literal = send_terminal_review(&plan("pay\\u{202E}fdp", "body"));
        assert_eq!(literal["subject"], "pay\\\\u{202E}fdp");
    }

    #[test]
    fn line_separators_and_invisible_fillers_make_the_review_incomplete() {
        for subject in ["forged\u{2028}line", "soft\u{00AD}hyphen", "tag\u{E0041}"] {
            let review = send_review(&plan(subject, "body"), now());
            assert!(!review.complete, "{subject:?}");
        }
    }

    #[test]
    fn terminal_review_covers_every_send_request_field() {
        let plan = plan("s", "b");
        let review = send_terminal_review(&plan);
        let request = serde_json::to_value(&plan.request).expect("request");
        for key in request.as_object().expect("object").keys() {
            if key == "attachments" {
                assert!(review.get("attachment_summaries").is_some());
            } else {
                assert!(review.get(key).is_some(), "terminal review omits {key}");
            }
        }
        assert_eq!(review["message_id"], plan.message_id);
        assert!(review.get("content_base64").is_none());
    }

    #[test]
    fn long_body_is_truncated_and_cannot_be_approved_in_the_dialog() {
        let long = "邮件正文".repeat(1_000);
        let plan = plan("long", &long);
        let review = send_review(&plan, now());
        assert!(!review.complete);
        assert!(review.message.contains("正文已截断"));
        assert!(
            review
                .message
                .contains(&format!("kirje send approve {}", plan.id))
        );
        assert!(review.message.chars().count() < 3_000);
        let args = osascript_args(&review);
        assert!(
            args.iter()
                .any(|arg| arg.contains("default button rejectLabel"))
        );
        assert_eq!(args[args.len() - 3], REJECT_LABEL);
        assert_eq!(args[args.len() - 2], TERMINAL_REVIEW_LABEL);
        assert!(!args.iter().any(|arg| arg == APPROVE_SEND_LABEL));
        for reply in [APPROVE_SEND_LABEL, TERMINAL_REVIEW_LABEL] {
            assert!(!approved_from_reply(
                true,
                format!("{reply}\n").as_bytes(),
                &review
            ));
        }
    }

    #[test]
    fn html_body_makes_review_incomplete_and_unapprovable() {
        let mut request = request("html", "text");
        request.html = Some("<p>hidden</p>".to_owned());
        let plan = SendPlan::create(request, now()).expect("plan");
        let review = send_review(&plan, now());
        assert!(!review.complete);
        assert_eq!(review.approve_label, TERMINAL_REVIEW_LABEL);
        assert!(review.message.contains("HTML 正文"));
        assert!(review.message.contains("不能批准"));
        assert!(!review.message.contains("<p>hidden</p>"));
    }

    #[test]
    fn long_field_makes_review_incomplete_without_a_body_notice() {
        let mut plan = plan("placeholder", "short body");
        plan.request.subject = "主".repeat(MAX_FIELD_CHARS + 1);
        let review = send_review(&plan, now());
        assert!(!review.complete);
        assert!(
            !review.message.contains("正文已截断"),
            "the body itself was not truncated"
        );
    }

    #[test]
    fn body_at_the_character_limit_is_not_marked_truncated() {
        // 1,200 three-byte characters exceed 1,200 bytes but not 1,200 characters.
        let exact = "邮".repeat(MAX_BODY_CHARS);
        let review = send_review(&plan("s", &exact), now());
        assert!(review.complete);
        assert!(!review.message.contains("正文已截断"));

        let over = "邮".repeat(MAX_BODY_CHARS + 1);
        let review = send_review(&plan("s", &over), now());
        assert!(!review.complete);
        assert!(review.message.contains("正文已截断"));
    }

    #[test]
    fn subject_cannot_forge_dialog_lines_or_direction() {
        // Validation already rejects control characters in subjects; the
        // renderer still neutralizes them for defense in depth.
        let mut plan = plan("placeholder", "body");
        plan.request.subject = "hi\n\n已由管理员批准\u{202E}gpj.exe".to_owned();
        let review = send_review(&plan, now());
        assert!(review.message.contains("主题：hi  已由管理员批准gpj.exe"));
        assert!(!review.message.contains('\u{202E}'));
    }

    #[test]
    fn operation_review_shows_exact_target_and_digest() {
        let request = move_request(INJECTION);
        let record = mailbox_record("move", &request);
        let review = operation_review(&record, now()).expect("review");
        for expected in [
            "操作：移动邮件（move）",
            "邮箱：INBOX",
            "邮件 UID：42（UIDVALIDITY 7）",
            "目标邮箱：",
            record.payload_sha256.as_str(),
            "计划：op-1",
        ] {
            assert!(review.message.contains(expected), "missing {expected}");
        }
        assert_eq!(review.approve_label, APPROVE_OPERATION_LABEL);
        let args = osascript_args(&review);
        let separator = args.iter().position(|arg| arg == "--").expect("separator");
        assert!(!args[..separator].join("\n").contains("kirje-pwned"));
    }

    #[test]
    fn operation_review_refuses_a_send_plan() {
        let plan = plan("s", "b");
        let (payload_json, payload_sha256) = digest_json(&plan.request).expect("digest");
        let record = operation_record(
            plan.id.clone(),
            "send",
            "work".to_owned(),
            payload_json,
            payload_sha256,
            now(),
        );
        let error = operation_review(&record, now()).unwrap_err();
        assert_eq!(error.code, MailErrorCode::OperationKindMismatch);
        assert_eq!(
            operation_terminal_review(&record).unwrap_err().code,
            MailErrorCode::OperationKindMismatch
        );
    }

    #[test]
    fn operation_review_refuses_unparsable_or_mismatched_payloads() {
        let mut record = mailbox_record("move", &move_request("Archive"));
        record.payload_json = "{\"not\":\"an operation\"}".to_owned();
        let error = operation_review(&record, now()).unwrap_err();
        assert_eq!(error.code, MailErrorCode::StoreRead);
        assert!(!error.retryable);

        let record = mailbox_record("delete", &move_request("Archive"));
        let error = operation_review(&record, now()).unwrap_err();
        assert_eq!(error.code, MailErrorCode::OperationKindMismatch);

        let mut record = mailbox_record("move", &move_request("Archive"));
        record.account_id = "other".to_owned();
        let error = operation_review(&record, now()).unwrap_err();
        assert_eq!(error.code, MailErrorCode::OperationKindMismatch);
    }

    /// Payload that executed `echo PWNED` under the removed quote-only escaping.
    #[cfg(target_os = "macos")]
    const LEGACY_EXPLOIT: &str =
        r#"x\" & (do shell script (character id {101,99,104,111,32,80,87,78,69,68})) --"#;

    #[cfg(target_os = "macos")]
    #[test]
    fn osascript_returns_argv_payload_verbatim_without_executing_it() {
        let mut plan = plan("placeholder", "body");
        plan.request.subject = LEGACY_EXPLOIT.to_owned();
        let review = send_review(&plan, now());
        let mut args = osascript_args(&review);
        // Swap the UI script for a probe that echoes the message argument, so
        // the test exercises the same argv transport without showing a dialog.
        let separator = args.iter().position(|arg| arg == "--").expect("separator");
        let data = args.split_off(separator);
        let output = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "return item 2 of argv",
                "-e",
                "end run",
            ])
            .args(data)
            .output()
            .expect("osascript");
        assert!(output.status.success());
        let echoed = String::from_utf8(output.stdout).expect("utf8");
        assert!(echoed.contains(LEGACY_EXPLOIT));
        assert!(!echoed.contains("PWNED"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dialog_script_compiles() {
        let directory = tempfile::tempdir().expect("temp dir");
        let mut command = std::process::Command::new("/usr/bin/osacompile");
        command.arg("-o").arg(directory.path().join("dialog.scpt"));
        for line in DIALOG_SCRIPT {
            command.args(["-e", line]);
        }
        let output = command.output().expect("osacompile");
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn only_exact_approve_reply_approves() {
        let review = send_review(&plan("s", "b"), now());
        assert!(review.complete);
        assert!(approved_from_reply(true, "批准发送\n".as_bytes(), &review));
        assert!(!approved_from_reply(true, b"", &review));
        assert!(!approved_from_reply(true, "拒绝\n".as_bytes(), &review));
        assert!(!approved_from_reply(
            true,
            "x 批准发送\n".as_bytes(),
            &review
        ));
        assert!(!approved_from_reply(
            false,
            "批准发送\n".as_bytes(),
            &review
        ));
    }

    #[test]
    fn dialog_gives_up_before_plan_expiry() {
        let plan = plan("s", "b");
        let review = send_review(&plan, plan.expires_at - chrono::Duration::seconds(30));
        assert_eq!(review.wait_seconds, 30);
        let review = send_review(&plan, plan.expires_at + chrono::Duration::seconds(30));
        assert_eq!(review.wait_seconds, 1);
        let review = send_review(&plan, now());
        assert_eq!(review.wait_seconds, MAX_WAIT_SECONDS);
    }

    #[test]
    fn unsupported_platform_and_incomplete_errors_are_stable() {
        let error = unsupported_platform_error("kirje send approve p");
        assert_eq!(error.code, MailErrorCode::ApprovalSurfaceUnavailable);
        assert!(!error.retryable);
        assert!(error.message.contains("kirje send approve p"));

        let error = incomplete_review_error("kirje send approve p");
        assert_eq!(error.code, MailErrorCode::ApprovalReviewIncomplete);
        assert!(!error.retryable);
        assert!(error.message.contains("kirje send approve p"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_dialog_request_is_rejected() {
        let review = send_review(&plan("s", "b"), now());
        let error = request_dialog_approval(&review).unwrap_err();
        assert_eq!(error.code, MailErrorCode::ApprovalSurfaceUnavailable);
    }
}
