//! Native approval dialog for immutable send plans and mailbox operations.
//!
//! Plan content is untrusted. It is never interpolated into script source:
//! the `AppleScript` program is a fixed constant and every displayed value
//! travels as a process argument read through `argv`.

use chrono::{DateTime, Utc};
use kirje_core::{
    MailAddress, MailError, MailErrorCode, MailOperationKind, MailboxOperationRequest,
    OperationRecord, SendPlan,
};

pub const REJECT_LABEL: &str = "拒绝";
pub const APPROVE_SEND_LABEL: &str = "批准发送";
pub const APPROVE_OPERATION_LABEL: &str = "批准操作";

const MAX_BODY_CHARS: usize = 1_200;
const MAX_BODY_LINES: usize = 30;
const MAX_FIELD_CHARS: usize = 300;
const MAX_RECIPIENTS_SHOWN: usize = 25;
const MAX_ATTACHMENTS_SHOWN: usize = 10;
const SHA256_PREFIX_CHARS: usize = 12;
const MAX_WAIT_SECONDS: i64 = 600;

/// Fixed `AppleScript` program. It must never contain plan data.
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
    pub approve_label: &'static str,
    /// `false` when anything was truncated or omitted from the dialog.
    pub complete: bool,
    pub wait_seconds: i64,
}

/// Build the review for an immutable send plan.
#[must_use]
pub fn send_review(plan: &SendPlan, now: DateTime<Utc>) -> ApprovalReview {
    let request = &plan.request;
    let mut complete = true;
    let mut lines = Vec::new();

    lines.push(format!(
        "发件账户：{}",
        single_line(&request.account_id, &mut complete)
    ));
    lines.push(format!(
        "收件人 To：{}",
        recipients(&request.to, &mut complete)
    ));
    lines.push(format!(
        "抄送 Cc：{}",
        recipients(&request.cc, &mut complete)
    ));
    lines.push(format!(
        "密送 Bcc：{}",
        recipients(&request.bcc, &mut complete)
    ));
    lines.push(format!(
        "主题：{}",
        single_line(&request.subject, &mut complete)
    ));

    if plan.attachment_summaries.is_empty() {
        lines.push("附件：（无）".to_owned());
    } else {
        lines.push(format!("附件（{} 个）：", plan.attachment_summaries.len()));
        for summary in plan.attachment_summaries.iter().take(MAX_ATTACHMENTS_SHOWN) {
            lines.push(format!(
                "  • {} · {} 字节 · SHA-256 {}",
                single_line(&summary.filename, &mut complete),
                summary.size,
                sha_prefix(&summary.sha256),
            ));
        }
        if plan.attachment_summaries.len() > MAX_ATTACHMENTS_SHOWN {
            complete = false;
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
            lines.push(body(text, &mut complete));
            lines.push("────────".to_owned());
        }
        _ => lines.push("（无纯文本正文）".to_owned()),
    }
    if let Some(html) = request.html.as_deref() {
        complete = false;
        lines.push(format!(
            "HTML 正文：有（{} 字节，弹窗中不显示）",
            html.len()
        ));
    }

    lines.push(String::new());
    lines.push(format!("计划：{}", single_line(&plan.id, &mut complete)));
    lines.push(format!("内容摘要 SHA-256：{}", plan.content_sha256));
    lines.push(format!(
        "过期时间：{}",
        plan.expires_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));

    finish(
        "Kirje 邮件发送审批",
        lines,
        complete,
        &format!("kirje send approve {}", plan.id),
        APPROVE_SEND_LABEL,
        Some(plan.expires_at),
        now,
    )
}

/// Build the review for an immutable mailbox operation.
#[must_use]
pub fn operation_review(operation: &OperationRecord, now: DateTime<Utc>) -> ApprovalReview {
    let mut complete = true;
    let mut lines = Vec::new();
    if let Ok(request) = serde_json::from_str::<MailboxOperationRequest>(&operation.payload_json) {
        lines.push(format!("操作：{}", operation_label(request.kind)));
        lines.push(format!(
            "账户：{}",
            single_line(&request.account_id, &mut complete)
        ));
        lines.push(format!(
            "邮箱：{}",
            single_line(&request.reference.mailbox, &mut complete)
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
                single_line(destination, &mut complete)
            ));
        }
    } else {
        lines.push(format!(
            "操作：{}",
            single_line(&operation.kind, &mut complete)
        ));
        lines.push(format!(
            "账户：{}",
            single_line(&operation.account_id, &mut complete)
        ));
        lines.push("载荷：".to_owned());
        lines.push(body(&operation.payload_json, &mut complete));
    }
    lines.push(String::new());
    lines.push(format!(
        "计划：{}",
        single_line(&operation.id, &mut complete)
    ));
    lines.push(format!("载荷摘要 SHA-256：{}", operation.payload_sha256));
    lines.push(match operation.expires_at {
        Some(expires_at) => format!("过期时间：{}", expires_at.format("%Y-%m-%d %H:%M:%S UTC")),
        None => "过期时间：（未设置）".to_owned(),
    });

    finish(
        "Kirje 邮箱操作审批",
        lines,
        complete,
        &format!("kirje operation approve {}", operation.id),
        APPROVE_OPERATION_LABEL,
        operation.expires_at,
        now,
    )
}

fn finish(
    title: &str,
    mut lines: Vec<String>,
    complete: bool,
    terminal_command: &str,
    approve_label: &'static str,
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> ApprovalReview {
    if !complete {
        lines.insert(
            0,
            format!("⚠ 部分内容已截断或未显示。完整内容请在终端用 `{terminal_command}` 审阅。\n"),
        );
    }
    lines.push(String::new());
    lines.push("是否批准？默认按钮为「拒绝」。".to_owned());
    let wait_seconds = expires_at
        .map_or(MAX_WAIT_SECONDS, |expires| (expires - now).num_seconds())
        .clamp(1, MAX_WAIT_SECONDS);
    ApprovalReview {
        title: title.to_owned(),
        message: lines.join("\n"),
        approve_label,
        complete,
        wait_seconds,
    }
}

/// `osascript` arguments: fixed `-e` script lines, `--`, then data as argv.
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

/// Only an exact approve-button reply approves.
#[must_use]
pub fn approved_from_reply(success: bool, stdout: &[u8], approve_label: &str) -> bool {
    success && String::from_utf8_lossy(stdout).trim_end_matches(['\n', '\r']) == approve_label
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
/// # Errors
///
/// Returns [`MailErrorCode::ApprovalSurfaceUnavailable`] when no dialog can be shown.
#[cfg(target_os = "macos")]
pub fn request_dialog_approval(
    review: &ApprovalReview,
    _terminal_command: &str,
) -> Result<bool, MailError> {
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
    Ok(approved_from_reply(
        output.status.success(),
        &output.stdout,
        review.approve_label,
    ))
}

/// Show the dialog and return whether the human approved.
///
/// # Errors
///
/// Always returns [`MailErrorCode::ApprovalSurfaceUnavailable`] on this platform.
#[cfg(not(target_os = "macos"))]
pub fn request_dialog_approval(
    _review: &ApprovalReview,
    terminal_command: &str,
) -> Result<bool, MailError> {
    Err(unsupported_platform_error(terminal_command))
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

fn recipients(addresses: &[MailAddress], complete: &mut bool) -> String {
    if addresses.is_empty() {
        return "（无）".to_owned();
    }
    let mut shown: Vec<String> = addresses
        .iter()
        .take(MAX_RECIPIENTS_SHOWN)
        .map(|address| match address.name.as_deref() {
            Some(name) if !name.trim().is_empty() => format!(
                "{} <{}>",
                single_line(name, complete),
                single_line(&address.email, complete)
            ),
            _ => single_line(&address.email, complete),
        })
        .collect();
    if addresses.len() > MAX_RECIPIENTS_SHOWN {
        *complete = false;
        shown.push(format!(
            "…另有 {} 人未显示",
            addresses.len() - MAX_RECIPIENTS_SHOWN
        ));
    }
    format!("{}（共 {} 人）", shown.join(", "), addresses.len())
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
    )
}

/// One display line: control characters become spaces so a field cannot
/// forge additional dialog lines.
fn single_line(value: &str, complete: &mut bool) -> String {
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
    truncate_chars(&cleaned, MAX_FIELD_CHARS, complete)
}

fn body(value: &str, complete: &mut bool) -> String {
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
    let mut lines: Vec<&str> = cleaned.lines().collect();
    if lines.len() > MAX_BODY_LINES {
        *complete = false;
        lines.truncate(MAX_BODY_LINES);
    }
    let joined = lines.join("\n");
    let mut text = truncate_chars(&joined, MAX_BODY_CHARS, complete);
    if !*complete && (text.len() < cleaned.len()) {
        text.push_str("\n…（正文已截断）");
    }
    text
}

fn truncate_chars(value: &str, max: usize, complete: &mut bool) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    *complete = false;
    let mut truncated: String = value.chars().take(max).collect();
    truncated.push('…');
    truncated
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use kirje_core::{
        MessageReference, SendAttachment, SendRequest, SentFilingPolicy, digest_json,
        operation_record,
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
            "report.txt · 5 字节 · SHA-256 ",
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
    fn long_body_is_truncated_with_terminal_notice() {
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
        // The default button stays the reject button regardless of truncation.
        let args = osascript_args(&review);
        assert!(
            args.iter()
                .any(|arg| arg.contains("default button rejectLabel"))
        );
        assert_eq!(args[args.len() - 3], REJECT_LABEL);
    }

    #[test]
    fn html_body_marks_review_incomplete() {
        let mut request = request("html", "text");
        request.html = Some("<p>hidden</p>".to_owned());
        let plan = SendPlan::create(request, now()).expect("plan");
        let review = send_review(&plan, now());
        assert!(!review.complete);
        assert!(review.message.contains("HTML 正文"));
        assert!(!review.message.contains("<p>hidden</p>"));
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
        let request = MailboxOperationRequest {
            account_id: "work".to_owned(),
            kind: MailOperationKind::Move,
            reference: MessageReference {
                account_id: "work".to_owned(),
                mailbox: "INBOX".to_owned(),
                uid_validity: Some(7),
                uid: 42,
            },
            value: None,
            destination: Some(INJECTION.to_owned()),
        };
        let (payload_json, payload_sha256) = digest_json(&request).expect("digest");
        let record = operation_record(
            "op-1".to_owned(),
            "move",
            "work".to_owned(),
            payload_json,
            payload_sha256.clone(),
            now(),
        );
        let review = operation_review(&record, now());
        for expected in [
            "操作：移动邮件（move）",
            "邮箱：INBOX",
            "邮件 UID：42（UIDVALIDITY 7）",
            "目标邮箱：",
            payload_sha256.as_str(),
            "计划：op-1",
        ] {
            assert!(review.message.contains(expected), "missing {expected}");
        }
        assert_eq!(review.approve_label, APPROVE_OPERATION_LABEL);
        let args = osascript_args(&review);
        let separator = args.iter().position(|arg| arg == "--").expect("separator");
        assert!(!args[..separator].join("\n").contains("kirje-pwned"));
    }

    /// Payload that executed `echo PWNED` under the removed quote-only escaping.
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
        assert!(approved_from_reply(
            true,
            "批准发送\n".as_bytes(),
            APPROVE_SEND_LABEL
        ));
        assert!(!approved_from_reply(true, b"", APPROVE_SEND_LABEL));
        assert!(!approved_from_reply(
            true,
            "拒绝\n".as_bytes(),
            APPROVE_SEND_LABEL
        ));
        assert!(!approved_from_reply(
            true,
            "x 批准发送\n".as_bytes(),
            APPROVE_SEND_LABEL
        ));
        assert!(!approved_from_reply(
            false,
            "批准发送\n".as_bytes(),
            APPROVE_SEND_LABEL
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
    fn unsupported_platform_error_is_stable() {
        let error = unsupported_platform_error("kirje send approve p");
        assert_eq!(error.code, MailErrorCode::ApprovalSurfaceUnavailable);
        assert!(!error.retryable);
        assert!(error.message.contains("kirje send approve p"));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_dialog_request_is_rejected() {
        let review = send_review(&plan("s", "b"), now());
        let error = request_dialog_approval(&review, "kirje send approve p").unwrap_err();
        assert_eq!(error.code, MailErrorCode::ApprovalSurfaceUnavailable);
    }
}
