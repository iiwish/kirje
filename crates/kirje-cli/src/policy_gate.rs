//! Human-presence gate for account policy changes.
//!
//! Tightening a policy is always allowed. Any change that grants a permission
//! the current policy does not grant requires the human at an interactive
//! terminal to type the account id.

use kirje_core::{AccountPolicy, MailError, MailErrorCode};

use crate::terminal::{HumanTerminal, confirm_typed, require_human_presence};

/// Confirm a policy replacement with the human when it widens permissions.
///
/// # Errors
///
/// Returns [`MailErrorCode::HumanPresenceRequired`] outside a terminal, or
/// [`MailErrorCode::InvalidInput`] when the confirmation does not match.
pub fn confirm_policy_change(
    terminal: &dyn HumanTerminal,
    current: &AccountPolicy,
    next: &AccountPolicy,
) -> Result<(), MailError> {
    if !next.widens(current) {
        return Ok(());
    }
    require_human_presence(terminal, "widening an account policy")?;
    let render = |policy: &AccountPolicy| {
        serde_json::to_string_pretty(policy).map_err(|_| {
            MailError::new(MailErrorCode::Internal, "cannot render policy", false)
        })
    };
    terminal.show(&format!(
        "This change grants agents more remote-write permission for account '{}'.\nCurrent policy:\n{}\nNew policy:\n{}",
        next.account_id,
        render(current)?,
        render(next)?,
    ));
    confirm_typed(
        terminal,
        &format!(
            "Type account id '{}' to widen its policy: ",
            next.account_id
        ),
        &next.account_id,
        "policy confirmation did not match the account id",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal::fake::FakeTerminal;

    #[test]
    fn tightening_never_prompts() {
        let terminal = FakeTerminal::new(false, &[]);
        confirm_policy_change(
            &terminal,
            &AccountPolicy::default_governed("work"),
            &AccountPolicy::default_read_only("work"),
        )
        .expect("tightening is allowed without a terminal");
        assert!(terminal.prompts.borrow().is_empty());
    }

    #[test]
    fn widening_without_terminal_is_rejected_with_stable_code() {
        let terminal = FakeTerminal::new(false, &["work"]);
        let error = confirm_policy_change(
            &terminal,
            &AccountPolicy::default_read_only("work"),
            &AccountPolicy::default_governed("work"),
        )
        .unwrap_err();
        assert_eq!(error.code, MailErrorCode::HumanPresenceRequired);
        assert!(!error.retryable);
        assert!(terminal.prompts.borrow().is_empty());
    }

    #[test]
    fn widening_requires_the_exact_account_id() {
        let terminal = FakeTerminal::new(true, &["yes"]);
        let error = confirm_policy_change(
            &terminal,
            &AccountPolicy::default_read_only("work"),
            &AccountPolicy::default_governed("work"),
        )
        .unwrap_err();
        assert_eq!(error.code, MailErrorCode::InvalidInput);

        let terminal = FakeTerminal::new(true, &["work"]);
        confirm_policy_change(
            &terminal,
            &AccountPolicy::default_read_only("work"),
            &AccountPolicy::default_governed("work"),
        )
        .expect("confirmed");
        let shown = terminal.shown.borrow().join("\n");
        assert!(shown.contains("\"allow_remote_write\": true"));
        assert!(shown.contains("\"allow_remote_write\": false"));
    }
}
