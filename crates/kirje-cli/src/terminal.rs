//! Human-presence checks for CLI actions that must not be driven by an agent.

use std::io::{self, IsTerminal as _};

use kirje_core::{MailError, MailErrorCode};

/// The interactive surface used to confirm security-sensitive changes.
///
/// Review text goes to stderr; stdout stays reserved for the JSON envelope.
pub trait HumanTerminal {
    /// Whether both stdin and stderr are attached to a terminal.
    fn is_interactive(&self) -> bool;
    /// Show review text to the human.
    fn show(&self, text: &str);
    /// Read one line typed by the human without echoing it to stdout.
    ///
    /// # Errors
    ///
    /// Returns a stable error when the terminal cannot be read.
    fn prompt(&self, prompt: &str) -> Result<String, MailError>;
}

/// The process terminal.
pub struct SystemTerminal;

impl HumanTerminal for SystemTerminal {
    fn is_interactive(&self) -> bool {
        io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    fn show(&self, text: &str) {
        eprintln!("{text}");
    }

    fn prompt(&self, prompt: &str) -> Result<String, MailError> {
        rpassword::prompt_password(prompt).map_err(|_| {
            MailError::new(
                MailErrorCode::HumanPresenceRequired,
                "cannot read confirmation from the terminal",
                false,
            )
        })
    }
}

/// Fail with `human_presence_required` unless a human terminal is attached.
///
/// # Errors
///
/// Returns [`MailErrorCode::HumanPresenceRequired`] outside an interactive terminal.
pub fn require_human_presence(
    terminal: &dyn HumanTerminal,
    action: &str,
) -> Result<(), MailError> {
    if terminal.is_interactive() {
        Ok(())
    } else {
        Err(MailError::new(
            MailErrorCode::HumanPresenceRequired,
            format!(
                "{action} requires an interactive terminal on stdin and stderr; run it yourself, not through an agent or a pipe"
            ),
            false,
        ))
    }
}

/// Require the human to type `expected` exactly.
///
/// # Errors
///
/// Returns [`MailErrorCode::InvalidInput`] when the typed value differs.
pub fn confirm_typed(
    terminal: &dyn HumanTerminal,
    prompt: &str,
    expected: &str,
    mismatch: &str,
) -> Result<(), MailError> {
    let typed = terminal.prompt(prompt)?;
    if typed.trim() == expected {
        Ok(())
    } else {
        Err(MailError::invalid_input(mismatch))
    }
}

#[cfg(test)]
pub mod fake {
    use std::{cell::RefCell, collections::VecDeque};

    use super::{HumanTerminal, MailError};

    pub struct FakeTerminal {
        pub interactive: bool,
        pub answers: RefCell<VecDeque<String>>,
        pub shown: RefCell<Vec<String>>,
        pub prompts: RefCell<Vec<String>>,
    }

    impl FakeTerminal {
        pub fn new(interactive: bool, answers: &[&str]) -> Self {
            Self {
                interactive,
                answers: RefCell::new(answers.iter().map(|value| (*value).to_owned()).collect()),
                shown: RefCell::new(Vec::new()),
                prompts: RefCell::new(Vec::new()),
            }
        }
    }

    impl HumanTerminal for FakeTerminal {
        fn is_interactive(&self) -> bool {
            self.interactive
        }

        fn show(&self, text: &str) {
            self.shown.borrow_mut().push(text.to_owned());
        }

        fn prompt(&self, prompt: &str) -> Result<String, MailError> {
            self.prompts.borrow_mut().push(prompt.to_owned());
            Ok(self.answers.borrow_mut().pop_front().unwrap_or_default())
        }
    }
}
