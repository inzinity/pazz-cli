//! When a person must say yes before a broker acts (core-policy §4.1, §4.7): which releases and
//! new entries are asked, what "for this session" covers, and the quiet period after a no. How the
//! question is put (a terminal, a dialog) is the program's; what an answer means is decided here.
use crate::{Code, Coded};
use anyhow::Result;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub enum Approval {
    Deny,
    Once,
    Session,
    /// the dialog timed out: the person may be away, which is not a "no"
    NoAnswer,
}

/// What the agent is told when a dialog times out, so it neither reads it as a "no" nor gives up.
pub const NO_ANSWER: &str = "no answer: the dialog closed unanswered after 5 minutes; ask again when the user is back";

/// After a no, no new question for this long: an agent can't wear the person down with prompts.
const QUIET: Duration = Duration::from_secs(60);

/// One broker's answers so far.
#[derive(Default)]
pub struct Approvals {
    /// Entries (store paths, so environment and scope included) approved "for this session"; a
    /// release of only these needs no new answer.
    approved: Mutex<Vec<String>>,
    quiet_until: Mutex<Option<Instant>>,
}

fn coded(code: Code, msg: &str) -> anyhow::Error {
    Coded(code, msg.into()).into()
}

impl Approvals {
    /// Refuses a new question while the person's last "no" is recent.
    pub fn check_quiet(&self) -> Result<()> {
        if self
            .quiet_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| Instant::now() < t)
        {
            return Err(coded(
                Code::Declined,
                "the user declined a moment ago; wait a minute before asking again",
            ));
        }
        Ok(())
    }

    /// Only a "no" silences asking: no answer (the person away) or no desktop is not one.
    pub fn quiet_after(&self, e: &anyhow::Error) {
        if Code::of(e) == Code::Declined {
            self.set_quiet();
        }
    }

    fn set_quiet(&self) {
        *self.quiet_until.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + QUIET);
    }

    /// Whether the release of `paths` may go ahead. `asks`: this broker asks the person at all;
    /// `protected`: from an opened protected environment, so asked every time and never "for this
    /// session" (invariant: no protected release without a yes, whatever started the broker).
    /// `ask` puts the question, offering "for this session" when given `true`.
    pub fn approve(
        &self,
        asks: bool,
        paths: &[&str],
        protected: bool,
        ask: impl FnOnce(bool) -> Result<Approval>,
    ) -> Result<bool> {
        if !asks {
            if protected {
                return Err(coded(
                    Code::Refused,
                    "a protected environment's release needs the user's approval, and this broker asks for none",
                ));
            }
            return Ok(true);
        }
        // a protected environment's runs inherit shared entries, which may have been allowed for
        // the session elsewhere: they are asked all the same
        if !protected {
            let ok = self.approved.lock().unwrap_or_else(|e| e.into_inner());
            if paths.iter().all(|p| ok.iter().any(|a| a == p)) {
                return Ok(true);
            }
        }
        self.check_quiet()?;
        Ok(match ask(!protected)? {
            Approval::Session => {
                let mut ok = self.approved.lock().unwrap_or_else(|e| e.into_inner());
                ok.extend(paths.iter().map(|p| p.to_string()));
                true
            }
            Approval::Once => true,
            Approval::Deny => {
                self.set_quiet();
                false
            }
            Approval::NoAnswer => return Err(coded(Code::NoAnswer, NO_ANSWER)),
        })
    }

    /// Whether an agent may add a new entry to a protected environment opened to it: asked every
    /// time, never for the rest of the session, and refused where nobody is asked.
    pub fn approve_new(&self, asks: bool, ask: impl FnOnce() -> Result<Approval>) -> Result<bool> {
        if !asks {
            return Err(coded(
                Code::Refused,
                "a new entry in a protected environment needs the user's approval, and this broker asks for none",
            ));
        }
        self.check_quiet()?;
        match ask()? {
            Approval::Once | Approval::Session => Ok(true),
            Approval::Deny => {
                self.set_quiet();
                Ok(false)
            }
            Approval::NoAnswer => Err(coded(Code::NoAnswer, NO_ANSWER)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_no_starts_the_quiet_period_and_for_this_session_is_remembered() {
        let a = Approvals::default();
        let never = |_| -> Result<Approval> { panic!("asked again") };
        assert!(!a.approve(true, &["a"], false, |_| Ok(Approval::Deny)).unwrap());
        let e = a.approve(true, &["a"], false, never).unwrap_err();
        assert!(e.to_string().contains("declined a moment ago"), "{e}");
        *a.quiet_until.lock().unwrap() = None;
        assert!(
            a.approve(true, &["a"], false, |session_ok| {
                assert!(session_ok);
                Ok(Approval::Session)
            })
            .unwrap()
        );
        assert!(a.approve(true, &["a"], false, never).unwrap());
        // a protected environment's release is asked even of entries allowed for the session
        assert!(
            a.approve(true, &["a"], true, |session_ok| {
                assert!(!session_ok);
                Ok(Approval::Once)
            })
            .unwrap()
        );
    }

    #[test]
    fn a_broker_that_asks_nothing_releases_nothing_protected_and_adds_nothing_to_it() {
        let a = Approvals::default();
        let never = |_| -> Result<Approval> { panic!("asked") };
        assert!(a.approve(false, &["a"], false, never).unwrap());
        let e = a.approve(false, &["a"], true, never).unwrap_err();
        assert_eq!(Code::of(&e), Code::Refused);
        let e = a.approve_new(false, || panic!("asked")).unwrap_err();
        assert_eq!(Code::of(&e), Code::Refused);
    }

    #[test]
    fn no_answer_is_not_a_no() {
        let a = Approvals::default();
        let e = a.approve_new(true, || Ok(Approval::NoAnswer)).unwrap_err();
        assert_eq!(Code::of(&e), Code::NoAnswer);
        a.check_quiet().unwrap();
        a.quiet_after(&coded(Code::NoAnswer, "x"));
        a.check_quiet().unwrap();
        a.quiet_after(&coded(Code::Declined, "x"));
        assert!(a.check_quiet().is_err());
    }
}
