//! The mail body builder.
//!
//! Every alert reads the same way, because the reader is under stress and does
//! not want to learn four layouts: what happened, the facts about it (account,
//! address, time), then what to do if it was not them. The structure is the
//! API; the only variation is which facts the caller has.
//!
//! Deliberate limit: facts are typed pairs the caller passes. The audit
//! event's `detail` JSON is never interpolated wholesale — it carries things
//! (scope lists, internal ids) that should not leave the instance in mail.

use crate::notify::catalog::Audience;

/// One message under construction.
pub struct Email {
    subject: String,
    lead: String,
    facts: Vec<(String, String)>,
    advice: String,
    audience: Audience,
}

impl Email {
    pub fn new(subject: impl Into<String>, audience: Audience) -> Self {
        Self {
            subject: subject.into(),
            lead: String::new(),
            facts: Vec::new(),
            advice: String::new(),
            audience,
        }
    }

    /// The first paragraph: one sentence saying what happened.
    pub fn lead(mut self, text: impl Into<String>) -> Self {
        self.lead = text.into();
        self
    }

    /// One `Label: value` line. Callers pass only what the recipient should
    /// see; the builder does not filter.
    pub fn fact(mut self, label: impl Into<String>, value: impl Into<String>) -> Self {
        let value = value.into();
        if !value.trim().is_empty() {
            self.facts.push((label.into(), value));
        }
        self
    }

    /// What the recipient should do if the event was not theirs. Falls back to
    /// a neutral line so no alert ships without one.
    pub fn advice(mut self, text: impl Into<String>) -> Self {
        self.advice = text.into();
        self
    }

    pub fn audience(&self) -> Audience {
        self.audience
    }

    pub fn subject_line(&self) -> &str {
        &self.subject
    }

    /// Plain text, because the relay is generic and the content is short.
    pub fn render(&self) -> String {
        let mut out = String::new();
        if !self.lead.is_empty() {
            out.push_str(&self.lead);
            out.push_str("\n\n");
        }
        for (label, value) in &self.facts {
            out.push_str(label);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
        if !self.facts.is_empty() {
            out.push('\n');
        }
        let advice = if self.advice.is_empty() {
            "If this was you, no action is needed."
        } else {
            self.advice.as_str()
        };
        out.push_str(advice);
        out.push_str(
            "\n\n--\nThis message was sent by Signet because a security alert is enabled for \
             this address. An administrator can switch alerts in Settings -> Security alerts.",
        );
        out
    }
}

/// A short label for an event's timestamp, in the instance's notion of "now".
pub fn now_line() -> String {
    chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string()
}
