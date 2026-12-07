//! Minimal RFC 7644 §3.4.2.2 attribute filters for the SCIM list endpoints.
//!
//! The grammar implemented here is the subset real IdPs push at a
//! `/Users?filter=` URL: comparisons (`eq`, `ne`, `co`, `sw`, `ew`, `pr`),
//! `and` / `or`, parentheses, and negation. Arithmetic (`gt`/`ge`/`lt`/`le`),
//! date functions and grouping (`[]`) are rejected with a naming error rather
//! than guessed at — a filter this parser does not understand must fail loudly,
//! because returning everything (the old behavior) silently overshares the
//! directory to a client that asked for one row.
//!
//! Evaluation is in Rust over the fetched page, not in SQL: the attributes live
//! in columns and arrays that no generic expression compiler should see, and
//! directory sizes where SCIM is in play filter fine in memory.

use crate::error::{AppError, AppResult};

/// One comparison, or a compound of them.
#[derive(Debug, Clone)]
pub enum Filter {
    /// `attribute op value`; `pr` carries `None`.
    Compare {
        attribute: String,
        op: CompareOp,
        value: Option<String>,
    },
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Co,
    Sw,
    Ew,
    Pr,
}

impl CompareOp {
    fn parse(word: &str) -> Option<CompareOp> {
        match word.to_ascii_lowercase().as_str() {
            "eq" => Some(CompareOp::Eq),
            "ne" => Some(CompareOp::Ne),
            "co" => Some(CompareOp::Co),
            "sw" => Some(CompareOp::Sw),
            "ew" => Some(CompareOp::Ew),
            "pr" => Some(CompareOp::Pr),
            _ => None,
        }
    }
}

struct Tokens {
    parts: Vec<String>,
    pos: usize,
}

impl Tokens {
    fn peek(&self) -> Option<&str> {
        self.parts.get(self.pos).map(String::as_str)
    }
    fn next(&mut self) -> Option<String> {
        let t = self.parts.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
}

/// Tokenises: quoted strings stay whole, parentheses split off, everything else
/// splits on whitespace.
fn tokenize(input: &str) -> AppResult<Tokens> {
    let mut parts = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' => parts.push("(".into()),
            ')' => parts.push(")".into()),
            '"' => {
                let mut s = String::new();
                let mut closed = false;
                while let Some(c2) = chars.next() {
                    if c2 == '"' {
                        closed = true;
                        break;
                    }
                    if c2 == '\\' {
                        if let Some(esc) = chars.next() {
                            s.push(esc);
                        }
                        continue;
                    }
                    s.push(c2);
                }
                if !closed {
                    return Err(AppError::bad_request(
                        "SCIM filter has an unterminated quoted value",
                    ));
                }
                parts.push(format!("\"{s}\""));
            }
            c if c.is_whitespace() => continue,
            c => {
                let mut s = String::from(c);
                while let Some(&c2) = chars.peek() {
                    if c2.is_whitespace() || c2 == '(' || c2 == ')' || c2 == '"' {
                        break;
                    }
                    s.push(c2);
                    chars.next();
                }
                parts.push(s);
            }
        }
    }
    Ok(Tokens { parts, pos: 0 })
}

/// Parses a whole filter expression.
pub fn parse(input: &str) -> AppResult<Filter> {
    let input = input.trim();
    if input.is_empty() {
        return Err(AppError::bad_request("SCIM filter is empty"));
    }
    let mut tokens = tokenize(input)?;
    let filter = parse_or(&mut tokens)?;
    if tokens.peek().is_some() {
        return Err(AppError::bad_request(
            "SCIM filter has trailing tokens after the expression",
        ));
    }
    Ok(filter)
}

/// `or` binds loosest: `a or b and c` reads as `a or (b and c)`, which is the
/// order every SCIM client writes and the RFC's table implies.
fn parse_or(tokens: &mut Tokens) -> AppResult<Filter> {
    let mut left = parse_and(tokens)?;
    while matches!(tokens.peek(), Some(w) if w.eq_ignore_ascii_case("or")) {
        tokens.next();
        let right = parse_and(tokens)?;
        left = Filter::Or(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_and(tokens: &mut Tokens) -> AppResult<Filter> {
    let mut left = parse_atom(tokens)?;
    while matches!(tokens.peek(), Some(w) if w.eq_ignore_ascii_case("and")) {
        tokens.next();
        let right = parse_atom(tokens)?;
        left = Filter::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

fn parse_atom(tokens: &mut Tokens) -> AppResult<Filter> {
    match tokens.next() {
        None => Err(AppError::bad_request("SCIM filter ends mid-expression")),
        Some(w) if w == "(" => {
            let inner = parse_or(tokens)?;
            match tokens.next() {
                Some(c) if c == ")" => Ok(inner),
                _ => Err(AppError::bad_request(
                    "SCIM filter is missing a closing parenthesis",
                )),
            }
        }
        Some(w) if w.eq_ignore_ascii_case("not") => {
            let inner = parse_atom(tokens)?;
            Ok(Filter::Not(Box::new(inner)))
        }
        Some(attribute) => {
            let word = tokens
                .next()
                .ok_or_else(|| AppError::bad_request("SCIM filter ends before the operator"))?;
            // Sub-attributes (`emails.value`, `name.givenName`) resolve to the
            // root attribute: the evaluator matches the column each root maps
            // to. `emails.value` matching the stored address is the reading
            // every client means.
            let root = attribute
                .rsplit(':')
                .next()
                .unwrap_or(attribute.as_str())
                .split(['[', '.'])
                .next()
                .unwrap_or(attribute.as_str())
                .trim()
                .to_ascii_lowercase();

            let Some(op_word) = CompareOp::parse(&word) else {
                return Err(AppError::bad_request(format!(
                    "unsupported SCIM filter operator `{word}` (supported: eq, ne, co, sw, ew, pr; \
                     combinators and/or/not)"
                )));
            };
            if op_word == CompareOp::Pr {
                return Ok(Filter::Compare {
                    attribute: root,
                    op: CompareOp::Pr,
                    value: None,
                });
            }
            let value = tokens
                .next()
                .ok_or_else(|| AppError::bad_request("SCIM filter comparison has no value"))?;
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .map(str::to_string)
                .unwrap_or(value);
            Ok(Filter::Compare {
                attribute: root,
                op: op_word,
                value: Some(value),
            })
        }
    }
}

/// The attribute names the Users evaluator understands, for the error message
/// when something else shows up.
pub const USER_ATTRIBUTES: &[&str] = &["username", "email", "displayname", "active", "externalid"];
pub const GROUP_ATTRIBUTES: &[&str] = &["displayname", "externalid"];

/// The attribute value a Users row presents to a comparison.
pub fn user_attribute<'a>(
    attribute: &str,
    username: Option<&'a str>,
    email: Option<&'a str>,
    display_name: &'a str,
    active: bool,
    external_id: Option<&'a str>,
) -> Option<&'a str> {
    match attribute {
        // RFC 7644 spells it `userName`; comparisons are case-insensitive on
        // the attribute name, and the stored value compares without case
        // because both identifiers are normalised at write time anyway.
        "username" | "username_name" => username,
        "email" | "emails" => email,
        "displayname" => Some(display_name),
        "active" => Some(if active { "true" } else { "false" }),
        "externalid" => external_id,
        _ => None,
    }
}

/// Evaluates the filter against one row's attribute map.
pub fn matches(filter: &Filter, get: &dyn Fn(&str) -> Option<String>) -> bool {
    match filter {
        Filter::Compare {
            attribute,
            op,
            value,
        } => {
            let present = get(attribute);
            match op {
                CompareOp::Pr => present.as_deref().is_some_and(|v| !v.is_empty()),
                // SCIM's core attributes are caseIgnore (RFC 7644 §2.1): an
                // IdP sending "BJensen" means the account stored as
                // "bjensen". Only `co/sw/ew` were case-insensitive before;
                // equality that ignores case is what the spec's clients rely
                // on.
                CompareOp::Eq => present
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case(value.as_deref().unwrap_or_default())),
                CompareOp::Ne => !present
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case(value.as_deref().unwrap_or_default())),
                CompareOp::Co => present
                    .as_deref()
                    .is_some_and(|v| contains_ci(v, value.as_deref().unwrap_or_default())),
                CompareOp::Sw => present.as_deref().is_some_and(|v| {
                    v.to_ascii_lowercase()
                        .starts_with(&value.as_deref().unwrap_or_default().to_ascii_lowercase())
                }),
                CompareOp::Ew => present.as_deref().is_some_and(|v| {
                    v.to_ascii_lowercase()
                        .ends_with(&value.as_deref().unwrap_or_default().to_ascii_lowercase())
                }),
            }
        }
        Filter::And(l, r) => matches(l, get) && matches(r, get),
        Filter::Or(l, r) => matches(l, get) || matches(r, get),
        Filter::Not(inner) => !matches(inner, get),
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval(filter: &str, values: &[(&str, &str)]) -> bool {
        let parsed = parse(filter).expect("parse");
        matches(&parsed, &|attr: &str| {
            values
                .iter()
                .find(|(k, _)| *k == attr)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn comparisons() {
        assert!(eval("userName eq \"bjensen\"", &[("username", "bjensen")]));
        assert!(eval("username eq \"BJensen\"", &[("username", "bjensen")]));
        assert!(!eval("userName eq \"jdoe\"", &[("username", "bjensen")]));
        assert!(eval("userName ne \"jdoe\"", &[("username", "bjensen")]));
        assert!(eval(
            "emails.value co \"@corp.test\"",
            &[("emails", "a@corp.test")]
        ));
        assert!(eval("userName sw \"b\"", &[("username", "bjensen")]));
        assert!(eval("userName ew \"sen\"", &[("username", "bjensen")]));
        assert!(eval("emails pr", &[("emails", "a@x")]));
        assert!(!eval("externalId pr", &[]));
    }

    #[test]
    fn combinators_and_parentheses() {
        assert!(eval(
            "userName eq \"a\" and emails pr",
            &[("username", "a"), ("emails", "a@x")]
        ));
        assert!(eval(
            "userName eq \"a\" or userName eq \"b\"",
            &[("username", "b")]
        ));
        // and binds tighter than or
        assert!(eval(
            "userName eq \"zzz\" or userName eq \"a\" and emails pr",
            &[("username", "a"), ("emails", "a@x")]
        ));
        assert!(eval("not (userName eq \"a\")", &[("username", "b")]));
        assert!(eval(
            "(userName eq \"a\" or userName eq \"b\") and emails pr",
            &[("username", "b"), ("emails", "b@x")]
        ));
    }

    #[test]
    fn rejects_garbage_loudly() {
        assert!(parse("").is_err());
        assert!(parse("userName").is_err());
        assert!(
            parse("userName gt \"5\"").is_err(),
            "arithmetic ops unsupported"
        );
        assert!(parse("userName eq").is_err());
        assert!(parse("(userName eq \"a\"").is_err());
        assert!(parse("userName eq \"a\" leftovers").is_err());
        assert!(parse("userName eq \"unterminated").is_err());
    }
}
