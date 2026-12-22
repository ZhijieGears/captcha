//! Requests put together, and answers taken apart.

use std::net::{IpAddr, Ipv6Addr};

use http::{HeaderValue, Method, Request, Response, StatusCode};
use jiff::Timestamp;
use serde_json::Value;

use crate::error::Error;
use crate::online::{Answer, Ask, Passed, Said, Why};

/// What we call ourselves.
const AGENT: &str = concat!("captcha/", env!("CARGO_PKG_VERSION"));
/// How long an answer may be.
const ANSWER: usize = 1024 * 1024;

pub(crate) fn post(
    address: &str,
    headers: &[(&'static str, &str)],
    body: String,
) -> Result<Request<Vec<u8>>, Error> {
    let mut out = Request::builder()
        .method(Method::POST)
        .uri(address)
        .header("accept", "application/json")
        .header("user-agent", AGENT);
    for (name, value) in headers {
        let mut value = HeaderValue::from_str(value).map_err(|_| Error::BadKey("key"))?;
        // So that it is not shown when somebody prints the request.
        value.set_sensitive(matches!(
            *name,
            "authorization" | "x-api-key" | "x-goog-api-key"
        ));
        out = out.header(*name, value);
    }
    out.body(body.into_bytes())
        .map_err(|_| Error::BadKey("key"))
}

pub(crate) const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");
pub(crate) const JSON: (&str, &str) = ("content-type", "application/json; charset=utf-8");

/// As a form is sent: empty ones are left out, everything but letters, digits and `-._~` is `%20`.
pub(crate) fn form(fields: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (name, value) in fields.iter().filter(|f| !f.1.is_empty()) {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(name);
        out.push('=');
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(byte));
            } else {
                let digit = |n: u8| char::from_digit(u32::from(n), 16).unwrap_or('0');
                out.push('%');
                out.push(digit(byte >> 4).to_ascii_uppercase());
                out.push(digit(byte & 15).to_ascii_uppercase());
            }
        }
    }
    out
}

/// A key: letters, digits and signs.
pub(crate) fn key(text: &str, name: &'static str) -> Result<(), Error> {
    if text.is_empty() || text.len() > 500 || !text.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::BadKey(name));
    }
    Ok(())
}

/// What a service can check besides the token.
#[derive(Default)]
pub(crate) struct Can {
    pub(crate) action: bool,
    pub(crate) hosts: bool,
    pub(crate) score: bool,
    pub(crate) agent: bool,
    /// The longest token.
    pub(crate) token: usize,
}

/// Whether it can be asked like this.
pub(crate) fn check(ask: &Ask, can: &Can) -> Result<(), Error> {
    if ask.token.trim().is_empty() || ask.token.len() > can.token {
        return Err(Error::BadField("token"));
    }
    if !ask.ip.is_empty() && ask.ip.parse::<IpAddr>().is_err() {
        return Err(Error::BadField("ip"));
    }
    if !can.action && !ask.action.is_empty() {
        return Err(Error::NotOffered("action"));
    }
    if ask.action.len() > 100 {
        return Err(Error::BadField("action"));
    }
    if !can.hosts && !ask.hosts.is_empty() {
        return Err(Error::NotOffered("hosts"));
    }
    if !ask.hosts.iter().all(|h| is_host(h)) {
        return Err(Error::BadField("hosts"));
    }
    if !(0.0..=1.0).contains(&ask.least) {
        return Err(Error::BadField("least"));
    }
    if !can.score && ask.least > 0.0 {
        return Err(Error::NotOffered("least"));
    }
    if !can.agent && !ask.agent.is_empty() {
        return Err(Error::NotOffered("agent"));
    }
    if ask.agent.len() > 4000 {
        return Err(Error::BadField("agent"));
    }
    Ok(())
}

/// A host as a service names it: without a port, a dot at the end or a star. Anything else would never be the same, and nobody would pass.
fn is_host(text: &str) -> bool {
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner.strip_suffix(']').unwrap_or("");
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    let part = |part: &str| {
        let letter = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        !part.is_empty() && part.bytes().all(letter)
    };
    text.split('.').all(part)
}

/// A token in one piece.
pub(crate) fn plain(ask: &Ask) -> Result<&str, Error> {
    let token = ask.token.trim();
    if token.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(token)
    } else {
        Err(Error::BadField("token"))
    }
}

/// The JSON in an answer. Without any it is not known.
pub(crate) fn read(answer: &Response<Vec<u8>>) -> Result<Value, Answer> {
    if answer.body().len() > ANSWER {
        return Err(unknown("too_large", ""));
    }
    let value = serde_json::from_slice::<Value>(answer.body());
    match value {
        Ok(value) if value.is_object() => Ok(value),
        _ if answer.status() != StatusCode::OK => Err(unknown(answer.status().as_str(), "")),
        _ => Err(unknown("damaged", "")),
    }
}

/// Whether the service itself is in trouble.
pub(crate) fn down(answer: &Response<Vec<u8>>) -> bool {
    answer.status().is_server_error() || answer.status() == StatusCode::TOO_MANY_REQUESTS
}

/// A refusal which gives no reason: of a service in trouble it is none.
pub(crate) fn bare(answer: &Response<Vec<u8>>, codes: &[String]) -> Option<Answer> {
    let silent = codes.is_empty() && down(answer);
    silent.then(|| unknown(answer.status().as_str(), ""))
}

pub(crate) fn unknown(code: &str, text: &str) -> Answer {
    Answer::Unknown(said(code, text))
}

pub(crate) fn said(code: &str, text: &str) -> Said {
    let short = |text: &str| text.chars().take(1000).collect();
    Said {
        code: short(code),
        text: short(text),
    }
}

/// It says yes: that counts only if all went well, and if it is for what we asked about.
pub(crate) fn passed(answer: &Response<Vec<u8>>, ask: &Ask, passed: Passed) -> Answer {
    if answer.status() != StatusCode::OK {
        return unknown(answer.status().as_str(), "");
    }
    let elsewhere = |code, what: &str| Answer::Failed(Why::Elsewhere, said(code, what));
    if !ask.action.is_empty() && ask.action != passed.action {
        return elsewhere("action", &passed.action);
    }
    if !ask.hosts.is_empty()
        && !ask
            .hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&passed.host))
    {
        return elsewhere("host", &passed.host);
    }
    match passed.score {
        None if ask.least > 0.0 => Answer::Broken(said("no_score", "")),
        Some(score) if score < ask.least => {
            Answer::Failed(Why::Robot, said("score", &score.to_string()))
        }
        _ => Answer::Passed(passed),
    }
}

/// A value in a JSON value, by names with `/` between.
pub(crate) fn find<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('/').try_fold(value, |v, name| v.get(name))
}

/// A text; empty if there is none. Numbers count, too.
pub(crate) fn text(value: &Value, path: &str) -> String {
    match find(value, path) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

/// The texts in a list.
pub(crate) fn texts(value: &Value, path: &str) -> Vec<String> {
    let list = find(value, path).and_then(Value::as_array);
    let list = list.map_or(&[][..], Vec::as_slice).iter();
    list.filter_map(Value::as_str).map(str::to_owned).collect()
}

pub(crate) fn time(value: &Value, path: &str) -> Option<Timestamp> {
    text(value, path).parse().ok()
}
