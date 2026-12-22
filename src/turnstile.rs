use http::{Request, Response};
use serde_json::Value;

use crate::error::Error;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{
    Can, FORM, bare, check, find, form, key, passed, plain, post, read, said, text, texts, time,
    unknown,
};

const CAN: Can = Can {
    action: true,
    hosts: true,
    score: false,
    agent: false,
    token: 2048,
};

/// What the console of Cloudflare shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TurnstileKeys {
    /// The secret key of the widget.
    pub secret: String,
    /// Whether it is a widget for mainland China, on the network of its partner there.
    pub china: bool,
}

/// Cloudflare Turnstile.
#[derive(Clone)]
pub struct Turnstile(TurnstileKeys);

impl std::fmt::Debug for Turnstile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Turnstile")
    }
}

impl Turnstile {
    /// With your key.
    pub fn new(keys: &TurnstileKeys) -> Result<Self, Error> {
        key(&keys.secret, "secret")?;
        Ok(Self(keys.clone()))
    }
}

impl Provider for Turnstile {
    fn name(&self) -> &'static str {
        "turnstile"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        let again = ask.random.as_str();
        let uuid = |(at, byte): (usize, u8)| match at {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        };
        if !again.is_empty() && !(again.len() == 36 && again.bytes().enumerate().all(uuid)) {
            return Err(Error::BadField("random"));
        }
        let host = if self.0.china {
            "challenges.cloudflare-cn.com"
        } else {
            "challenges.cloudflare.com"
        };
        let body = form(&[
            ("secret", &self.0.secret),
            ("response", plain(ask)?),
            ("remoteip", &ask.ip),
            ("idempotency_key", again),
        ]);
        post(
            &format!("https://{host}/turnstile/v0/siteverify"),
            &[FORM],
            body,
        )
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        let codes = texts(&value, "error-codes");
        match find(&value, "success") {
            Some(Value::Bool(true)) => {
                let mut notes = codes;
                // With such a key everybody passes.
                let test = "result_with_testing_key";
                if find(&value, "metadata").and_then(|m| m.get(test)) == Some(&Value::Bool(true)) {
                    notes.push(test.to_owned());
                }
                return passed(
                    answer,
                    ask,
                    Passed {
                        action: text(&value, "action"),
                        host: text(&value, "hostname"),
                        at: time(&value, "challenge_ts"),
                        notes,
                        ..Passed::default()
                    },
                );
            }
            Some(Value::Bool(false)) => {}
            _ => return unknown("damaged", ""),
        }
        if let Some(other) = bare(answer, &codes) {
            return other;
        }
        // Our own fault counts first, wherever it stands.
        let ours = |code: &&String| code.ends_with("-input-secret");
        let first = codes.iter().find(ours).or(codes.first());
        let first = first.map_or("", String::as_str);
        let said = said(first, &codes.join(", "));
        match first {
            "invalid-input-response" | "missing-input-response" | "bad-request" => {
                Answer::Failed(Why::Damaged, said)
            }
            // It does not say which of both.
            "timeout-or-duplicate" => Answer::Failed(Why::Used, said),
            "missing-input-secret" | "invalid-input-secret" => Answer::Broken(said),
            "internal-error" => Answer::Unknown(said),
            _ => Answer::Failed(Why::Robot, said),
        }
    }
}
