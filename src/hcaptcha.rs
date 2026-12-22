use http::{Request, Response};
use serde_json::Value;

use crate::error::Error;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{
    Can, FORM, bare, check, find, form, key, passed, plain, post, read, said, text, texts, time,
    unknown,
};

const CAN: Can = Can {
    action: false,
    hosts: false,
    score: true,
    agent: false,
    token: 16 * 1024,
};

/// What the dashboard of hCaptcha shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HCaptchaKeys {
    /// The secret of the account.
    pub secret: String,
    /// The key the page uses: tokens made with another one do not pass.
    pub site: String,
}

/// hCaptcha.
#[derive(Clone)]
pub struct HCaptcha(HCaptchaKeys);

impl std::fmt::Debug for HCaptcha {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HCaptcha({})", self.0.site)
    }
}

impl HCaptcha {
    /// With your keys.
    pub fn new(keys: &HCaptchaKeys) -> Result<Self, Error> {
        key(&keys.secret, "secret")?;
        key(&keys.site, "site")?;
        Ok(Self(keys.clone()))
    }
}

impl Provider for HCaptcha {
    fn name(&self) -> &'static str {
        "hcaptcha"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        let body = form(&[
            ("secret", &self.0.secret),
            ("response", plain(ask)?),
            ("remoteip", &ask.ip),
            ("sitekey", &self.0.site),
        ]);
        post("https://api.hcaptcha.com/siteverify", &[FORM], body)
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        let codes = texts(&value, "error-codes");
        match find(&value, "success") {
            Some(Value::Bool(true)) => {
                let mut notes = texts(&value, "score_reason");
                notes.extend(codes);
                // Theirs is 1 for a robot.
                let score = find(&value, "score").and_then(Value::as_f64);
                return passed(
                    answer,
                    ask,
                    Passed {
                        score: score.map(|s| (1.0 - s).clamp(0.0, 1.0)),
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
            "invalid-input-response" | "missing-input-response" | "bad-request"
            // The token everybody knows from the documentation.
            | "not-using-dummy-passcode" => {
                Answer::Failed(Why::Damaged, said)
            }
            "rate-limited" => Answer::Unknown(said),
            "expired-input-response" => Answer::Failed(Why::Old, said),
            "already-seen-response" => Answer::Failed(Why::Used, said),
            "missing-input-secret"
            | "invalid-input-secret"
            | "sitekey-secret-mismatch"
            | "missing-remoteip"
            | "invalid-remoteip" => Answer::Broken(said),
            _ => Answer::Failed(Why::Robot, said),
        }
    }
}
