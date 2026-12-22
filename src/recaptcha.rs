use http::{Request, Response, StatusCode};
use serde_json::{Map, Value};

use crate::error::Error;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{
    Can, JSON, check, down, find, key, passed, plain, post, read, said, text, texts, time, unknown,
};

const CAN: Can = Can {
    action: true,
    hosts: true,
    score: true,
    agent: true,
    token: 64 * 1024,
};

/// What the console of Google Cloud shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RecaptchaKeys {
    /// The number or name of the project.
    pub project: String,
    /// An API key that may do nothing but call the reCAPTCHA Enterprise API.
    pub key: String,
    /// The key the page uses.
    pub site: String,
}

/// reCAPTCHA by Google Cloud, by assessments.
#[derive(Clone)]
pub struct Recaptcha(RecaptchaKeys);

impl std::fmt::Debug for Recaptcha {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Recaptcha({})", self.0.site)
    }
}

impl Recaptcha {
    /// With your keys.
    pub fn new(keys: &RecaptchaKeys) -> Result<Self, Error> {
        let fine = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'.');
        if keys.project.is_empty() || !keys.project.bytes().all(fine) {
            return Err(Error::BadKey("project"));
        }
        key(&keys.key, "key")?;
        key(&keys.site, "site")?;
        Ok(Self(keys.clone()))
    }
}

impl Provider for Recaptcha {
    fn name(&self) -> &'static str {
        "recaptcha"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        let fields = [
            ("token", plain(ask)?),
            ("siteKey", &self.0.site),
            ("userAgent", &ask.agent),
            ("userIpAddress", &ask.ip),
            ("expectedAction", &ask.action),
        ];
        let fields = fields.into_iter().filter(|(_, value)| !value.is_empty());
        let event: Map<String, Value> = fields.map(|(n, v)| (n.to_owned(), v.into())).collect();
        let body = Value::from(Map::from_iter([("event".to_owned(), event.into())]));
        post(
            &format!(
                "https://recaptchaenterprise.googleapis.com/v1/projects/{}/assessments",
                self.0.project
            ),
            &[JSON, ("x-goog-api-key", self.0.key.as_str())],
            body.to_string(),
        )
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        if answer.status() != StatusCode::OK {
            let said = said(
                &text(&value, "error/status"),
                &text(&value, "error/message"),
            );
            return if down(answer) {
                Answer::Unknown(said)
            } else {
                Answer::Broken(said)
            };
        }
        let token = |name: &str| text(&value, &format!("tokenProperties/{name}"));
        match find(&value, "tokenProperties/valid") {
            // The token is real, but what they solved was wrong or looked suspicious.
            Some(Value::Bool(true)) if text(&value, "riskAnalysis/challenge") == "FAILED" => {
                Answer::Failed(Why::Robot, said("challenge", "FAILED"))
            }
            Some(Value::Bool(true)) => passed(
                answer,
                ask,
                Passed {
                    // What is 0 may be left out.
                    score: find(&value, "riskAnalysis").map(|risk| {
                        let score = find(risk, "score").and_then(Value::as_f64);
                        // 0.9 comes as 0.8999999761581421.
                        (score.unwrap_or(0.0).clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0
                    }),
                    // It does not tell capitals from small letters.
                    action: Some(token("action"))
                        .filter(|a| !a.eq_ignore_ascii_case(&ask.action))
                        .unwrap_or_else(|| ask.action.clone()),
                    host: token("hostname"),
                    at: time(&value, "tokenProperties/createTime"),
                    notes: texts(&value, "riskAnalysis/reasons"),
                },
            ),
            // A `false` may be left out, too.
            Some(Value::Bool(false)) | None if find(&value, "tokenProperties").is_some() => {
                let reason = token("invalidReason");
                let why = match reason.as_str() {
                    "EXPIRED" => Why::Old,
                    "DUPE" => Why::Used,
                    "MALFORMED" | "MISSING" | "BROWSER_ERROR" => Why::Damaged,
                    "UNEXPECTED_ACTION" | "KEY_MISMATCH" | "DOMAIN_MISMATCH" => Why::Elsewhere,
                    _ => Why::Robot,
                };
                Answer::Failed(why, said(&reason, ""))
            }
            _ => unknown("damaged", ""),
        }
    }
}
