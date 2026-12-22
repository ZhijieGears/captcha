use http::{Request, Response};
use serde_json::{Map, Value};

use crate::error::Error;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{
    Can, JSON, check, down, find, key, passed, plain, post, read, said, text, time, unknown,
};

const CAN: Can = Can {
    action: false,
    hosts: true,
    score: false,
    agent: false,
    token: 16 * 1024,
};

/// What the dashboard of Friendly Captcha shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FriendlyKeys {
    /// The API key.
    pub key: String,
    /// The key the page uses: tokens made with another one do not pass.
    pub site: String,
    /// Whether it shall stay within the European Union. The page must then use that address, too.
    pub europe: bool,
}

/// Friendly Captcha, version 2.
#[derive(Clone)]
pub struct Friendly(FriendlyKeys);

impl std::fmt::Debug for Friendly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Friendly({})", self.0.site)
    }
}

impl Friendly {
    /// With your keys.
    pub fn new(keys: &FriendlyKeys) -> Result<Self, Error> {
        key(&keys.key, "key")?;
        key(&keys.site, "site")?;
        Ok(Self(keys.clone()))
    }
}

impl Provider for Friendly {
    fn name(&self) -> &'static str {
        "friendly"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        if !ask.ip.is_empty() {
            return Err(Error::NotOffered("ip"));
        }
        let body = Value::from(Map::from_iter([
            ("response".to_owned(), Value::from(plain(ask)?)),
            ("sitekey".to_owned(), Value::from(self.0.site.as_str())),
        ]));
        let region = if self.0.europe { "eu" } else { "global" };
        post(
            &format!("https://{region}.frcapi.com/api/v2/captcha/siteverify"),
            &[JSON, ("x-api-key", self.0.key.as_str())],
            body.to_string(),
        )
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        match find(&value, "success") {
            Some(Value::Bool(true)) => {
                // `https://example.com:8080`
                let origin = text(&value, "data/challenge/origin");
                let host = origin.split_once("://").map_or(origin.as_str(), |o| o.1);
                let end = host.rfind(':').filter(|at| !host[*at..].contains(']'));
                return passed(
                    answer,
                    ask,
                    Passed {
                        host: host
                            .get(..end.unwrap_or(host.len()))
                            .unwrap_or("")
                            .to_owned(),
                        at: time(&value, "data/challenge/timestamp"),
                        ..Passed::default()
                    },
                );
            }
            Some(Value::Bool(false)) => {}
            _ => return unknown("damaged", ""),
        }
        let code = text(&value, "error/error_code");
        let said = said(&code, &text(&value, "error/detail"));
        match code.as_str() {
            "response_invalid" => Answer::Failed(Why::Robot, said),
            "response_missing" => Answer::Failed(Why::Damaged, said),
            "response_timeout" => Answer::Failed(Why::Old, said),
            "response_duplicate" => Answer::Failed(Why::Used, said),
            _ if down(answer) => Answer::Unknown(said),
            // A new reason to refuse what the visitor sent.
            _ if code.starts_with("response_") => Answer::Failed(Why::Robot, said),
            _ => Answer::Broken(said),
        }
    }
}
