use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};
use http::{Request, Response};
use serde_json::Value;

use crate::error::Error;
use crate::hex::hex;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{Can, FORM, check, form, key, passed, post, read, said, text, unknown};

const CAN: Can = Can {
    action: false,
    hosts: false,
    score: false,
    agent: false,
    token: 16 * 1024,
};

/// What the dashboard of GeeTest shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GeeTestKeys {
    /// The ID the page uses, `captcha_id`.
    pub id: String,
    /// The key, `captcha_key`.
    pub key: String,
}

/// GeeTest, version 4.
#[derive(Clone)]
pub struct GeeTest(GeeTestKeys);

impl std::fmt::Debug for GeeTest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GeeTest({})", self.0.id)
    }
}

impl GeeTest {
    /// With your keys.
    pub fn new(keys: &GeeTestKeys) -> Result<Self, Error> {
        key(&keys.id, "id")?;
        key(&keys.key, "key")?;
        if !keys.id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::BadKey("id"));
        }
        Ok(Self(keys.clone()))
    }
}

impl Provider for GeeTest {
    fn name(&self) -> &'static str {
        "geetest"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        if !ask.ip.is_empty() {
            return Err(Error::NotOffered("ip"));
        }
        let bad = || Error::BadField("token");
        let token = serde_json::from_str::<Value>(&ask.token).map_err(|_| bad())?;
        let part = |name: &str| Some(text(&token, name)).filter(|t| !t.is_empty());
        let lot = part("lot_number").ok_or_else(bad)?;
        let by = Key::new(HMAC_SHA256, self.0.key.as_bytes());
        let signature = hex(sign(&by, lot.as_bytes()).as_ref());
        let body = form(&[
            ("lot_number", &lot),
            ("captcha_output", &part("captcha_output").ok_or_else(bad)?),
            ("pass_token", &part("pass_token").ok_or_else(bad)?),
            ("gen_time", &part("gen_time").ok_or_else(bad)?),
            ("sign_token", &signature),
        ]);
        let address = format!(
            "https://gcaptcha4.geetest.com/validate?captcha_id={}",
            self.0.id
        );
        post(&address, &[FORM], body)
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        let reason = text(&value, "reason");
        let fine = text(&value, "status") == "success";
        match text(&value, "result").as_str() {
            "success" if fine => {
                let notes = Some(reason).filter(|r| !r.is_empty());
                return passed(
                    answer,
                    ask,
                    Passed {
                        notes: notes.into_iter().collect(),
                        ..Passed::default()
                    },
                );
            }
            "fail" => {
                let why = if reason.contains("expire") {
                    Why::Old
                } else if reason.contains("used") {
                    Why::Used
                } else {
                    Why::Robot
                };
                return Answer::Failed(why, said("fail", &reason));
            }
            _ => {}
        }
        let code = text(&value, "code");
        if code.is_empty() {
            return unknown("damaged", "");
        }
        let said = said(&code, &text(&value, "msg"));
        let why = match code.as_str() {
            // The id: it is missing, not one, unknown, deleted, or paused.
            "-50101" | "-50102" | "-50103" | "-50104" | "-50105" => return Answer::Broken(said),
            "-50003" | "-50308" => Why::Used,
            "-50301" | "-50305" => Why::Old,
            // It refuses the parts of the token: anybody can send such. A wrong key looks the same.
            _ => Why::Damaged,
        };
        Answer::Failed(why, said)
    }
}
