use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};
use http::{Request, Response, StatusCode};
use serde_json::Value;

use crate::error::Error;
use crate::hex::hex;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{
    Can, FORM, check, down, find, form, key, passed, post, read, said, text, unknown,
};

const CAN: Can = Can {
    action: false,
    hosts: false,
    score: false,
    agent: false,
    token: 64 * 1024,
};

/// What the console of Alibaba Cloud shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AliyunKeys {
    /// `AccessKey ID`, of a user with the right `AliyunYundunAFSFullAccess` only.
    pub id: String,
    /// `AccessKey Secret`.
    pub secret: String,
    /// The number of the scene the page uses (场景 ID): tokens for another one do not pass.
    pub scene: String,
    /// Whether it is served from Singapore (`sgp` in the page), not from Shanghai (`cn`).
    pub singapore: bool,
}

/// Captcha 2.0 by Alibaba Cloud.
#[derive(Clone)]
pub struct Aliyun(AliyunKeys);

impl std::fmt::Debug for Aliyun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Aliyun({})", self.0.scene)
    }
}

impl Aliyun {
    /// With your keys.
    pub fn new(keys: &AliyunKeys) -> Result<Self, Error> {
        key(&keys.id, "id")?;
        key(&keys.secret, "secret")?;
        key(&keys.scene, "scene")?;
        Ok(Self(keys.clone()))
    }
}

impl Provider for Aliyun {
    fn name(&self) -> &'static str {
        "aliyun"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        if !ask.ip.is_empty() {
            return Err(Error::NotOffered("ip"));
        }
        if ask.now.as_second() == 0 {
            return Err(Error::BadField("now"));
        }
        let fine = ask
            .random
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !(16..=64).contains(&ask.random.len()) || !fine {
            return Err(Error::BadField("random"));
        }
        // They want it unchanged, whatever it is.
        let body = form(&[
            ("CaptchaVerifyParam", &ask.token),
            ("SceneId", &self.0.scene),
        ]);
        let host = if self.0.singapore {
            "captcha.ap-southeast-1.aliyuncs.com"
        } else {
            "captcha.cn-shanghai.aliyuncs.com"
        };
        let hash = hex(digest(&SHA256, body.as_bytes()).as_ref());
        let now = ask.now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
        let headers = [
            FORM,
            ("host", host),
            ("x-acs-action", "VerifyIntelligentCaptcha"),
            ("x-acs-content-sha256", hash.as_str()),
            ("x-acs-date", now.as_str()),
            ("x-acs-signature-nonce", ask.random.as_str()),
            ("x-acs-version", "2023-03-05"),
        ];
        let who = authorize(&self.0.id, &self.0.secret, &headers, &hash);
        let mut all = vec![("authorization", who.as_str())];
        // The host is in the address.
        all.extend(headers.into_iter().filter(|h| h.0 != "host"));
        post(&format!("https://{host}/"), &all, body)
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        let code = text(&value, "Code");
        let result = find(&value, "Result/VerifyResult").and_then(Value::as_bool);
        let Some(result) = result.filter(|_| answer.status() == StatusCode::OK) else {
            let said = said(&code, &text(&value, "Message"));
            return match code.as_str() {
                "" => unknown("damaged", ""),
                "MissingParameter" | "InvalidParameter" => Answer::Failed(Why::Damaged, said),
                "InternalError" => Answer::Unknown(said),
                _ if down(answer) || code.starts_with("Throttling") => Answer::Unknown(said),
                _ => Answer::Broken(said),
            };
        };
        let code = text(&value, "Result/VerifyCode");
        let said = said(&code, &text(&value, "Message"));
        if result {
            // Above what was paid for it lets everybody in without a look.
            // And a yes with the code of a no is neither.
            if code == "T002" || !code.starts_with('T') {
                return Answer::Unknown(said);
            }
            return passed(
                answer,
                ask,
                Passed {
                    notes: vec![code],
                    ..Passed::default()
                },
            );
        }
        let why = match code.as_str() {
            "F002" | "F003" | "F013" => Why::Damaged,
            "F005" | "F006" | "F012" | "F020" => Why::Elsewhere,
            "F008" | "F018" => Why::Used,
            "F014" | "F019" => Why::Old,
            _ => Why::Robot,
        };
        Answer::Failed(why, said)
    }
}

/// `ACS3-HMAC-SHA256`; the headers in the order of their names.
fn authorize(id: &str, secret: &str, headers: &[(&str, &str)], body: &str) -> String {
    let lines: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let names: Vec<&str> = headers.iter().map(|h| h.0).collect();
    let names = names.join(";");
    let whole = format!("POST\n/\n\n{lines}\n{names}\n{body}");
    let whole = hex(digest(&SHA256, whole.as_bytes()).as_ref());
    let by = Key::new(HMAC_SHA256, secret.as_bytes());
    let signature = sign(&by, format!("ACS3-HMAC-SHA256\n{whole}").as_bytes());
    let signature = hex(signature.as_ref());
    format!("ACS3-HMAC-SHA256 Credential={id},SignedHeaders={names},Signature={signature}")
}
