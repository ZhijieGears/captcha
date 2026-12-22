use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign};
use http::{Request, Response};
use jiff::Timestamp;
use serde_json::{Map, Value};

use crate::error::Error;
use crate::hex::hex;
use crate::online::{Answer, Ask, Passed, Provider, Why};
use crate::wire::{Can, JSON, check, find, key, passed, post, read, said, text, unknown};

const CAN: Can = Can {
    action: false,
    hosts: false,
    score: false,
    agent: false,
    token: 16 * 1024,
};
const HOST: &str = "captcha.tencentcloudapi.com";

/// What the console of Tencent Cloud shows.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TencentKeys {
    /// `SecretId`, of a user who may do nothing but this.
    pub id: String,
    /// `SecretKey`.
    pub secret: String,
    /// `CaptchaAppId`, which the page uses, too.
    pub app: u64,
    /// `AppSecretKey` of that.
    pub app_secret: String,
}

/// Captcha by Tencent Cloud.
#[derive(Clone)]
pub struct Tencent(TencentKeys);

impl std::fmt::Debug for Tencent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tencent({})", self.0.app)
    }
}

impl Tencent {
    /// With your keys.
    pub fn new(keys: &TencentKeys) -> Result<Self, Error> {
        key(&keys.id, "id")?;
        key(&keys.secret, "secret")?;
        key(&keys.app_secret, "app_secret")?;
        if keys.app == 0 {
            return Err(Error::BadKey("app"));
        }
        Ok(Self(keys.clone()))
    }
}

impl Provider for Tencent {
    fn name(&self) -> &'static str {
        "tencent"
    }

    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error> {
        check(ask, &CAN)?;
        if ask.ip.is_empty() {
            return Err(Error::BadField("ip"));
        }
        if ask.now.as_second() == 0 {
            return Err(Error::BadField("now"));
        }
        let bad = || Error::BadField("token");
        let token = serde_json::from_str::<Value>(&ask.token).map_err(|_| bad())?;
        let part = |name: &str| Some(text(&token, name)).filter(|t| !t.is_empty());
        let body = Value::from(Map::from_iter([
            ("CaptchaType".to_owned(), Value::from(9)),
            ("Ticket".to_owned(), part("ticket").ok_or_else(bad)?.into()),
            (
                "Randstr".to_owned(),
                part("randstr").ok_or_else(bad)?.into(),
            ),
            ("UserIp".to_owned(), ask.ip.as_str().into()),
            ("CaptchaAppId".to_owned(), self.0.app.into()),
            ("AppSecretKey".to_owned(), self.0.app_secret.as_str().into()),
        ]))
        .to_string();
        let who = authorize(&self.0.id, &self.0.secret, HOST, "captcha", &body, ask.now);
        let now = ask.now.as_second().to_string();
        let headers = [
            ("authorization", who.as_str()),
            JSON,
            ("x-tc-action", "DescribeCaptchaResult"),
            ("x-tc-timestamp", now.as_str()),
            ("x-tc-version", "2019-07-22"),
        ];
        post(&format!("https://{HOST}/"), &headers, body)
    }

    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer {
        let value = match read(answer) {
            Ok(value) => value,
            Err(other) => return other,
        };
        if find(&value, "Response/Error").is_some() {
            let code = text(&value, "Response/Error/Code");
            let said = said(&code, &text(&value, "Response/Error/Message"));
            let passing = ["InternalError", "RequestLimitExceeded", "LimitExceeded"];
            return if passing.iter().any(|p| code.starts_with(p)) {
                Answer::Unknown(said)
            } else if code.starts_with("InvalidParameter") || code.starts_with("MissingParameter") {
                Answer::Failed(Why::Damaged, said)
            } else {
                Answer::Broken(said)
            };
        }
        let code = text(&value, "Response/CaptchaCode");
        let said = said(&code, &text(&value, "Response/CaptchaMsg"));
        let why = match code.as_str() {
            "1" if text(&value, "Response/EvilLevel") == "100" => Why::Robot,
            "1" => return passed(answer, ask, Passed::default()),
            "7" | "15" => Why::Damaged,
            "8" => Why::Old,
            "9" => Why::Used,
            // A ticket made for the page of somebody else, or your keys are wrong: it does not say which.
            "16" | "100" => Why::Elsewhere,
            "" => return unknown("damaged", ""),
            // 21 is also for the tickets the page makes up when it cannot reach them; anybody can.
            _ => Why::Robot,
        };
        Answer::Failed(why, said)
    }
}

/// `TC3-HMAC-SHA256`.
fn authorize(
    id: &str,
    secret: &str,
    host: &str,
    service: &str,
    body: &str,
    now: Timestamp,
) -> String {
    let hash = |text: &str| hex(digest(&SHA256, text.as_bytes()).as_ref());
    let whole = format!(
        "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:{host}\n\ncontent-type;host\n{}",
        hash(body)
    );
    let day = now.strftime("%Y-%m-%d").to_string();
    let scope = format!("{day}/{service}/tc3_request");
    let message = format!(
        "TC3-HMAC-SHA256\n{}\n{scope}\n{}",
        now.as_second(),
        hash(&whole)
    );
    let mut key = format!("TC3{secret}").into_bytes();
    for part in [day.as_str(), service, "tc3_request", message.as_str()] {
        let by = Key::new(HMAC_SHA256, &key);
        key = sign(&by, part.as_bytes()).as_ref().to_vec();
    }
    format!(
        "TC3-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders=content-type;host, Signature={}",
        hex(&key)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example in the documentation of Tencent Cloud, which signs with `id` and `secret` here.
    #[test]
    fn signed_as_elsewhere() {
        let body = r#"{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}"#;
        let now = Timestamp::from_second(1_551_113_065).unwrap_or_default();
        let who = authorize("id", "secret", "cvm.tencentcloudapi.com", "cvm", body, now);
        assert!(
            who.ends_with(
                "Signature=34f8bf8d09d5c545c8f872f269503b9c6b2256e837598fc47b341ab9692dd2e1"
            ),
            "{who}"
        );
    }
}
