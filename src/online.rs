//! What is asked of a service, and what it says.

use http::{Request, Response};
use jiff::Timestamp;

use crate::error::Error;

/// A service that tells people from robots.
pub trait Provider {
    /// What it is called: `turnstile`, `hcaptcha`, `recaptcha`, `friendly`, `geetest`, `aliyun`, `tencent`.
    fn name(&self) -> &'static str;

    /// Asks whether the token from the page is good. `BadField("token")` if there is none, or it cannot be one: the visitor has not passed.
    fn ask(&self, ask: &Ask) -> Result<Request<Vec<u8>>, Error>;

    /// What it says. Give the same `ask` as before.
    fn said(&self, ask: &Ask, answer: &Response<Vec<u8>>) -> Answer;
}

/// What you want to know.
///
/// `Debug` leaves out the token: until it is checked, whoever has it passes with it.
#[derive(Clone, Default, PartialEq)]
pub struct Ask {
    /// What the page got from the service and sent to you. GeeTest and Tencent give the page an object: send it as JSON.
    pub token: String,
    /// The address of the visitor, IPv4 or IPv6. Better with it; Tencent demands it. Empty is not given.
    pub ip: String,
    /// What the page said the visitor wants to do, such as `sign-up`: a token for something else does not pass. Turnstile and reCAPTCHA only. Empty is not checked.
    pub action: String,
    /// On which of your hosts the token may have been made, such as `www.example.com`: without a port. Turnstile, reCAPTCHA and Friendly Captcha only. Empty is not checked.
    pub hosts: Vec<String>,
    /// The least [`Passed::score`] with which somebody passes, 0 to 1; 0 is not checked. reCAPTCHA (0.5 is usual) and hCaptcha Enterprise only.
    pub least: f64,
    /// The `user-agent` of the visitor. reCAPTCHA only.
    pub agent: String,
    /// The time. Alibaba Cloud and Tencent Cloud need it.
    pub now: Timestamp,
    /// 16 to 64 letters and digits nobody can guess, new for each request. Alibaba Cloud needs it. For Turnstile it may be a UUID: with the same you may ask about the same token again.
    pub random: String,
}

impl std::fmt::Debug for Ask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ask")
            .field("ip", &self.ip)
            .field("action", &self.action)
            .field("hosts", &self.hosts)
            .field("least", &self.least)
            .field("agent", &self.agent)
            .field("now", &self.now)
            .field("random", &self.random)
            .finish_non_exhaustive()
    }
}

/// What the service says.
///
/// `Broken` and `Unknown` say nothing about the visitor. Whether to let people in meanwhile is yours to decide: yes where a robot does little harm, no where it costs you money.
#[derive(Clone, Debug, PartialEq)]
#[must_use = "it may be a robot"]
pub enum Answer {
    /// Let them in.
    Passed(Passed),
    /// Do not: let the page ask the service again, and send you a new token.
    Failed(Why, Said),
    /// Your keys, your account or your settings: nobody passes, or everybody, until somebody has put it right.
    Broken(Said),
    /// The service did not say this time. Ask again.
    Unknown(Said),
}

/// Somebody who passed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Passed {
    /// How sure the service is: 1 is a person, 0 a robot. Most do not say.
    pub score: Option<f64>,
    /// What the page said they want to do; empty if not said.
    pub action: String,
    /// On which host the token was made; empty if not said.
    pub host: String,
    /// When they solved it, if said.
    pub at: Option<Timestamp>,
    /// What the service noticed, in its words.
    pub notes: Vec<String>,
}

/// Why somebody does not pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Why {
    /// The service takes them for a robot, or they did not solve it.
    Robot,
    /// The token is too old: a form left open for long.
    Old,
    /// The token was used before: a form sent twice, or a robot.
    Used,
    /// This is no token.
    Damaged,
    /// The token is for something else: another action, another host, another key.
    Elsewhere,
}

impl Why {
    /// What it is called: never changes once published.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Robot => "robot",
            Self::Old => "old",
            Self::Used => "used",
            Self::Damaged => "damaged",
            Self::Elsewhere => "elsewhere",
        }
    }
}

/// What the service said in its own words: for you, not for visitors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Said {
    /// Its code. `damaged`, `too_large`, `action`, `host`, `score`, `challenge` and `no_score` are ours, and the status of an answer without a code, such as `503`.
    pub code: String,
    /// Its text.
    pub text: String,
}
