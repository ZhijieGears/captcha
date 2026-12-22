#![cfg_attr(
    all(
        feature = "memory",
        feature = "turnstile",
        feature = "hcaptcha",
        feature = "recaptcha",
        feature = "friendly",
        feature = "geetest",
        feature = "aliyun",
        feature = "tencent"
    ),
    doc = include_str!("../README.md")
)]
#![cfg_attr(
    not(all(
        feature = "memory",
        feature = "turnstile",
        feature = "hcaptcha",
        feature = "recaptcha",
        feature = "friendly",
        feature = "geetest",
        feature = "aliyun",
        feature = "tencent"
    )),
    doc = "Keeps robots from forms."
)]

mod error;
#[cfg(any(
    feature = "puzzle",
    feature = "geetest",
    feature = "aliyun",
    feature = "tencent"
))]
mod hex;
#[cfg(feature = "online")]
mod online;
#[cfg(feature = "puzzle")]
mod puzzle;
#[cfg(feature = "online")]
#[cfg_attr(
    not(all(feature = "turnstile", feature = "aliyun", feature = "tencent")),
    allow(dead_code, reason = "each service needs only a part")
)]
mod wire;

#[cfg(feature = "aliyun")]
mod aliyun;
#[cfg(feature = "friendly")]
mod friendly;
#[cfg(feature = "geetest")]
mod geetest;
#[cfg(feature = "hcaptcha")]
mod hcaptcha;
#[cfg(feature = "recaptcha")]
mod recaptcha;
#[cfg(feature = "tencent")]
mod tencent;
#[cfg(feature = "turnstile")]
mod turnstile;

#[cfg(feature = "aliyun")]
pub use aliyun::{Aliyun, AliyunKeys};
pub use error::Error;
#[cfg(feature = "friendly")]
pub use friendly::{Friendly, FriendlyKeys};
#[cfg(feature = "geetest")]
pub use geetest::{GeeTest, GeeTestKeys};
#[cfg(feature = "hcaptcha")]
pub use hcaptcha::{HCaptcha, HCaptchaKeys};
#[cfg(feature = "online")]
pub use online::{Answer, Ask, Passed, Provider, Said, Why};
#[cfg(feature = "puzzle")]
pub use puzzle::{Effort, Kind, Puzzles, Solved, Unsolved, solve};
#[cfg(feature = "recaptcha")]
pub use recaptcha::{Recaptcha, RecaptchaKeys};
#[cfg(feature = "tencent")]
pub use tencent::{Tencent, TencentKeys};
#[cfg(feature = "turnstile")]
pub use turnstile::{Turnstile, TurnstileKeys};
