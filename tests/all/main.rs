//! Everything in one program: it is linked once.

#[cfg(all(
    feature = "turnstile",
    feature = "hcaptcha",
    feature = "recaptcha",
    feature = "friendly",
    feature = "geetest",
    feature = "aliyun",
    feature = "tencent"
))]
mod online;
#[cfg(feature = "puzzle")]
mod puzzle;
