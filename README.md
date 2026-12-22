# captcha

Keeps robots from forms: sign-up, log-in, codes by SMS, comments, contact. For programs written in Rust.

- **Puzzles** (feature `puzzle`): the browser has to work something out before you take the form. The visitor sees a tick that sets itself, or nothing at all. No service, no cookie, nothing about anybody goes anywhere. In the page the free widget of [ALTCHA](https://github.com/altcha-org/altcha) (MIT) does the work.
- **Services** that tell people from robots, if puzzles are not enough: **Cloudflare Turnstile**, **hCaptcha**, **reCAPTCHA**, **Friendly Captcha**, and in China **GeeTest** (极验), **Alibaba Cloud** (阿里云验证码 2.0), **Tencent Cloud** (腾讯云验证码), all with the same two functions.

**What a puzzle does and does not do.** It makes every form cost a second of a computer. That stops the simple programs that fill in every form they find, and makes ten thousand forms dear. It does not tell a person from a program: a robot that runs a browser passes, too, and somebody with graphics cards passes often. Against people who want something of yours in particular (tickets, vouchers, SMS at your cost) limit how often one address, one telephone number and all together may do it, and add a service.

Nothing is sent, stored or drawn here: no network, file, clock, thread or random source is used; the time and random bytes come from you. The same input gives the same output. There is no `unsafe` code in this crate.

```toml
[dependencies]
captcha = { git = "https://github.com/ZhijieGears/captcha", tag = "v0.1.0", features = ["puzzle"] }
jiff = "1.1" # times
http = "1.6" # only with a service
```

Features: `puzzle`, `memory` (puzzles that need memory, too), `turnstile`, `hcaptcha`, `recaptcha`, `friendly`, `geetest`, `aliyun`, `tencent`.

## Puzzles

```rust
use captcha::{Effort, Puzzles, Unsolved, solve};
# use jiff::{Timestamp, ToSpan};

// Make it once: 32 random bytes or more, the same on all your servers, kept like a password.
let puzzles = Puzzles::new(b"an example: 32 random bytes here")?;
# let (now, random): (Timestamp, [u8; 32]) = ("2026-12-22T10:00:00Z".parse().unwrap(), [7; 32]);

// 1. The widget asks for a puzzle: GET /challenge. Answer with this JSON, and `cache-control: no-store`.
let json = puzzles.make("sign-up", &Effort::default(), now, &random)?; // `random`: 32 new bytes each time
# let json = puzzles.make("sign-up", &Effort { tries: 5, ..Effort::default() }, now, &random)?;

// 2. The form arrives, with what the widget found in the field `altcha`.
let sent = solve(&json, 4000)?.unwrap(); // here we do the work of the browser
# let now = now + 40.seconds();
match puzzles.check("sign-up", &sent, now) {
    Ok(solved) => {
        // 3. Each only once: store `solved.id` with `solved.until`, in a table with a unique key; if it is there already, refuse.
        assert_eq!(solved.id.len(), 32);
        // Who sends a form after two seconds has not read it.
        assert_eq!(now.duration_since(solved.made).as_secs(), 40);
    }
    Err(Unsolved::Old) => { /* the form was open for too long: keep what was typed, let them send it again */ }
    Err(_why) => { /* the same; count how often for one address */ }
}
assert_eq!(puzzles.check("log-in", &sent, now), Err(Unsolved::Forged)); // it was for something else
# Ok::<(), captcha::Error>(())
```

**In the page**: `npm install altcha` (3.9.1 was tried), then

```html
<script type="module">import "altcha";</script>
<form method="post">
  ...
  <altcha-widget challenge="/challenge" auto="onfocus"></altcha-widget>
</form>
```

It puts a hidden field `altcha` into the form. `auto="onfocus"` begins when somebody clicks into the form, so that it is done before they are; `display="invisible"` shows nothing. It needs HTTPS (or `localhost`) and JavaScript, speaks 50 languages, and fetches a new puzzle when the old one is out of date. After a form was refused, call `reset()` on it: each solution is good for one form.

**Without step 3 one solution opens the door until it is out of date, as often as somebody likes.** Delete numbers after `until`. Limit how often one address may ask for a puzzle: making one takes as long as one try of the browser.

`purpose` is not in the JSON; at the check it must be the same letter by letter, else `Forged`. With the address of the visitor in it (`"sign-up 192.0.2.1"`) a solution cannot be worked out elsewhere and handed on; but a telephone changes its address between Wi-Fi and mobile.

`Effort { kind, tries, seconds }`; `seconds` (60 to 86,400) is the time from making to checking.

| `kind` | | making | browser, on average | at most |
|---|---|---|---|---|
| `Kind::Rounds(5000)`, `tries: 2000` (default, 30 minutes) | PBKDF2 with SHA-256, 1000 to 1,000,000 rounds | 0.7 ms | 1.1 s | 2.1 s |
| `Kind::Memory(16384)`, `tries: 50` | Argon2id over so many KiB, 1024 to 262,144 | 13 ms, 16 MB | 0.9 s | 1.7 s |

Measured with Chromium on a laptop; a cheap telephone takes some times as long. `tries` is the average, 1 to 10,000,000; the number to be found is anywhere from 1 to twice that. Twice the `tries` are twice the time for the browser and nothing more for you: give more to an address that asks often. Graphics cards are very good at `Rounds` and not at `Memory` (feature `memory`), for which the page needs one more file: `$altcha.algorithms.set("ARGON2ID", () => new Worker("/altcha/workers/argon2id.js", { type: "module" }))`, from `dist/workers` of the package. A check takes 25 microseconds, whatever the puzzle was.

`Unsolved`: `Missing` (the field is empty), `Damaged` (not from the widget), `Forged` (not made with this secret and purpose, or changed), `Old`, `Wrong`; `code()` gives them in small letters. To change the secret: make with the new one, and check with the old one, too, what the new one calls `Forged`, for as long as `seconds`. `solve(&json, most)` is for tests and for your own programs that send a form; `None` if `most` tries were not enough. It works on one core.

## Services

```rust
# #[cfg(feature = "turnstile")] {
use captcha::{Answer, Ask, Error, Provider, Turnstile, TurnstileKeys, Why};
use http::Response;

let turnstile = Turnstile::new(&TurnstileKeys { secret: "1x0000000000000000000000000000000AA".into(), china: false })?; // make it once

let ask = Ask {
    token: "from the field cf-turnstile-response".replace(' ', "-"),
    ip: "192.0.2.1".into(),            // of the visitor
    action: "sign-up".into(),          // must be what the page said
    hosts: vec!["www.example.com".into()], // the token must come from there
    ..Ask::default()
};
let request = match turnstile.ask(&ask) { // http::Request<Vec<u8>>: send it, wait 5 seconds at most
    Ok(request) => request,
    Err(Error::BadField("token")) => todo!("nothing was sent, or no token: do not let them in"),
    Err(error) => return Err(error),
};
assert_eq!(request.uri(), "https://challenges.cloudflare.com/turnstile/v0/siteverify");

let answer = Response::new(br#"{"success":true,"hostname":"www.example.com","action":"sign-up","error-codes":[]}"#.to_vec());
match turnstile.said(&ask, &answer) {
    Answer::Passed(passed) => assert_eq!(passed.host, "www.example.com"), // let them in
    Answer::Failed(Why::Used | Why::Old, _said) => { /* let the page ask again and send a new token */ }
    Answer::Failed(_why, _said) => { /* the same; count how often for one address */ }
    Answer::Broken(_said) => { /* your keys or your account: call somebody */ }
    Answer::Unknown(_said) => { /* the service has trouble: ask again */ }
}
# }
# Ok::<(), captcha::Error>(())
```

**`Broken`, `Unknown`, and no answer at all** say nothing about the visitor. Decide beforehand whether people get in meanwhile: yes for a comment, no where a robot costs you money. What a visitor can bring about with a bad token is always `Failed`, never one of these two. The other way round, a wrong key of yours looks like `Failed(Elsewhere)` with Tencent and `Failed(Damaged)` with GeeTest: if nobody passes, look at your keys.

`Provider` has `name()`, `ask(&ask)` and `said(&ask, &answer)`; `Box<dyn Provider>` works. A token is good for one question: with a second one the answer is `Used`.

| | keys | from the page, for `Ask::token` | also checks | good for |
|---|---|---|---|---|
| `Turnstile` | `TurnstileKeys { secret, china }` | field `cf-turnstile-response` | `ip`, `action`, `hosts` | 5 min |
| `HCaptcha` | `HCaptchaKeys { secret, site }` | field `h-captcha-response` | `ip`, `least` (Enterprise) | 2 min |
| `Recaptcha` | `RecaptchaKeys { project, key, site }` | field `g-recaptcha-response`, or what `grecaptcha.enterprise.execute` gives | `ip`, `action`, `hosts`, `least`, `agent` | 2 min |
| `Friendly` | `FriendlyKeys { key, site, europe }` | field `frc-captcha-response` | `hosts` | |
| `GeeTest` | `GeeTestKeys { id, key }` | `JSON.stringify(captcha.getValidate())` | | |
| `Aliyun` | `AliyunKeys { id, secret, scene, singapore }` | `captchaVerifyParam`, unchanged | needs `now`, `random` | 90 s |
| `Tencent` | `TencentKeys { id, secret, app, app_secret }` | `JSON.stringify(res)` with `ticket` and `randstr` | needs `ip`, `now` | 5 min |

What a service cannot check is `NotOffered` when you ask for it, never left out silently. `site` is the key the page uses: a token made with another one does not pass. `Ask`:

- `least`: the least score, 0 to 1, where 1 is surely a person (that of hCaptcha is turned round for this). reCAPTCHA without `least` lets in everybody whose token is real, robots with a score of 0.1, too: **set it**, 0.5 to begin with. If you set it and the service gives no score, it is `Broken` with the code `no_score`.
- `agent`: the `user-agent` of the visitor. `now`: the time. `random`: 16 to 64 letters and digits, new for each request; with Turnstile a UUID, or empty: with the same UUID you may ask about a token once more.

`Passed { score, action, host, at, notes }`: what the service does not say is empty. `Why`: `Robot`, `Old`, `Used`, `Damaged`, `Elsewhere`. Turnstile has one code for `Old` and `Used`: it is `Used` here. `Said { code, text }` are the words of the service, for your log; `damaged`, `too_large`, `action`, `host`, `score` and `no_score` are ours.

Alibaba Cloud lets everybody pass without a look when there are more questions in a second than were paid for (`T002`): that is `Unknown` here, not `Passed`. Tencent gives code 21 also for tickets which the page makes up by itself when it cannot reach them (`trerror_…`); as anybody can make those up, it is `Robot`.

**Never tried with a real account**: the requests and answers were built by the published documents (reCAPTCHA by its `.proto`, Alibaba and Tencent by the source of their own libraries). The signature of Tencent is checked against its published example. Cloudflare and hCaptcha publish keys for tests that always pass or always fail: begin with those.

Not here: the older reCAPTCHA with `siteverify` (Google wants new programs to use what is here), puzzles with pictures or sounds, GeeTest 3, the paid server of ALTCHA.

## Errors

From making a puzzle or a request; what somebody sent is `Unsolved` or `Answer`.

| `Error` | `code()` | |
|---|---|---|
| `BadKey(which)` | `bad_key` | a key or secret cannot be right |
| `BadField(which)` | `bad_field` | something else cannot be so; `BadField("token")` comes from the visitor |
| `NotOffered(what)` | `not_offered` | this service cannot check that |

`Error` and `Unsolved` are `Copy` and `std::error::Error`. What holds a secret does not show it with `{:?}`; `TurnstileKeys` and the like cannot be printed at all. Everything else is `Clone`, `Debug` and `PartialEq`; `Ask`, `Passed`, `Said`, `Effort` and the keys have a `Default`.

Apache-2.0.
