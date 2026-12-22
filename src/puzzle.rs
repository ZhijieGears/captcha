//! Sums the browser has to work out before a form is taken: the proof of work of ALTCHA, version 2, so that its widget (MIT) does the work.
//!
//! The browser tries numbers from 0 up until one gives a key that begins as we said. We know the number: it is drawn from the random bytes with our secret, so that nobody can tell it in advance.

use std::num::NonZeroU32;

use aws_lc_rs::hmac::{HMAC_SHA256, Key, sign, verify};
use aws_lc_rs::pbkdf2::{PBKDF2_HMAC_SHA256, derive};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use serde_json::{Map, Value};

use crate::error::Error;
use crate::hex::{hex, unhex};

/// How many bytes of the key the browser must find.
const PREFIX: usize = 16;
/// How long the text from the browser may be: ours has less than 1200 letters.
const LONGEST: usize = 4096;

/// How hard a puzzle is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Effort {
    /// What has to be worked out in each try.
    pub kind: Kind,
    /// How many tries it takes **on average**: at least one, at most twice as many. All of them take the browser time, only one of them you.
    pub tries: u32,
    /// How many seconds there are from the making to the check: reading and filling in the form is part of it. 60 to 86,400.
    pub seconds: u32,
}

impl Default for Effort {
    /// 2000 tries at 5000 rounds of PBKDF2, for 30 minutes.
    fn default() -> Self {
        Self {
            kind: Kind::Rounds(5000),
            tries: 2000,
            seconds: 1800,
        }
    }
}

/// What has to be worked out in each try.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// PBKDF2 with SHA-256 and so many rounds, 1000 to 1,000,000: every browser has it built in, and graphics cards are good at it.
    Rounds(u32),
    /// Argon2id with so many KiB of memory, 1024 to 262,144, once over it: graphics cards are not much better at it than a telephone. The page has to load a file of the widget for it.
    #[cfg(feature = "memory")]
    Memory(u32),
}

/// Makes puzzles and checks what the browser found. Keeps nothing but its secret.
#[derive(Clone)]
pub struct Puzzles {
    secret: Key,
}

impl std::fmt::Debug for Puzzles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Puzzles")
    }
}

/// A puzzle that was solved.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Solved {
    /// Its number, 32 letters and digits. **Store it until `until` and take each only once**: otherwise one solution opens the door again and again.
    pub id: String,
    /// When it was made: somebody who sends a form a second later did not read it.
    pub made: Timestamp,
    /// Until when it can be used.
    pub until: Timestamp,
}

/// Why it is not solved. In every case the answer to the visitor is the same: let them try again with a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Unsolved {
    /// Nothing was sent: the form without the widget.
    Missing,
    /// This is not what the widget sends.
    Damaged,
    /// Not made by us, made with another secret, for another purpose, or changed.
    Forged,
    /// It was too long ago.
    Old,
    /// The result is wrong.
    Wrong,
}

impl Unsolved {
    /// What it is called: never changes once published.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Damaged => "damaged",
            Self::Forged => "forged",
            Self::Old => "old",
            Self::Wrong => "wrong",
        }
    }
}

impl std::fmt::Display for Unsolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Unsolved {}

/// What a puzzle says, all of it signed.
struct Sheet {
    kind: Kind,
    /// Seconds since 1970.
    made: i64,
    until: i64,
    nonce: [u8; 16],
    salt: [u8; 16],
    prefix: [u8; PREFIX],
    /// Of the whole key, so that we need not work it out again.
    key: [u8; 32],
}

impl Puzzles {
    /// With a secret of 32 bytes or more: random ones, the same on all your servers.
    pub fn new(secret: &[u8]) -> Result<Self, Error> {
        if !(32..=1024).contains(&secret.len()) {
            return Err(Error::BadKey("secret"));
        }
        Ok(Self {
            secret: Key::new(HMAC_SHA256, secret),
        })
    }

    /// A new puzzle: the JSON the widget asks for.
    ///
    /// `purpose` is what it can be used for, such as `sign-up`; with the address of the visitor in it, nobody else can use it. It is not in the JSON. `random` are 32 bytes from a good source, new each time.
    ///
    /// This takes as long as one try of the browser: a millisecond or so.
    pub fn make(
        &self,
        purpose: &str,
        effort: &Effort,
        now: Timestamp,
        random: &[u8; 32],
    ) -> Result<String, Error> {
        if purpose.len() > 1000 {
            return Err(Error::BadField("purpose"));
        }
        if !(1..=10_000_000).contains(&effort.tries) {
            return Err(Error::BadField("tries"));
        }
        if !(60..=86_400).contains(&effort.seconds) {
            return Err(Error::BadField("seconds"));
        }
        effort.kind.check()?;
        let made = now.as_second();
        let (mut nonce, mut salt) = ([0; 16], [0; 16]);
        let (first, second) = random.split_at(16);
        nonce.copy_from_slice(first);
        salt.copy_from_slice(second);
        let mut sheet = Sheet {
            kind: effort.kind,
            made,
            until: made + i64::from(effort.seconds),
            nonce,
            salt,
            prefix: [0; PREFIX],
            key: [0; 32],
        };
        // The number to be found: every one from 1 to twice the tries is as likely as any other, so that it does not help to begin elsewhere.
        let drawn = self.with("number", random);
        let drawn = drawn.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b));
        let number = u32::try_from(1 + drawn % (u64::from(effort.tries) * 2)).unwrap_or(1);
        let key = sheet.kind.key(&sheet.nonce, &sheet.salt, number)?;
        sheet.prefix.copy_from_slice(key.split_at(PREFIX).0);
        sheet.key = self.with("key", &key);
        let text = sheet.text();
        let signature = hex(sign(&self.seal(purpose), text.as_bytes()).as_ref());
        Ok(format!(
            r#"{{"parameters":{text},"signature":"{signature}"}}"#
        ))
    }

    /// Whether what the widget sent, in the field `altcha` of the form, solves a puzzle made for this purpose.
    ///
    /// It takes some microseconds, however hard the puzzle was. Then look whether [`Solved::id`] was used before.
    pub fn check(&self, purpose: &str, sent: &str, now: Timestamp) -> Result<Solved, Unsolved> {
        if sent.is_empty() {
            return Err(Unsolved::Missing);
        }
        if sent.len() > LONGEST {
            return Err(Unsolved::Damaged);
        }
        let sent = STANDARD.decode(sent).map_err(|_| Unsolved::Damaged)?;
        let sent = serde_json::from_slice::<Value>(&sent).map_err(|_| Unsolved::Damaged)?;
        let (sheet, signature, found) = read(&sent).ok_or(Unsolved::Damaged)?;
        verify(&self.seal(purpose), sheet.text().as_bytes(), &signature)
            .map_err(|_| Unsolved::Forged)?;
        let time = |second| Timestamp::from_second(second).map_err(|_| Unsolved::Damaged);
        let (made, until) = (time(sheet.made)?, time(sheet.until)?);
        // To the fraction of a second: from then on nobody need remember the number.
        if now > until {
            return Err(Unsolved::Old);
        }
        let mut message = b"key\0".to_vec();
        message.extend_from_slice(&found);
        verify(&self.secret, &message, &sheet.key).map_err(|_| Unsolved::Wrong)?;
        Ok(Solved {
            id: hex(&sheet.nonce),
            made,
            until,
        })
    }

    fn with(&self, what: &str, bytes: &[u8]) -> [u8; 32] {
        let mut message = format!("{what}\0").into_bytes();
        message.extend_from_slice(bytes);
        let mut out = [0; 32];
        out.copy_from_slice(sign(&self.secret, &message).as_ref());
        out
    }

    /// What puzzles for one purpose are signed with.
    fn seal(&self, purpose: &str) -> Key {
        Key::new(HMAC_SHA256, &self.with("purpose", purpose.as_bytes()))
    }
}

impl Kind {
    fn check(self) -> Result<(), Error> {
        match self {
            Self::Rounds(rounds) if (1000..=1_000_000).contains(&rounds) => Ok(()),
            Self::Rounds(_) => Err(Error::BadField("rounds")),
            #[cfg(feature = "memory")]
            Self::Memory(kib) if (1024..=262_144).contains(&kib) => Ok(()),
            #[cfg(feature = "memory")]
            Self::Memory(_) => Err(Error::BadField("memory")),
        }
    }

    /// What the number gives.
    fn key(self, nonce: &[u8; 16], salt: &[u8; 16], number: u32) -> Result<[u8; 32], Error> {
        let mut password = nonce.to_vec();
        password.extend_from_slice(&number.to_be_bytes());
        let mut key = [0; 32];
        match self {
            Self::Rounds(rounds) => {
                let rounds = NonZeroU32::new(rounds).ok_or(Error::BadField("rounds"))?;
                derive(PBKDF2_HMAC_SHA256, rounds, salt, &password, &mut key);
            }
            #[cfg(feature = "memory")]
            Self::Memory(kib) => {
                use argon2::{Algorithm, Argon2, Params, Version};
                let params =
                    Params::new(kib, 1, 1, Some(32)).map_err(|_| Error::BadField("memory"))?;
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into(&password, salt, &mut key)
                    .map_err(|_| Error::BadField("memory"))?;
            }
        }
        Ok(key)
    }
}

impl Sheet {
    /// As it is signed and sent: the names in the order of the alphabet.
    fn text(&self) -> String {
        let (algorithm, cost, memory, lanes) = match self.kind {
            Kind::Rounds(rounds) => ("PBKDF2/SHA-256", rounds, String::new(), ""),
            #[cfg(feature = "memory")]
            Kind::Memory(kib) => (
                "ARGON2ID",
                1,
                format!(r#""memoryCost":{kib},"#),
                r#""parallelism":1,"#,
            ),
        };
        format!(
            r#"{{"algorithm":"{algorithm}","cost":{cost},"data":{{"made":{}}},"expiresAt":{},"keyLength":32,"keyPrefix":"{}","keySignature":"{}",{memory}"nonce":"{}",{lanes}"salt":"{}"}}"#,
            self.made,
            self.until,
            hex(&self.prefix),
            hex(&self.key),
            hex(&self.nonce),
            hex(&self.salt),
        )
    }

    /// Everything that is in it, and nothing else may be.
    fn read(value: &Value) -> Option<Self> {
        let fields = value.as_object()?;
        let text = |name: &str| fields.get(name)?.as_str();
        let number = |name: &str| u32::try_from(fields.get(name)?.as_u64()?).ok();
        let (kind, count) = match text("algorithm")? {
            "PBKDF2/SHA-256" => (Kind::Rounds(number("cost")?), 9),
            #[cfg(feature = "memory")]
            "ARGON2ID" if number("cost")? == 1 && number("parallelism")? == 1 => {
                (Kind::Memory(number("memoryCost")?), 11)
            }
            _ => return None,
        };
        let data = fields.get("data")?.as_object()?;
        if fields.len() != count || data.len() != 1 || number("keyLength")? != 32 {
            return None;
        }
        Some(Self {
            kind,
            made: data.get("made")?.as_i64()?,
            until: fields.get("expiresAt")?.as_i64()?,
            nonce: unhex(text("nonce")?)?,
            salt: unhex(text("salt")?)?,
            prefix: unhex(text("keyPrefix")?)?,
            key: unhex(text("keySignature")?)?,
        })
    }
}

/// The puzzle, its signature, and the key that was found.
fn read(sent: &Value) -> Option<(Sheet, [u8; 32], [u8; 32])> {
    let puzzle = sent.get("challenge")?;
    Some((
        Sheet::read(puzzle.get("parameters")?)?,
        unhex(puzzle.get("signature")?.as_str()?)?,
        unhex(sent.get("solution")?.get("derivedKey")?.as_str()?)?,
    ))
}

/// Does what the browser does: for your own programs that send a form, and for tests. `Ok(None)` if `most` tries were not enough; twice [`Effort::tries`] always are.
///
/// It takes a minute or more for what a browser does in some seconds, as it works on one core only.
pub fn solve(puzzle: &str, most: u32) -> Result<Option<String>, Error> {
    let bad = || Error::BadField("puzzle");
    if puzzle.len() > LONGEST {
        return Err(bad());
    }
    let puzzle = serde_json::from_str::<Value>(puzzle).map_err(|_| bad())?;
    let sheet = puzzle
        .get("parameters")
        .and_then(Sheet::read)
        .ok_or_else(bad)?;
    sheet.kind.check()?;
    for number in 0..=most {
        let key = sheet.kind.key(&sheet.nonce, &sheet.salt, number)?;
        if key.starts_with(&sheet.prefix) {
            let solution = Map::from_iter([
                ("counter".to_owned(), Value::from(number)),
                ("derivedKey".to_owned(), Value::from(hex(&key))),
            ]);
            let sent = Map::from_iter([
                ("challenge".to_owned(), puzzle),
                ("solution".to_owned(), Value::from(solution)),
            ]);
            return Ok(Some(STANDARD.encode(Value::from(sent).to_string())));
        }
    }
    Ok(None)
}
