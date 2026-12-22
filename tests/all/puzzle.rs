use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use captcha::{Effort, Error, Kind, Puzzles, Unsolved, solve};
use jiff::{Timestamp, ToSpan};

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fn puzzles() -> Puzzles {
    Puzzles::new(SECRET).unwrap()
}

fn now() -> Timestamp {
    "2026-12-22T10:00:00.7Z".parse().unwrap()
}

fn easy() -> Effort {
    Effort {
        kind: Kind::Rounds(1000),
        tries: 20,
        seconds: 600,
    }
}

fn kinds() -> Vec<Kind> {
    vec![
        Kind::Rounds(1000),
        #[cfg(feature = "memory")]
        Kind::Memory(1024),
    ]
}

/// What a browser sent, with something changed in it.
fn changed(sent: &str, from: &str, to: &str) -> String {
    let text = String::from_utf8(STANDARD.decode(sent).unwrap()).unwrap();
    assert!(text.contains(from), "{from} in {text}");
    STANDARD.encode(text.replacen(from, to, 1))
}

#[test]
fn there_and_back() {
    for (kind, random) in kinds().into_iter().zip([[7; 32], [8; 32]]) {
        let effort = Effort { kind, ..easy() };
        let puzzle = puzzles().make("sign-up", &effort, now(), &random).unwrap();
        assert_eq!(
            puzzle,
            puzzles().make("sign-up", &effort, now(), &random).unwrap()
        );
        assert!(!puzzle.contains("sign-up"));
        let sent = solve(&puzzle, 40).unwrap().unwrap();
        let solved = puzzles().check("sign-up", &sent, now()).unwrap();
        assert_eq!(
            solved.id,
            if random[0] == 7 { "07" } else { "08" }.repeat(16)
        );
        assert_eq!(solved.made.to_string(), "2026-12-22T10:00:00Z");
        assert_eq!(solved.until.to_string(), "2026-12-22T10:10:00Z");

        let check = |purpose: &str, minutes: i64| {
            puzzles().check(purpose, &sent, now() + minutes.minutes())
        };
        assert!(check("sign-up", 9).is_ok());
        assert_eq!(check("sign-up", 11), Err(Unsolved::Old));
        assert_eq!(check("log-in", 0), Err(Unsolved::Forged));
        let other = Puzzles::new(&[1; 32]).unwrap();
        assert_eq!(other.check("sign-up", &sent, now()), Err(Unsolved::Forged));
    }
}

/// What version 3.9.1 of the widget sent from Chromium.
#[test]
fn the_real_widget() {
    let sent = include_str!("rounds.txt");
    let then = "2026-12-22T14:25:00Z".parse().unwrap();
    assert!(
        puzzles().check("test", sent, then).is_ok(),
        "{:?}",
        puzzles().check("test", sent, then)
    );
    #[cfg(feature = "memory")]
    assert!(
        puzzles()
            .check("test", include_str!("memory.txt"), then)
            .is_ok()
    );
}

#[test]
fn nothing_can_be_changed() {
    let puzzle = puzzles().make("a", &easy(), now(), &[9; 32]).unwrap();
    let sent = solve(&puzzle, 40).unwrap().unwrap();
    let check = |sent: &str| puzzles().check("a", sent, now());
    let key = |text: &str| {
        let whole = String::from_utf8(STANDARD.decode(&sent).unwrap()).unwrap();
        let at = whole.find(&format!("\"{text}\":\"")).unwrap() + text.len() + 4;
        whole[at..at + 32].to_owned()
    };
    let secret_half = {
        let whole = String::from_utf8(STANDARD.decode(&sent).unwrap()).unwrap();
        let known = key("derivedKey");
        let at = whole.rfind(&known).unwrap() + 32;
        whole[at..at + 16].to_owned()
    };
    for (from, to, why) in [
        ("\"cost\":1000", "\"cost\":1001", Unsolved::Forged),
        ("\"made\":17979", "\"made\":17978", Unsolved::Forged),
        (
            "\"expiresAt\":17979",
            "\"expiresAt\":27979",
            Unsolved::Forged,
        ),
        (&key("keySignature"), &"0".repeat(32), Unsolved::Forged),
        (&key("nonce"), &"0".repeat(32), Unsolved::Forged),
        (&key("signature"), &"0".repeat(32), Unsolved::Forged),
        // Half of the key is in the puzzle; the other half has to be found.
        (&secret_half, &"0".repeat(16), Unsolved::Wrong),
        ("\"keyLength\":32", "\"keyLength\":16", Unsolved::Damaged),
        (
            "\"keyLength\":32",
            "\"keyLength\":32,\"more\":1",
            Unsolved::Damaged,
        ),
        ("\"data\":{", "\"data\":{\"more\":1,", Unsolved::Damaged),
        ("PBKDF2/SHA-256", "SHA-256", Unsolved::Damaged),
        ("derivedKey", "derived", Unsolved::Damaged),
    ] {
        assert_eq!(check(&changed(&sent, from, to)), Err(why), "{from}");
    }
    // The number found is only for those who want to know: the key says it all.
    assert!(check(&changed(&sent, "\"counter\":", "\"counter\":1")).is_ok());

    assert_eq!(check(""), Err(Unsolved::Missing));
    let long = "A".repeat(5000);
    for bad in ["x", "e30=", "bnVsbA==", "W10=", &sent[1..], &puzzle, &long] {
        assert_eq!(check(bad), Err(Unsolved::Damaged), "{bad}");
    }
    for cut in 0..sent.len() {
        assert!(check(&sent[..cut]).is_err());
        let mut other = sent.clone().into_bytes();
        other[cut] = if other[cut] == b'A' { b'B' } else { b'A' };
        let _ = check(&String::from_utf8(other).unwrap());
    }
}

#[test]
fn as_hard_as_said() {
    // 300 of them: on average 20 tries, none needs more than 40, and the first is no more likely than the last.
    let mut numbers = Vec::new();
    for i in 0..300_u16 {
        let mut random = [0; 32];
        random[..2].copy_from_slice(&i.to_be_bytes());
        let puzzle = puzzles().make("a", &easy(), now(), &random).unwrap();
        let sent = solve(&puzzle, 40).unwrap().unwrap();
        let sent = STANDARD.decode(sent).unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&sent).unwrap();
        numbers.push(sent["solution"]["counter"].as_u64().unwrap());
    }
    let mean = numbers.iter().sum::<u64>() as f64 / 300.0;
    assert!((18.5..22.5).contains(&mean), "{mean}");
    assert!(numbers.iter().all(|n| (1..=40).contains(n)));
    assert!((1..=40).all(|n| numbers.contains(&n)));
}

#[test]
fn what_cannot_be() {
    assert_eq!(Puzzles::new(&[1; 31]).unwrap_err(), Error::BadKey("secret"));
    let make = |purpose: &str, effort: Effort| {
        puzzles()
            .make(purpose, &effort, now(), &[0; 32])
            .unwrap_err()
    };
    assert_eq!(make(&"a".repeat(1001), easy()), Error::BadField("purpose"));
    assert_eq!(
        make("", Effort { tries: 0, ..easy() }),
        Error::BadField("tries")
    );
    assert_eq!(
        make(
            "",
            Effort {
                seconds: 59,
                ..easy()
            }
        ),
        Error::BadField("seconds")
    );
    assert_eq!(
        make(
            "",
            Effort {
                kind: Kind::Rounds(999),
                ..easy()
            }
        ),
        Error::BadField("rounds")
    );
    #[cfg(feature = "memory")]
    assert_eq!(
        make(
            "",
            Effort {
                kind: Kind::Memory(262_145),
                ..easy()
            }
        ),
        Error::BadField("memory")
    );
    let puzzle = puzzles()
        .make(
            "",
            &Effort {
                tries: 1000,
                ..easy()
            },
            now(),
            &[0; 32],
        )
        .unwrap();
    assert_eq!(solve(&puzzle, 0), Ok(None));
    assert_eq!(solve("{}", 5), Err(Error::BadField("puzzle")));
    // One somebody else made cannot keep us busy for ever.
    let slow = puzzle.replace("\"cost\":1000", "\"cost\":4000000000");
    assert_eq!(solve(&slow, 5), Err(Error::BadField("rounds")));
    assert_eq!(format!("{:?}", puzzles()), "Puzzles");
    let codes = [
        Unsolved::Missing,
        Unsolved::Damaged,
        Unsolved::Forged,
        Unsolved::Old,
        Unsolved::Wrong,
    ]
    .map(|u| u.to_string());
    assert_eq!(codes, ["missing", "damaged", "forged", "old", "wrong"]);
    assert_eq!(Error::BadField("tries").to_string(), "bad_field: tries");
}

#[test]
fn not_a_moment_longer() {
    let puzzle = puzzles()
        .make(
            "a",
            &Effort {
                seconds: 60,
                ..easy()
            },
            now(),
            &[3; 32],
        )
        .unwrap();
    let sent = solve(&puzzle, 40).unwrap().unwrap();
    let until = puzzles().check("a", &sent, now()).unwrap().until;
    assert!(puzzles().check("a", &sent, until).is_ok());
    // Whoever forgets the number now must not be shown it again.
    assert_eq!(
        puzzles().check("a", &sent, until + 1.millisecond()),
        Err(Unsolved::Old)
    );
}
