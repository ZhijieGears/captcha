//! The answers here are written after the documentation of each service.

use captcha::{
    Aliyun, AliyunKeys, Answer, Ask, Error, Friendly, FriendlyKeys, GeeTest, GeeTestKeys, HCaptcha,
    HCaptchaKeys, Passed, Provider, Recaptcha, RecaptchaKeys, Tencent, TencentKeys, Turnstile,
    TurnstileKeys, Why,
};
use http::{Request, Response};

fn answer(status: u16, body: &str) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .body(body.as_bytes().to_vec())
        .unwrap()
}

fn text(request: &Request<Vec<u8>>) -> &str {
    std::str::from_utf8(request.body()).unwrap()
}

fn token(token: &str) -> Ask {
    Ask {
        token: token.into(),
        ..Ask::default()
    }
}

fn turnstile() -> Turnstile {
    Turnstile::new(&TurnstileKeys {
        secret: "s+1".into(),
        china: false,
    })
    .unwrap()
}

fn hcaptcha() -> HCaptcha {
    HCaptcha::new(&HCaptchaKeys {
        secret: "s".into(),
        site: "site-1".into(),
    })
    .unwrap()
}

fn recaptcha() -> Recaptcha {
    Recaptcha::new(&RecaptchaKeys {
        project: "my-project".into(),
        key: "a-key".into(),
        site: "site-1".into(),
    })
    .unwrap()
}

fn friendly() -> Friendly {
    Friendly::new(&FriendlyKeys {
        key: "a-key".into(),
        site: "site-1".into(),
        europe: true,
    })
    .unwrap()
}

fn geetest() -> GeeTest {
    GeeTest::new(&GeeTestKeys {
        id: "647f5ed2ed8acb4be36784e01556bb71".into(),
        key: "a-key".into(),
    })
    .unwrap()
}

fn aliyun() -> Aliyun {
    Aliyun::new(&AliyunKeys {
        id: "id".into(),
        secret: "secret".into(),
        scene: "scene1".into(),
        singapore: false,
    })
    .unwrap()
}

fn tencent() -> Tencent {
    Tencent::new(&TencentKeys {
        id: "id".into(),
        secret: "secret".into(),
        app: 190_000_000,
        app_secret: "app".into(),
    })
    .unwrap()
}

fn passed(answer: Answer) -> Passed {
    match answer {
        Answer::Passed(passed) => passed,
        other => panic!("{other:?}"),
    }
}

/// `why code`, `broken code` or `unknown code`.
fn not(answer: Answer) -> String {
    match answer {
        Answer::Passed(passed) => panic!("{passed:?}"),
        Answer::Failed(why, said) => format!("{} {}", why.code(), said.code),
        Answer::Broken(said) => format!("broken {}", said.code),
        Answer::Unknown(said) => format!("unknown {}", said.code),
    }
}

#[test]
fn by_turnstile() {
    let ask = Ask {
        ip: "2001:db8::1".into(),
        action: "login".into(),
        hosts: vec!["example.com".into()],
        ..token(" 0.a_b-c ")
    };
    let request = turnstile().ask(&ask).unwrap();
    assert_eq!(
        request.uri(),
        "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    );
    assert_eq!(
        request.headers()["content-type"],
        "application/x-www-form-urlencoded"
    );
    assert_eq!(
        text(&request),
        "secret=s%2B1&response=0.a_b-c&remoteip=2001%3Adb8%3A%3A1"
    );
    let yes = r#"{"success":true,"challenge_ts":"2022-02-28T15:14:30.096Z","hostname":"example.com","error-codes":[],"action":"login","cdata":"sessionid-123456789","metadata":{"ephemeral_id":"x:9f78e0ed210960d7693b167e"}}"#;
    let one = passed(turnstile().said(&ask, &answer(200, yes)));
    assert_eq!(
        (one.action.as_str(), one.host.as_str(), one.score),
        ("login", "example.com", None)
    );
    assert_eq!(one.at.unwrap().to_string(), "2022-02-28T15:14:30.096Z");
    assert_eq!(
        not(turnstile().said(&ask, &answer(200, &yes.replace("login", "vote")))),
        "elsewhere action"
    );
    assert_eq!(
        not(turnstile().said(
            &ask,
            &answer(200, &yes.replace("example.com", "example.org"))
        )),
        "elsewhere host"
    );
    let no = |code: &str| {
        not(turnstile().said(
            &ask,
            &answer(
                200,
                &format!(r#"{{"success":false,"error-codes":["{code}"]}}"#),
            ),
        ))
    };
    assert_eq!(
        no("invalid-input-response"),
        "damaged invalid-input-response"
    );
    assert_eq!(no("timeout-or-duplicate"), "used timeout-or-duplicate");
    assert_eq!(no("invalid-input-secret"), "broken invalid-input-secret");
    assert_eq!(no("internal-error"), "unknown internal-error");
    assert_eq!(no("new"), "robot new");

    let again = Ask {
        random: "67e55044-10b1-426f-9247-bb680e5fe0c8".into(),
        ..token("a")
    };
    assert!(
        text(&turnstile().ask(&again).unwrap())
            .ends_with("&idempotency_key=67e55044-10b1-426f-9247-bb680e5fe0c8")
    );
    assert_eq!(
        turnstile()
            .ask(&Ask {
                random: "1".into(),
                ..again
            })
            .unwrap_err(),
        Error::BadField("random")
    );
    let china = Turnstile::new(&TurnstileKeys {
        secret: "s".into(),
        china: true,
    })
    .unwrap();
    assert_eq!(
        china.ask(&token("a")).unwrap().uri().host(),
        Some("challenges.cloudflare-cn.com")
    );
}

#[test]
fn by_hcaptcha() {
    let ask = Ask {
        least: 0.3,
        ip: "192.0.2.1".into(),
        ..token("P1_a")
    };
    let request = hcaptcha().ask(&ask).unwrap();
    assert_eq!(
        text(&request),
        "secret=s&response=P1_a&remoteip=192.0.2.1&sitekey=site-1"
    );
    // Theirs is upside down: 0.9 is a robot.
    let yes = r#"{"success":true,"challenge_ts":"2026-12-22T10:00:00Z","hostname":"example.com","score":0.9,"score_reason":["bot"]}"#;
    assert_eq!(not(hcaptcha().said(&ask, &answer(200, yes))), "robot score");
    let one = passed(hcaptcha().said(&ask, &answer(200, &yes.replace("0.9", "0.25"))));
    assert_eq!((one.score, one.notes), (Some(0.75), vec!["bot".to_owned()]));
    // Without Enterprise there is no score to go by.
    let free = r#"{"success":true,"hostname":"example.com"}"#;
    assert_eq!(
        not(hcaptcha().said(&ask, &answer(200, free))),
        "broken no_score"
    );
    assert!(matches!(
        hcaptcha().said(&token("a"), &answer(200, free)),
        Answer::Passed(_)
    ));
    for (code, what) in [
        ("already-seen-response", "used"),
        ("expired-input-response", "old"),
        ("invalid-input-response", "damaged"),
        ("not-using-dummy-passcode", "damaged"),
        ("sitekey-secret-mismatch", "broken"),
        ("invalid-input-secret", "broken"),
    ] {
        let said = answer(
            200,
            &format!(r#"{{"success":false,"error-codes":["{code}"]}}"#),
        );
        assert_eq!(not(hcaptcha().said(&ask, &said)), format!("{what} {code}"));
    }
}

#[test]
fn by_recaptcha() {
    let ask = Ask {
        action: "Login".into(),
        hosts: vec!["example.com".into()],
        least: 0.5,
        agent: "Mozilla/5.0".into(),
        ..token("t")
    };
    let request = recaptcha().ask(&ask).unwrap();
    assert_eq!(
        request.uri(),
        "https://recaptchaenterprise.googleapis.com/v1/projects/my-project/assessments"
    );
    assert_eq!(request.headers()["x-goog-api-key"], "a-key");
    assert!(!format!("{request:?}").contains("a-key"));
    let sent: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
    assert_eq!(
        sent,
        serde_json::json!({"event": {"token": "t", "siteKey": "site-1", "userAgent": "Mozilla/5.0", "expectedAction": "Login"}})
    );
    let yes = r#"{"name":"projects/1/assessments/b6ac310000000000","event":{},"riskAnalysis":{"score":0.7,"reasons":["LOW_CONFIDENCE_SCORE"]},"tokenProperties":{"valid":true,"hostname":"example.com","action":"login","createTime":"2026-12-22T10:00:00.5Z"}}"#;
    let one = passed(recaptcha().said(&ask, &answer(200, yes)));
    assert_eq!(
        (one.score, one.notes[0].as_str()),
        (Some(0.7), "LOW_CONFIDENCE_SCORE")
    );
    assert_eq!(
        not(recaptcha().said(&ask, &answer(200, &yes.replace("0.7", "0.1")))),
        "robot score"
    );
    assert_eq!(
        not(recaptcha().said(&ask, &answer(200, &yes.replace("\"score\":0.7,", "")))),
        "robot score"
    );
    assert_eq!(
        not(recaptcha().said(&ask, &answer(200, &yes.replace("\"login\"", "\"vote\"")))),
        "elsewhere action"
    );
    for (reason, what) in [
        ("EXPIRED", "old"),
        ("DUPE", "used"),
        ("MALFORMED", "damaged"),
        ("KEY_MISMATCH", "elsewhere"),
        ("NEW", "robot"),
    ] {
        let no = format!(r#"{{"tokenProperties":{{"valid":false,"invalidReason":"{reason}"}}}}"#);
        assert_eq!(
            not(recaptcha().said(&ask, &answer(200, &no))),
            format!("{what} {reason}")
        );
        assert_eq!(
            not(recaptcha().said(&ask, &answer(200, &no.replace("\"valid\":false,", "")))),
            format!("{what} {reason}")
        );
    }
    let error = |status, code: &str| {
        not(recaptcha().said(
            &ask,
            &answer(
                status,
                &format!(r#"{{"error":{{"code":{status},"status":"{code}","message":"m"}}}}"#),
            ),
        ))
    };
    assert_eq!(error(403, "PERMISSION_DENIED"), "broken PERMISSION_DENIED");
    assert_eq!(
        error(429, "RESOURCE_EXHAUSTED"),
        "unknown RESOURCE_EXHAUSTED"
    );
    assert_eq!(error(503, "UNAVAILABLE"), "unknown UNAVAILABLE");
    assert_eq!(
        not(recaptcha().said(&ask, &answer(200, "{}"))),
        "unknown damaged"
    );
}

#[test]
fn by_friendly() {
    let ask = Ask {
        hosts: vec!["example.com".into()],
        ..token("t")
    };
    let request = friendly().ask(&ask).unwrap();
    assert_eq!(
        request.uri(),
        "https://eu.frcapi.com/api/v2/captcha/siteverify"
    );
    assert_eq!(
        (
            request.headers()["x-api-key"].to_str().unwrap(),
            text(&request)
        ),
        ("a-key", r#"{"response":"t","sitekey":"site-1"}"#)
    );
    let yes = r#"{"success":true,"data":{"event_id":"ev_1","challenge":{"timestamp":"2026-02-05T13:01:25Z","origin":"https://example.com"},"risk_intelligence":null}}"#;
    assert_eq!(
        passed(friendly().said(&ask, &answer(200, yes))).host,
        "example.com"
    );
    assert_eq!(
        passed(friendly().said(&ask, &answer(200, &yes.replace(".com\"", ".com:8443\"")))).host,
        "example.com"
    );
    assert_eq!(
        passed(friendly().said(
            &token("t"),
            &answer(200, &yes.replace("example.com", "[::1]"))
        ))
        .host,
        "[::1]"
    );
    assert_eq!(
        not(friendly().said(
            &ask,
            &answer(200, &yes.replace("example.com", "example.com.evil.example"))
        )),
        "elsewhere host"
    );
    for (status, code, what) in [
        (200, "response_invalid", "robot"),
        (200, "response_timeout", "old"),
        (200, "response_duplicate", "used"),
        (400, "response_missing", "damaged"),
        (401, "auth_invalid", "broken"),
        (400, "sitekey_invalid", "broken"),
        (500, "x", "unknown"),
    ] {
        let said = answer(
            status,
            &format!(r#"{{"success":false,"error":{{"error_code":"{code}","detail":"d"}}}}"#),
        );
        assert_eq!(not(friendly().said(&ask, &said)), format!("{what} {code}"));
    }
}

#[test]
fn by_geetest() {
    let ask = token(
        r#"{"captcha_id":"other","lot_number":"4dc3cfc2cdff448cad8d13107198d473","pass_token":"p","gen_time":"1644300000","captcha_output":"o=="}"#,
    );
    let request = geetest().ask(&ask).unwrap();
    assert_eq!(
        request.uri(),
        "https://gcaptcha4.geetest.com/validate?captcha_id=647f5ed2ed8acb4be36784e01556bb71"
    );
    // The same as `printf 4dc3… | openssl dgst -sha256 -hmac a-key`.
    assert_eq!(
        text(&request),
        "lot_number=4dc3cfc2cdff448cad8d13107198d473&captcha_output=o%3D%3D&pass_token=p&gen_time=1644300000&sign_token=56c0307b07fbeed6a5002de4bbe2fc0f33114f9581eb18631c377e8a4508b017"
    );
    let said = |body: &str| geetest().said(&ask, &answer(200, body));
    assert!(matches!(
        said(r#"{"status":"success","result":"success","reason":"","captcha_args":{}}"#),
        Answer::Passed(_)
    ));
    assert_eq!(
        not(said(
            r#"{"status":"success","result":"fail","reason":"pass_token expire","captcha_args":{}}"#
        )),
        "old fail"
    );
    assert_eq!(
        not(said(
            r#"{"status":"success","result":"fail","reason":"forbidden"}"#
        )),
        "robot fail"
    );
    assert_eq!(
        not(said(
            r#"{"status":"error","code":"-50005","msg":"illegal gen_time"}"#
        )),
        "damaged -50005"
    );
    assert_eq!(not(said("{}")), "unknown damaged");
    for bad in [
        "x",
        "{}",
        r#"{"lot_number":"1","pass_token":"p","gen_time":"1"}"#,
    ] {
        assert_eq!(
            geetest().ask(&token(bad)).unwrap_err(),
            Error::BadField("token")
        );
    }
}

#[test]
fn by_aliyun() {
    let ask = Ask {
        now: "2026-12-22T10:00:00Z".parse().unwrap(),
        random: "0123456789abcdef".into(),
        ..token("eyJj + / =")
    };
    let request = aliyun().ask(&ask).unwrap();
    assert_eq!(request.uri(), "https://captcha.cn-shanghai.aliyuncs.com/");
    assert_eq!(
        text(&request),
        "CaptchaVerifyParam=eyJj%20%2B%20%2F%20%3D&SceneId=scene1"
    );
    let header = |name: &str| request.headers()[name].to_str().unwrap();
    assert_eq!(
        (
            header("x-acs-action"),
            header("x-acs-version"),
            header("x-acs-date")
        ),
        (
            "VerifyIntelligentCaptcha",
            "2023-03-05",
            "2026-12-22T10:00:00Z"
        )
    );
    assert_eq!(
        header("authorization"),
        "ACS3-HMAC-SHA256 Credential=id,SignedHeaders=content-type;host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=203edb24b529362ebf2adedde38473a8e74c50210e59531daafe473149517f6d"
    );
    let say = |result: bool, code: &str| {
        aliyun().said(&ask, &answer(200, &format!(r#"{{"RequestId":"r","Success":true,"Code":"Success","Message":"success","Result":{{"VerifyResult":{result},"VerifyCode":"{code}","CertifyId":"c"}}}}"#)))
    };
    assert_eq!(passed(say(true, "T001")).notes, ["T001"]);
    // More asked than was paid for: everybody passes there. We do not call that passed.
    assert_eq!(not(say(true, "T002")), "unknown T002");
    for (code, what) in [
        ("F001", "robot"),
        ("F003", "damaged"),
        ("F008", "used"),
        ("F012", "elsewhere"),
        ("F014", "old"),
        ("F018", "used"),
        ("F099", "robot"),
    ] {
        assert_eq!(not(say(false, code)), format!("{what} {code}"));
    }
    let error = |status, code: &str| {
        not(aliyun().said(
            &ask,
            &answer(
                status,
                &format!(r#"{{"Code":"{code}","Message":"m","RequestId":"r"}}"#),
            ),
        ))
    };
    assert_eq!(
        error(403, "Forbidden.RAMUserAccessDenied"),
        "broken Forbidden.RAMUserAccessDenied"
    );
    assert_eq!(error(401, "InvalidParameter"), "damaged InvalidParameter");
    assert_eq!(error(400, "Throttling.User"), "unknown Throttling.User");
    assert_eq!(error(500, "InternalError"), "unknown InternalError");
    assert_eq!(
        aliyun()
            .ask(&Ask {
                random: "short".into(),
                ..ask.clone()
            })
            .unwrap_err(),
        Error::BadField("random")
    );
    assert_eq!(
        aliyun()
            .ask(&Ask {
                now: Default::default(),
                ..ask.clone()
            })
            .unwrap_err(),
        Error::BadField("now")
    );
    let there = Aliyun::new(&AliyunKeys {
        id: "id".into(),
        secret: "secret".into(),
        scene: "s".into(),
        singapore: true,
    })
    .unwrap();
    assert_eq!(
        there.ask(&ask).unwrap().uri().host(),
        Some("captcha.ap-southeast-1.aliyuncs.com")
    );
}

#[test]
fn by_tencent() {
    let ask = Ask {
        ip: "192.0.2.1".into(),
        now: "2026-12-22T10:00:00Z".parse().unwrap(),
        ..token(r#"{"ret":0,"ticket":"t03x","randstr":"@abc"}"#)
    };
    let request = tencent().ask(&ask).unwrap();
    assert_eq!(request.uri(), "https://captcha.tencentcloudapi.com/");
    let sent: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
    assert_eq!(
        sent,
        serde_json::json!({"CaptchaType": 9, "Ticket": "t03x", "Randstr": "@abc", "UserIp": "192.0.2.1", "CaptchaAppId": 190_000_000, "AppSecretKey": "app"})
    );
    let header = |name: &str| request.headers()[name].to_str().unwrap();
    assert_eq!(
        (
            header("x-tc-action"),
            header("x-tc-version"),
            header("x-tc-timestamp")
        ),
        ("DescribeCaptchaResult", "2019-07-22", "1797933600")
    );
    assert!(header("authorization").starts_with("TC3-HMAC-SHA256 Credential=id/2026-12-22/captcha/tc3_request, SignedHeaders=content-type;host, Signature="));
    let say = |code: u32, evil: u32| {
        tencent().said(&ask, &answer(200, &format!(r#"{{"Response":{{"CaptchaCode":{code},"CaptchaMsg":"m","EvilLevel":{evil},"GetCaptchaTime":0,"RequestId":"r"}}}}"#)))
    };
    assert!(matches!(say(1, 0), Answer::Passed(_)));
    assert_eq!(not(say(1, 100)), "robot 1");
    // 21 is also for tickets the page makes up when it cannot reach them: anybody can do so.
    for (code, what) in [
        (7, "damaged"),
        (8, "old"),
        (9, "used"),
        (15, "damaged"),
        (16, "elsewhere"),
        (21, "robot"),
        (100, "elsewhere"),
    ] {
        assert_eq!(not(say(code, 0)), format!("{what} {code}"));
    }
    let error = |code: &str| {
        not(tencent().said(&ask, &answer(200, &format!(r#"{{"Response":{{"Error":{{"Code":"{code}","Message":"m"}},"RequestId":"r"}}}}"#))))
    };
    assert_eq!(
        error("AuthFailure.SignatureFailure"),
        "broken AuthFailure.SignatureFailure"
    );
    assert_eq!(error("InternalError"), "unknown InternalError");
    assert_eq!(error("InvalidParameter"), "damaged InvalidParameter");
    assert_eq!(
        tencent()
            .ask(&Ask {
                ip: String::new(),
                ..ask
            })
            .unwrap_err(),
        Error::BadField("ip")
    );
}

fn all() -> Vec<Box<dyn Provider>> {
    vec![
        Box::new(turnstile()),
        Box::new(hcaptcha()),
        Box::new(recaptcha()),
        Box::new(friendly()),
        Box::new(geetest()),
        Box::new(aliyun()),
        Box::new(tencent()),
    ]
}

#[test]
fn the_same_for_all() {
    let names: Vec<&str> = all().iter().map(|p| p.name()).collect();
    assert_eq!(
        names,
        [
            "turnstile",
            "hcaptcha",
            "recaptcha",
            "friendly",
            "geetest",
            "aliyun",
            "tencent"
        ]
    );
    for one in all() {
        let refuses = |ask: Ask, error: Error| {
            let said = one.ask(&ask).unwrap_err();
            assert!(
                said == error || matches!(said, Error::NotOffered(_)),
                "{} {said}",
                one.name()
            );
        };
        refuses(token(""), Error::BadField("token"));
        refuses(token("  \n"), Error::BadField("token"));
        refuses(token(&"a".repeat(100_000)), Error::BadField("token"));
        refuses(
            Ask {
                ip: "here".into(),
                ..token("a")
            },
            Error::BadField("ip"),
        );
        refuses(
            Ask {
                hosts: vec!["https://a.example".into()],
                ..token("a")
            },
            Error::BadField("hosts"),
        );
        refuses(
            Ask {
                least: 1.5,
                ..token("a")
            },
            Error::BadField("least"),
        );
        refuses(
            Ask {
                least: f64::NAN,
                ..token("a")
            },
            Error::BadField("least"),
        );
        // Whatever is broken on the way, nobody passes by it.
        for (status, body) in [
            (200, ""),
            (200, "<html>"),
            (200, "null"),
            (200, "[]"),
            (200, "{}"),
            (502, "<html>"),
            (404, ""),
            (
                200,
                r#"{"success":"true","Result":{"VerifyResult":"true"},"result":true,"Response":{"CaptchaCode":true}}"#,
            ),
        ] {
            assert!(
                matches!(
                    one.said(&token("a"), &answer(status, body)),
                    Answer::Unknown(_)
                ),
                "{} {status} {body}",
                one.name()
            );
        }
        assert!(matches!(
            one.said(&token("a"), &answer(200, &" ".repeat(2_000_000))),
            Answer::Unknown(_)
        ));
        assert!(!format!("{one:?}", one = one.name()).is_empty());
    }
    let shown = [
        format!("{:?}", turnstile()),
        format!("{:?}", tencent()),
        format!("{:?}", aliyun()),
    ];
    assert_eq!(shown, ["Turnstile", "Tencent(190000000)", "Aliyun(scene1)"]);
    let ask = Ask {
        action: "sign-up".into(),
        ..token("from-the-page")
    };
    let ask = format!("{ask:?}");
    assert!(ask.contains("sign-up") && !ask.contains("from-the-page"));
    for (key, name) in [("", "secret"), ("a b", "secret"), ("a\n", "secret")] {
        assert_eq!(
            Turnstile::new(&TurnstileKeys {
                secret: key.into(),
                china: false
            })
            .unwrap_err(),
            Error::BadKey(name)
        );
    }
    assert_eq!(Why::Robot.code(), "robot");
}

/// What Cloudflare and hCaptcha really answered to their keys for tests.
#[test]
fn real_answers_to_test_keys() {
    let ask = Ask {
        hosts: vec!["example.com".into()],
        ..token("XXXX.DUMMY.TOKEN.XXXX")
    };
    let real = r#"{"challenge_ts":"2026-12-22T14:46:33.747Z","error-codes":[],"hostname":"example.com","metadata":{"result_with_testing_key":true},"success":true}"#;
    // Whoever left the key of the tests in can see it.
    assert_eq!(
        passed(turnstile().said(&ask, &answer(200, real))).notes,
        ["result_with_testing_key"]
    );
    let sure = Ask {
        least: 0.5,
        ..token("20000000-aaaa-bbbb-cccc-000000000002")
    };
    let real = r#"{"success":true,"hostname":"dummy-key-pass","sitekey":"20000000-ffff-ffff-ffff-000000000002","challenge_ts":"2026-12-22T14:48:38.633Z","score":0,"score_reason":["safe"]}"#;
    assert_eq!(
        passed(hcaptcha().said(&sure, &answer(200, real))).score,
        Some(1.0)
    );
    let robot = real
        .replace("\"score\":0", "\"score\":1")
        .replace("safe", "bot");
    assert_eq!(
        not(hcaptcha().said(&sure, &answer(200, &robot))),
        "robot score"
    );
}

#[test]
fn whose_fault() {
    let geetest = |code: &str| {
        not(geetest().said(&token("a"), &answer(200, &format!(r#"{{"status":"error","code":"{code}","msg":"m","desc":{{"type":"defined error"}}}}"#))))
    };
    // The id is ours: nobody passes until we have put it right.
    for code in ["-50101", "-50102", "-50103", "-50104", "-50105"] {
        assert_eq!(geetest(code), format!("broken {code}"));
    }
    for (code, what) in [
        ("-50003", "used"),
        ("-50301", "old"),
        ("-50305", "old"),
        ("-50308", "used"),
        ("-50304", "damaged"),
        ("-50000", "damaged"),
    ] {
        assert_eq!(geetest(code), format!("{what} {code}"));
    }
    // A refusal without a reason while the service is in trouble is none.
    for status in [429, 503] {
        for body in [
            r#"{"success":false}"#,
            r#"{"success":false,"error-codes":[]}"#,
        ] {
            assert_eq!(
                not(turnstile().said(&token("a"), &answer(status, body))),
                format!("unknown {status}")
            );
            assert_eq!(
                not(hcaptcha().said(&token("a"), &answer(status, body))),
                format!("unknown {status}")
            );
        }
    }
    let internal = r#"{"Code":"InternalError","Message":"m","RequestId":"r"}"#;
    assert_eq!(
        not(aliyun().said(&token("a"), &answer(200, internal))),
        "unknown InternalError"
    );
    let new = r#"{"success":false,"error":{"error_code":"response_new","detail":"d"}}"#;
    assert_eq!(
        not(friendly().said(&token("a"), &answer(200, new))),
        "robot response_new"
    );
}

#[test]
fn compared_as_each_service_does() {
    let ask = Ask {
        action: "sign-up".into(),
        ..token("a")
    };
    let yes = r#"{"success":true,"hostname":"example.com","action":"Sign-Up"}"#;
    assert_eq!(
        not(turnstile().said(&ask, &answer(200, yes))),
        "elsewhere action"
    );
    let sure = Ask { least: 0.9, ..ask };
    let yes = r#"{"riskAnalysis":{"score":0.8999999761581421,"reasons":[]},"tokenProperties":{"valid":true,"hostname":"example.com","action":"Sign-Up"}}"#;
    assert_eq!(
        passed(recaptcha().said(&sure, &answer(200, yes))).score,
        Some(0.9)
    );
    let failed = yes.replace("\"reasons\"", "\"challenge\":\"FAILED\",\"reasons\"");
    assert_eq!(
        not(recaptcha().said(&sure, &answer(200, &failed))),
        "robot challenge"
    );
    let solved = failed.replace("FAILED", "PASSED");
    assert!(matches!(
        recaptcha().said(&sure, &answer(200, &solved)),
        Answer::Passed(_)
    ));

    let hosts = |host: &str| {
        turnstile()
            .ask(&Ask {
                hosts: vec![host.into()],
                ..token("a")
            })
            .map(|_| ())
    };
    for good in [
        "example.com",
        "Shop.Example.com",
        "localhost",
        "192.0.2.1",
        "[::1]",
        "xn--bcher-kva.example",
        "a_b.example",
    ] {
        assert_eq!(hosts(good), Ok(()), "{good}");
    }
    for never in [
        "*.example.com",
        "shop.example.com:443",
        "example.com.",
        ".example.com",
        "bücher.example",
        "a b",
        "::1",
        "[::1]:80",
        "[x]",
        "",
    ] {
        assert_eq!(hosts(never), Err(Error::BadField("hosts")), "{never}");
    }
}

/// Whoever is let in is so by an answer that is good in every part.
#[test]
fn half_a_yes_is_none() {
    let yes = [
        (
            turnstile().said(&token("a"), &answer(500, r#"{"success":true}"#)),
            "unknown 500",
        ),
        (
            hcaptcha().said(&token("a"), &answer(503, r#"{"success":true}"#)),
            "unknown 503",
        ),
        (
            friendly().said(&token("a"), &answer(401, r#"{"success":true,"data":{}}"#)),
            "unknown 401",
        ),
        (
            geetest().said(
                &token("a"),
                &answer(502, r#"{"status":"success","result":"success"}"#),
            ),
            "unknown 502",
        ),
        (
            geetest().said(
                &token("a"),
                &answer(200, r#"{"status":"error","result":"success"}"#),
            ),
            "unknown damaged",
        ),
        (
            aliyun().said(
                &token("a"),
                &answer(
                    200,
                    r#"{"Code":"Success","Result":{"VerifyResult":true,"VerifyCode":"F001"}}"#,
                ),
            ),
            "unknown F001",
        ),
        (
            tencent().said(
                &token("a"),
                &answer(500, r#"{"Response":{"CaptchaCode":1,"EvilLevel":0}}"#),
            ),
            "unknown 500",
        ),
    ];
    for (said, wanted) in yes {
        assert_eq!(not(said), wanted);
    }
    let no = |one: &dyn Provider, body: &str| not(one.said(&token("a"), &answer(200, body)));
    assert_eq!(
        no(
            &geetest(),
            r#"{"status":"success","result":"fail","reason":"pass_token used"}"#
        ),
        "used fail"
    );
    assert_eq!(
        no(
            &hcaptcha(),
            r#"{"success":false,"error-codes":["rate-limited"]}"#
        ),
        "unknown rate-limited"
    );
    // Our own fault counts, wherever it stands.
    let both =
        r#"{"success":false,"error-codes":["invalid-input-response","invalid-input-secret"]}"#;
    assert_eq!(no(&turnstile(), both), "broken invalid-input-secret");
    assert_eq!(no(&hcaptcha(), both), "broken invalid-input-secret");
}
