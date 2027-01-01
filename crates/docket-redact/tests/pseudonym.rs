use std::collections::BTreeMap;

use docket_redact::{CasePseudonymizer, PseudonymError};
use proptest::prelude::*;

#[path = "../../test-support/scan_time.rs"]
mod scan_time;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn rejects_ambiguous_code_versions_assets_and_non_home_paths() -> TestResult {
    let mut case = CasePseudonymizer::default();
    let mut counts = BTreeMap::new();
    for input in [
        "::std::io a::b dead::beef Self::new abc::123 a::b::c std::a::b::d",
        "v1.2.3.4 1.2.3.4.5 1.2.3.4-rc1 1.2.3.4alpha 1.2.3.4_ x_1.2.3.4 999.1.1.1",
        "127.0.0.1 0.0.0.0 255.255.255.255 :: ::1 [::1] 0:0:0:0:0:0:0:0",
        "logo@2x.png logo@4X.JPEG icon@1x.avif a@3x.svg",
        "a..b@corp.com .a@corp.com a.@corp.com a@.corp.com a@corp..com a@corp.x a@corp.123",
        "https://example.com/home/pricing src/home/index.ts ../Users/path //home/test _/home/u",
        "/Users/Shared /Users/Default User /home/All Users /home/public/a",
        r"C:\Users\Public C:\Users\Default C:\Users\Default User\foo C:/Users/All Users/",
        "[REDACTED:EMAIL_1] /home/[REDACTED:CUSTOM_SECRET] [REDACTED:IP_7]",
    ] {
        assert_eq!(case.pseudonymize(input, &mut counts)?, input);
    }
    assert!(counts.is_empty());
    Ok(())
}

#[test]
fn canonicalizes_addresses_and_allocates_only_winning_spans() -> TestResult {
    let mut case = CasePseudonymizer::default();
    let mut counts = BTreeMap::new();
    for (input, expected) in [
        (
            "::ffff:192.0.2.1 192.0.2.1",
            "[REDACTED:IP_1] [REDACTED:IP_2]",
        ),
        (
            "/home/alice@corp.com/x /Users/bob",
            "/home/[REDACTED:EMAIL_1]/x /Users/[REDACTED:USER_1]",
        ),
        (
            "Alice@Corp.COM, user+tag@corp.co.uk.",
            "[REDACTED:EMAIL_1], [REDACTED:EMAIL_2].",
        ),
        (
            "2001:0db8::1 [2001:db8::1]:443",
            "[REDACTED:IP_3] [[REDACTED:IP_3]]:443",
        ),
        ("[fe80::a%en0] fe80::a", "[[REDACTED:IP_4]] [REDACTED:IP_4]"),
        (
            "10.0.0.5:80 192.168.1.2",
            "[REDACTED:IP_5]:80 [REDACTED:IP_6]",
        ),
        (
            "fd12::a fc00::1 ff02::a 2001::a",
            "[REDACTED:IP_7] [REDACTED:IP_8] [REDACTED:IP_9] [REDACTED:IP_10]",
        ),
        (
            "[dead::beef] 1:2:3:4:5:6:7:8",
            "[[REDACTED:IP_11]] [REDACTED:IP_12]",
        ),
    ] {
        assert_eq!(case.pseudonymize(input, &mut counts)?, expected);
    }
    assert_eq!(
        counts,
        BTreeMap::from([
            ("PSEUDONYM_EMAIL".into(), 3),
            ("PSEUDONYM_IP".into(), 14),
            ("PSEUDONYM_USER".into(), 1),
        ])
    );
    assert!(!format!("{case:?}").contains("alice"));
    Ok(())
}

#[test]
fn preserves_separators_punctuation_and_escaped_strings() -> TestResult {
    let mut case = CasePseudonymizer::default();
    let mut counts = BTreeMap::new();
    for (path, expected) in [
        ("/Users/alice/repo", "/Users/[REDACTED:USER_1]/repo"),
        ("/home/john.doe/app", "/home/[REDACTED:USER_2]/app"),
        ("file:///Users/alice/a", "file:///Users/[REDACTED:USER_1]/a"),
        (r"C:\Users\ALICE\repo", r"C:\Users\[REDACTED:USER_1]\repo"),
        ("C:/users/alice/repo", "C:/users/[REDACTED:USER_1]/repo"),
        (
            r#""C:\\Users\\alice\\repo""#,
            r#""C:\\Users\\[REDACTED:USER_1]\\repo""#,
        ),
    ] {
        assert_eq!(case.pseudonymize(path, &mut counts)?, expected);
    }
    for suffix in [".", ",", ";", ":", ")", "]", "}", "\"", "'"] {
        let path = format!("/home/alice{suffix}");
        assert_eq!(
            case.pseudonymize(&path, &mut counts)?,
            format!("/home/[REDACTED:USER_1]{suffix}")
        );
    }
    Ok(())
}

#[test]
fn key_limits_are_inclusive_and_never_report_input() -> TestResult {
    let mut case = CasePseudonymizer::default();
    let mut counts = BTreeMap::new();
    let limit = 8 * 1024 * 1024;
    let input = format!("/home/{}", "u".repeat(limit));
    for _ in 0..2 {
        assert_eq!(
            case.pseudonymize(&input, &mut counts)?,
            "/home/[REDACTED:USER_1]"
        );
    }
    let err = case
        .pseudonymize("private@corp.test", &mut counts)
        .err()
        .ok_or("byte limit did not fire")?;
    assert!(matches!(err, PseudonymError::ByteLimitExceeded));
    assert!(!format!("{case:?} {err} {err:?} {counts:?}").contains("private"));
    assert!(format!("{case:?}").len() < 200);
    Ok(())
}

proptest! {
    #[test]
    fn repeated_input_has_stable_ids_and_markers_are_idempotent(
        user in "[a-z]{3,15}", padding in ".{0,30}"
    ) {
        let text = format!("{padding} {user}@corp.test /home/u-{user}/ 10.1.2.3");
        let mut case = CasePseudonymizer::default();
        let mut counts = BTreeMap::new();
        let first = case.pseudonymize(&text, &mut counts)?;
        prop_assert!(!first.contains(&format!("{user}@corp.test")), "address retained");
        prop_assert_eq!(&first, &case.pseudonymize(&text, &mut counts)?);
        prop_assert_eq!(&first, &case.pseudonymize(&first, &mut counts)?);
    }
}

#[test]
fn separate_cases_reset_numbering_and_keep_assignment_syntax() -> TestResult {
    for (first, next) in [("amy", "bob"), ("bob", "amy")] {
        let input = format!("email={first}@corp.test '{next}@corp.test' {first}@corp.test");
        let mut case = CasePseudonymizer::new();
        assert_eq!(
            case.pseudonymize(&input, &mut BTreeMap::new())?,
            "email=[REDACTED:EMAIL_1] '[REDACTED:EMAIL_2]' [REDACTED:EMAIL_1]"
        );
    }
    Ok(())
}

#[test]
fn long_nonmatches_finish_without_unbounded_rescanning() -> TestResult {
    let mut case = CasePseudonymizer::new();
    let mut counts = BTreeMap::new();
    let start = scan_time::ScanClock::now();
    for token in ["@", "a", "1", ".", ":", "/", "A", "界", "_"] {
        let input = token.repeat(100_000);
        assert!(matches!(
            case.pseudonymize(&input, &mut counts)?,
            std::borrow::Cow::Borrowed(_)
        ));
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "pseudonymization scan took {elapsed:?}"
    );
    Ok(())
}

fn check_fields(fields: &[(&str, &str)]) -> TestResult {
    let mut case = CasePseudonymizer::new();
    let mut counts = BTreeMap::new();
    let mut differences = Vec::new();
    for &(input, expected) in fields {
        let actual = case.pseudonymize(input, &mut counts)?;
        if actual != expected {
            differences.push(format!(
                "{input:?} produced {actual:?}, expected {expected:?}"
            ));
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
    Ok(())
}

#[test]
fn json_escapes_are_boundaries_only_after_odd_backslashes() -> TestResult {
    check_fields(&[
        ("alice@corp.test", "[REDACTED:EMAIL_1]"),
        (r"\nalice@corp.test", r"\n[REDACTED:EMAIL_1]"),
        (r"\ralice@corp.test", r"\r[REDACTED:EMAIL_1]"),
        (r"\talice@corp.test", r"\t[REDACTED:EMAIL_1]"),
        (r"\\\nalice@corp.test", r"\\\n[REDACTED:EMAIL_1]"),
        (r"\\nalice@corp.test", r"\\[REDACTED:EMAIL_2]"),
        ("nalice@corp.test", "[REDACTED:EMAIL_2]"),
        (r"\u0020alice@corp.test", r"\u0020[REDACTED:EMAIL_1]"),
        (
            r"\n/Users/alice/project",
            r"\n/Users/[REDACTED:USER_1]/project",
        ),
        (
            r"\r\nC:\\Users\\alice\\project",
            r"\r\nC:\\Users\\[REDACTED:USER_1]\\project",
        ),
        (
            r"\t/home/alice/project",
            r"\t/home/[REDACTED:USER_1]/project",
        ),
        (r"\n10.0.0.8", r"\n[REDACTED:IP_1]"),
        (r"\n2001:db8::1", r"\n[REDACTED:IP_2]"),
        (r"\\\t10.0.0.8", r"\\\t[REDACTED:IP_1]"),
        (
            r"\\n10.0.0.8 \\r2001:db8::1 \\t/Users/alice",
            r"\\n10.0.0.8 \\r2001:db8::1 \\t/Users/alice",
        ),
    ])
}

#[test]
fn logs_preserve_ip_punctuation_and_ranges() -> TestResult {
    check_fields(&[
        ("Connected to 10.0.0.8.", "Connected to [REDACTED:IP_1]."),
        ("Host is 192.168.100.200.", "Host is [REDACTED:IP_2]."),
        (
            "Connecting to 10.0.0.8...",
            "Connecting to [REDACTED:IP_1]...",
        ),
        (
            "Range 10.0.0.1..10.0.0.254",
            "Range [REDACTED:IP_3]..[REDACTED:IP_4]",
        ),
        ("10.0.0.8", "[REDACTED:IP_1]"),
        (
            "connect to 2001:db8::1: Connection refused",
            "connect to [REDACTED:IP_5]: Connection refused",
        ),
        (
            "2001:db8::1:\n2001:db8::1:",
            "[REDACTED:IP_5]:\n[REDACTED:IP_5]:",
        ),
        ("2001:db8::", "[REDACTED:IP_6]"),
        ("2001:db8::1:word", "2001:db8::1:word"),
    ])
}

#[test]
fn scoped_ipv6_zones_preserve_url_encoding_and_sentence_periods() -> TestResult {
    check_fields(&[
        (
            "https://api.example.com/check?ip=2001:db8::1%26mode%3Dstrict",
            "https://api.example.com/check?ip=[REDACTED:IP_1]%26mode%3Dstrict",
        ),
        ("ip=2001:db8::1%20ok", "ip=[REDACTED:IP_1]%20ok"),
        ("2001:db8::1%en0", "[REDACTED:IP_1]%en0"),
        ("Connected to fe80::1%en0.", "Connected to [REDACTED:IP_2]."),
        ("fe80::1%20ok", "[REDACTED:IP_2]%20ok"),
        ("fe80::1%en0.2...", "[REDACTED:IP_2]..."),
        (
            "ff01::1%eth0 ff02::1%3 ff05::1%eth0",
            "[REDACTED:IP_3] [REDACTED:IP_4] [REDACTED:IP_5]%eth0",
        ),
        ("fe90::1%en0 febf::1%en0", "[REDACTED:IP_6] [REDACTED:IP_7]"),
    ])
}

#[test]
fn mail_wrappers_are_separate_from_unicode_and_hyphenated_addresses() -> TestResult {
    check_fields(&[
        ("alice@corp.test", "[REDACTED:EMAIL_1]"),
        (
            "Contact _alice@corp.test_ please",
            "Contact _[REDACTED:EMAIL_1]_ please",
        ),
        (
            "Contact alice@corp.test--thanks",
            "Contact [REDACTED:EMAIL_1]--thanks",
        ),
        ("send(b'alice@corp.test')", "send(b'[REDACTED:EMAIL_1]')"),
        ("curl -d'alice@corp.test'", "curl -d'[REDACTED:EMAIL_1]'"),
        (
            "Contact **alice@corp.test**",
            "Contact **[REDACTED:EMAIL_1]**",
        ),
        (
            "-alice@corp.test ~~alice@corp.test~~",
            "-[REDACTED:EMAIL_1] ~~[REDACTED:EMAIL_1]~~",
        ),
        ("müller@firma.de", "[REDACTED:EMAIL_2]"),
        ("✉️李四@my-corp.test!", "✉️[REDACTED:EMAIL_3]!"),
        ("ller@firma.de", "[REDACTED:EMAIL_4]"),
        ("first_last@my-corp.test", "[REDACTED:EMAIL_5]"),
        ("alice@xn--bcher-kva.test", "[REDACTED:EMAIL_6]"),
        ("alice@123-company.test", "[REDACTED:EMAIL_7]"),
        ("alice@sub.xn--bcher-kva.test", "[REDACTED:EMAIL_8]"),
    ])
}

#[test]
fn file_uris_recognize_windows_drive_roots() -> TestResult {
    check_fields(&[
        (
            "file:///C:/users/alice/repo",
            "file:///C:/users/[REDACTED:USER_1]/repo",
        ),
        (
            r"file:///C:\\Users\\alice\\repo",
            r"file:///C:\\Users\\[REDACTED:USER_1]\\repo",
        ),
        (
            "https://host/C:/Users/alice/repo",
            "https://host/C:/Users/alice/repo",
        ),
        ("profile:///home/test", "profile:///home/test"),
        ("cwd:/home/alice/app", "cwd:/home/[REDACTED:USER_1]/app"),
        ("path:/Users/alice", "path:/Users/[REDACTED:USER_1]"),
    ])
}

#[test]
fn version_suffixes_units_and_generic_syntax_are_not_entities() -> TestResult {
    for input in [
        "v1.2.3.4 1.2.3.4-beta 1.2.3.4.5 1.2.3.4.foo 1.2.3.4._x",
        "getty@tty1.service user@1000.service a@b.socket a@b.timer a@b.target a@b.mount",
        "react@19.0.0-rc.canary",
        "<T>::dead:beef <Vec<T>>::dead:beef",
    ] {
        check_fields(&[(input, input)])?;
    }
    Ok(())
}
