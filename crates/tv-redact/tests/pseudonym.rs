use std::collections::BTreeMap;

use proptest::prelude::*;
use tv_redact::{CasePseudonymizer, PseudonymError};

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
    let start = std::time::Instant::now();
    for token in ["@", "a", "1", ".", ":", "/", "A", "界", "_"] {
        let input = token.repeat(100_000);
        assert!(matches!(
            case.pseudonymize(&input, &mut counts)?,
            std::borrow::Cow::Borrowed(_)
        ));
    }
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
    Ok(())
}
