use docket_spec::{
    Actor, Classification, ContentOrigin, DataRights, RlvrGate, Sensitivity, TrainingEligibility,
    TrainingReviewRecord, can_export_with_training_gate, is_valid_provider,
    is_valid_terms_reference, validate_provider, validate_terms_reference,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ALL_ORIGINS: [ContentOrigin; 6] = [
    ContentOrigin::User,
    ContentOrigin::Assistant,
    ContentOrigin::Tool,
    ContentOrigin::System,
    ContentOrigin::Mixed,
    ContentOrigin::Unknown,
];

#[test]
fn content_origin_combine_obeys_monoid_laws_and_maps_actors() -> TestResult {
    assert_eq!(ContentOrigin::default(), ContentOrigin::Unknown);
    assert_eq!(ContentOrigin::from_actor(Actor::User), ContentOrigin::User);
    assert_eq!(
        ContentOrigin::from_actor(Actor::Assistant),
        ContentOrigin::Assistant
    );
    assert_eq!(ContentOrigin::from_actor(Actor::Tool), ContentOrigin::Tool);
    assert_eq!(
        ContentOrigin::from_actor(Actor::System),
        ContentOrigin::System
    );

    for a in ALL_ORIGINS {
        // Identity: Unknown
        assert_eq!(ContentOrigin::Unknown.combine(a), a);
        assert_eq!(a.combine(ContentOrigin::Unknown), a);
        // Absorbing: Mixed
        assert_eq!(ContentOrigin::Mixed.combine(a), ContentOrigin::Mixed);
        assert_eq!(a.combine(ContentOrigin::Mixed), ContentOrigin::Mixed);
        // Idempotence
        assert_eq!(a.combine(a), a);

        let serialized = serde_json::to_value(a)?;
        assert_eq!(serialized, json!(a.as_str()));
        let round_trip: ContentOrigin = serde_json::from_value(serialized)?;
        assert_eq!(round_trip, a);

        for b in ALL_ORIGINS {
            // Commutativity
            assert_eq!(a.combine(b), b.combine(a));
            if a != ContentOrigin::Unknown && b != ContentOrigin::Unknown && a != b {
                assert_eq!(a.combine(b), ContentOrigin::Mixed);
            }
            for c in ALL_ORIGINS {
                // Associativity
                assert_eq!(a.combine(b).combine(c), a.combine(b.combine(c)));
            }
        }
    }
    Ok(())
}

#[test]
fn can_export_with_training_gate_mirrors_kani_proof_exhaustively() {
    let all_rights = [
        DataRights::OwnOpen,
        DataRights::OwnPrivate,
        DataRights::ClientNda,
    ];
    let all_sensitivities = [Sensitivity::Normal, Sensitivity::Secret];
    let all_rlvr = [
        RlvrGate::NotRequired,
        RlvrGate::Verified,
        RlvrGate::Unverified,
    ];
    let all_gates = [
        None,
        Some(TrainingEligibility::Unknown),
        Some(TrainingEligibility::Approved),
        Some(TrainingEligibility::Denied),
    ];

    for rights in all_rights {
        for sensitivity in all_sensitivities {
            let class = Classification::new(rights, sensitivity);
            for case_allow_export in [false, true] {
                for policy_allow_export in [false, true] {
                    for repo_vetoed in [false, true] {
                        for allowed_rights_mask in 0u8..=0b111 {
                            let selected =
                                |right: DataRights| allowed_rights_mask & (1 << (right as u8)) != 0;
                            let rights_allowed =
                                selected(class.data_rights()) && !selected(DataRights::ClientNda);
                            let effective_policy = policy_allow_export && !repo_vetoed;
                            for rlvr in all_rlvr {
                                let base_allowed = can_export_with_training_gate(
                                    class,
                                    case_allow_export,
                                    effective_policy,
                                    rights_allowed,
                                    rlvr,
                                    None,
                                );
                                let approved_allowed = can_export_with_training_gate(
                                    class,
                                    case_allow_export,
                                    effective_policy,
                                    rights_allowed,
                                    rlvr,
                                    Some(TrainingEligibility::Approved),
                                );
                                assert_eq!(approved_allowed, base_allowed);

                                for gate in all_gates {
                                    let gated = can_export_with_training_gate(
                                        class,
                                        case_allow_export,
                                        effective_policy,
                                        rights_allowed,
                                        rlvr,
                                        gate,
                                    );
                                    // Monotonic narrowing: training gate never widens exports.
                                    assert!(!gated || base_allowed);

                                    if rights == DataRights::ClientNda
                                        || sensitivity == Sensitivity::Secret
                                        || !case_allow_export
                                        || !policy_allow_export
                                        || repo_vetoed
                                        || !rights_allowed
                                        || rlvr == RlvrGate::Unverified
                                    {
                                        assert!(!approved_allowed);
                                        assert!(!gated);
                                    }

                                    if matches!(
                                        gate,
                                        Some(
                                            TrainingEligibility::Unknown
                                                | TrainingEligibility::Denied
                                        )
                                    ) {
                                        assert!(!gated);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn provider_and_terms_reference_validators_enforce_strict_ascii_grammars() {
    for valid_provider in ["a", "0", "openai", "anthropic", "acme.corp_v2-eu"] {
        assert!(is_valid_provider(valid_provider), "{valid_provider}");
        assert!(validate_provider(valid_provider).is_ok());
    }
    let max_provider = format!("a{}", "b".repeat(63));
    assert!(is_valid_provider(&max_provider));
    let too_long_provider = format!("a{}", "b".repeat(64));
    assert!(!is_valid_provider(&too_long_provider));

    for invalid_provider in [
        "",
        "OpenAI",
        ".openai",
        "_openai",
        "-openai",
        "open ai",
        "openai/api",
        "openai:v1",
        "openai?x=1",
        "openai#frag",
        "user@openai",
        "openai\n",
        "openai\x00",
        "opena\u{00ef}",
    ] {
        assert!(!is_valid_provider(invalid_provider), "{invalid_provider:?}");
        assert!(validate_provider(invalid_provider).is_err());
    }

    for valid_terms in [
        "a",
        "0",
        "TOS-2026",
        "tos/enterprise-2026:v1.2_ok",
        "https://example.com/terms/v2",
    ] {
        assert!(is_valid_terms_reference(valid_terms), "{valid_terms}");
        assert!(validate_terms_reference(valid_terms).is_ok());
    }
    let max_terms = format!("A{}", "x".repeat(127));
    assert!(is_valid_terms_reference(&max_terms));
    let too_long_terms = format!("A{}", "x".repeat(128));
    assert!(!is_valid_terms_reference(&too_long_terms));

    for invalid_terms in [
        "",
        ".terms",
        "/terms",
        ":terms",
        "-terms",
        "_terms",
        "tos/../secret",
        "a..b",
        "tos/v1?token=abc",
        "tos/v1#section",
        "user@tos/v1",
        "tos v1",
        "tos\tv1",
        "tos\nv1",
        "tos\x00v1",
        "tos\x1fv1",
        "tos\x7fv1",
        "tos/\u{00e9}",
    ] {
        assert!(
            !is_valid_terms_reference(invalid_terms),
            "{invalid_terms:?}"
        );
        assert!(validate_terms_reference(invalid_terms).is_err());
    }
}

#[test]
fn training_review_record_round_trips_and_rejects_malformed_shapes() -> TestResult {
    let sha = "a".repeat(64);
    let minimal: TrainingReviewRecord = serde_json::from_value(json!({
        "case_id": "case-open",
        "revision": 1,
        "manifest_sha256": sha,
    }))?;
    assert_eq!(minimal.training_eligibility, TrainingEligibility::Unknown);
    assert_eq!(minimal.provider, None);
    assert_eq!(minimal.terms_reference, None);
    minimal.validate()?;

    let full: TrainingReviewRecord = serde_json::from_value(json!({
        "case_id": "case-open",
        "revision": 2,
        "manifest_sha256": sha,
        "training_eligibility": "approved",
        "provider": "openai",
        "terms_reference": "tos/enterprise-2026:v1",
    }))?;
    assert_eq!(full.training_eligibility, TrainingEligibility::Approved);
    assert_eq!(full.provider.as_deref(), Some("openai"));
    assert_eq!(
        full.terms_reference.as_deref(),
        Some("tos/enterprise-2026:v1")
    );
    full.validate()?;

    for bad in [
        json!({"case_id": "case-open", "revision": 1, "manifest_sha256": sha, "training_eligibility": null}),
        json!({"case_id": "case-open", "revision": 1, "manifest_sha256": sha, "training_eligibility": {"approved": null}}),
        json!({"case_id": "case-open", "revision": 1, "manifest_sha256": sha, "provider": "UPPER"}),
        json!({"case_id": "case-open", "revision": 1, "manifest_sha256": sha, "terms_reference": "tos/../bad"}),
        json!({"case_id": "case-open", "revision": 1, "manifest_sha256": sha, "extra": 1}),
    ] {
        assert!(
            serde_json::from_value::<TrainingReviewRecord>(bad.clone()).is_err(),
            "{bad}"
        );
    }

    let schemas = docket_spec::schema::generate_all_schemas()?;
    let schema = schemas
        .iter()
        .find(|entry| entry.filename == "training-review.schema.json")
        .ok_or("missing training-review.schema.json")?;
    let parsed: Value = serde_json::from_str(&schema.json)?;
    assert_eq!(parsed["additionalProperties"], json!(false));
    assert_eq!(
        parsed["$defs"]["TrainingEligibility"]["enum"],
        json!(["unknown", "approved", "denied"])
    );
    Ok(())
}
