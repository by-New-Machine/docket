use crate::{
    ArchivePolicy, ArtifactState, Classification, ContentOrigin, DataRights, LinkConfidence,
    NativeDeleteProof, RlvrGate, Sensitivity, TrainingEligibility, TransitionGuards,
    can_export_with_training_gate, check_state_transition,
};

fn any_classification() -> Classification {
    Classification::new(kani::any(), kani::any())
}

fn any_policy() -> Option<ArchivePolicy> {
    kani::any::<bool>().then(|| ArchivePolicy::from_axes(kani::any(), kani::any()))
}

fn check_layers() {
    let cli_rights = kani::any();
    let cli_sensitivity = kani::any();
    let repo = any_policy();
    let user = any_policy();
    let existing = kani::any::<bool>().then(any_classification);
    let resolved = Classification::resolve_layers(
        cli_rights,
        cli_sensitivity,
        repo.as_ref(),
        user.as_ref(),
        existing,
    );
    let rights = Some(resolved.data_rights());
    let sensitivity = Some(resolved.sensitivity());
    assert!(rights >= cli_rights && sensitivity >= cli_sensitivity);
    assert!(rights >= existing.map(Classification::data_rights));
    assert!(sensitivity >= existing.map(Classification::sensitivity));
    for policy in [repo, user].iter().flatten() {
        assert!(rights >= policy.explicit_data_rights());
        assert!(sensitivity >= policy.explicit_sensitivity());
    }
    if resolved.data_rights() == DataRights::ClientNda {
        assert!(resolved.sensitivity() == Sensitivity::Secret);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn prove_access_and_export_veto_invariants() {
    let rights = kani::any();
    let sensitivity = kani::any();
    let class = Classification::new(rights, sensitivity);
    let allow_export: bool = kani::any();
    let policy_allow_export: bool = kani::any();
    let allowed_rights = kani::any::<u8>() & 0b111;
    let selected = |right: DataRights| allowed_rights & (1 << (right as u8)) != 0;
    let can_read = !class.is_vault_only();
    let persisted = class.effective_allow_export(allow_export);
    let can_export = persisted
        && policy_allow_export
        && selected(class.data_rights())
        && !selected(DataRights::ClientNda);

    assert!(can_read == (rights != DataRights::ClientNda && sensitivity != Sensitivity::Secret));
    assert!(persisted == (can_read && allow_export));
    let eligible = match rights {
        DataRights::OwnOpen => matches!(allowed_rights, 0b001 | 0b011),
        DataRights::OwnPrivate => matches!(allowed_rights, 0b010 | 0b011),
        DataRights::ClientNda => {
            assert!(class.sensitivity() == Sensitivity::Secret);
            false
        }
    };
    assert!(
        can_export
            == (eligible
                && sensitivity == Sensitivity::Normal
                && allow_export
                && policy_allow_export)
    );
    check_layers();
}

#[kani::proof]
#[kani::unwind(14)]
fn prove_gc_cleaned_requires_all_gates() {
    let from = kani::any();
    let sqlite: bool = kani::any();
    let has_id: bool = kani::any();
    let has_command: bool = kani::any();
    let id = if has_id { "id" } else { "" };
    let kind = if sqlite { "sqlite_export" } else { "file" };
    let command = if has_command { "delete" } else { "" };
    let guards = TransitionGuards {
        link_confidence: kani::any(),
        restore_verified: kani::any(),
        replicated_secondary: kani::any(),
        native_delete_supported: NativeDeleteProof::new(id, kind, command).is_ok(),
    };
    let cleaned = check_state_transition(from, ArtifactState::Cleaned, guards).is_ok();
    let eligible = from == ArtifactState::Quarantined
        && guards.link_confidence == LinkConfidence::Exact
        && guards.restore_verified
        && guards.replicated_secondary
        && has_id
        && has_command
        && !sqlite;
    assert!(cleaned == eligible);
}

#[kani::proof]
fn prove_monotonic_ratchet_is_associative_and_idempotent() {
    let a = any_classification();
    let b = any_classification();
    let c = any_classification();
    let ab = a.ratchet(b);
    assert!(ab == b.ratchet(a));
    assert!(ab.ratchet(c) == a.ratchet(b.ratchet(c)));
    assert!(a.ratchet(a) == a);
    assert!(ab.data_rights() >= a.data_rights() && ab.sensitivity() >= a.sensitivity());
    if a.data_rights() == DataRights::ClientNda || b.data_rights() == DataRights::ClientNda {
        assert!(
            ab.data_rights() == DataRights::ClientNda && ab.sensitivity() == Sensitivity::Secret
        );
    }
}

#[kani::proof]
fn prove_materialize_resolution_enforces_unmatched_client_nda() {
    let base_rights: Option<DataRights> = kani::any();
    let base_sensitivity: Option<Sensitivity> = kani::any();
    let base_allow_export: Option<bool> = kani::any();
    let unmatched: Option<DataRights> = kani::any();
    let has_allowlist: bool = kani::any();
    let allowlist_passed: bool = kani::any();

    let allow_export = matches!(base_allow_export, Some(true));
    if crate::policy::validate_allowlist_axes(
        base_rights,
        base_sensitivity,
        allow_export,
        unmatched,
        has_allowlist,
    ) {
        let (rights, sensitivity, export) = crate::policy::resolve_allowlist_axes(
            base_rights,
            base_sensitivity,
            base_allow_export,
            unmatched,
            allowlist_passed,
        );
        let resolved = Classification::from_axes(rights, sensitivity);
        let base = Classification::from_axes(base_rights, base_sensitivity);
        assert!(resolved.data_rights() >= base.data_rights());
        assert!(resolved.sensitivity() >= base.sensitivity());
        if !allowlist_passed && unmatched == Some(DataRights::ClientNda) {
            assert!(resolved.data_rights() == DataRights::ClientNda);
            assert!(resolved.sensitivity() == Sensitivity::Secret);
            assert!(export == Some(false));
            assert!(resolved.is_vault_only());
        }
    }
}

#[kani::proof]
fn prove_training_gate_only_narrows_export_eligibility() {
    let rights: DataRights = kani::any();
    let sensitivity: Sensitivity = kani::any();
    let class = Classification::new(rights, sensitivity);
    let case_allow_export: bool = kani::any();
    let policy_allow_export: bool = kani::any();
    let repo_vetoed: bool = kani::any();
    let allowed_rights = kani::any::<u8>() & 0b111;
    let selected = |right: DataRights| allowed_rights & (1 << (right as u8)) != 0;
    let rights_allowed = selected(class.data_rights()) && !selected(DataRights::ClientNda);
    let effective_policy = policy_allow_export && !repo_vetoed;
    let rlvr: RlvrGate = kani::any();
    let training_gate: Option<TrainingEligibility> = kani::any();

    let base_allowed = can_export_with_training_gate(
        class,
        case_allow_export,
        effective_policy,
        rights_allowed,
        rlvr,
        None,
    );
    let gated_allowed = can_export_with_training_gate(
        class,
        case_allow_export,
        effective_policy,
        rights_allowed,
        rlvr,
        training_gate,
    );

    // Training review gate can only narrow eligible exports, never widen them.
    assert!(!gated_allowed || base_allowed);
    // Approved review never overrides rights, sensitivity, export flags, repo veto, or RLVR.
    let approved_allowed = can_export_with_training_gate(
        class,
        case_allow_export,
        effective_policy,
        rights_allowed,
        rlvr,
        Some(TrainingEligibility::Approved),
    );
    assert!(approved_allowed == base_allowed);
    if rights == DataRights::ClientNda
        || sensitivity == Sensitivity::Secret
        || !case_allow_export
        || !policy_allow_export
        || repo_vetoed
        || !rights_allowed
        || rlvr == RlvrGate::Unverified
    {
        assert!(!approved_allowed);
        assert!(!gated_allowed);
    }
    if matches!(
        training_gate,
        Some(TrainingEligibility::Unknown | TrainingEligibility::Denied)
    ) {
        assert!(!gated_allowed);
    }
}

#[kani::proof]
fn prove_content_origin_combine_monoid_laws() {
    let a: ContentOrigin = kani::any();
    let b: ContentOrigin = kani::any();
    let c: ContentOrigin = kani::any();

    // Identity: Unknown
    assert!(ContentOrigin::Unknown.combine(a) == a);
    assert!(a.combine(ContentOrigin::Unknown) == a);
    // Absorbing: Mixed
    assert!(ContentOrigin::Mixed.combine(a) == ContentOrigin::Mixed);
    assert!(a.combine(ContentOrigin::Mixed) == ContentOrigin::Mixed);
    // Idempotence
    assert!(a.combine(a) == a);
    // Commutativity
    assert!(a.combine(b) == b.combine(a));
    // Associativity
    assert!(a.combine(b).combine(c) == a.combine(b.combine(c)));
}
