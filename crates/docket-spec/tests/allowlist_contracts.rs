use docket_spec::policy::{resolve_allowlist_axes, validate_allowlist_axes};
use docket_spec::{ArchivePolicy, DataRights, Sensitivity, SpecError};

#[test]
fn repository_allowlist_rejects_malformed_segments_even_with_a_valid_host() {
    for pattern in [
        "git.example/team/re po",
        "git.example/te\\u0001am/repo",
        "git.example/team/re\\\\po",
        "git.example//repo",
        "git.example/team/.",
        "git.example/team/repo/",
    ] {
        let toml = format!("unmatched_data_rights = 'client_nda'\nallow_repos = [\"{pattern}\"]");
        assert!(
            matches!(
                ArchivePolicy::parse_toml(&toml),
                Err(SpecError::InvalidPolicy(_))
            ),
            "{pattern:?}"
        );
    }
}

#[test]
fn allowlist_paths_reject_controls_and_accept_literal_subdirectories() -> Result<(), SpecError> {
    let bad = "unmatched_data_rights = 'client_nda'\nallow_paths = [\"/team/work\\nnotes\"]";
    assert!(matches!(
        ArchivePolicy::parse_toml(bad),
        Err(SpecError::InvalidPolicy(_))
    ));
    let policy = ArchivePolicy::parse_toml(
        r"
        unmatched_data_rights = 'client_nda'
        allow_export = true
        allow_paths = ['/team/**', '~/work/*', 'C:/team/']
        ",
    )?;
    assert_eq!(policy.allow_paths(), ["/team/**", "~/work/*", "C:/team/"]);
    Ok(())
}

#[test]
fn allowlist_preconditions_keep_each_vault_only_axis_independent() {
    let nda = Some(DataRights::ClientNda);
    let open = Some(DataRights::OwnOpen);
    let secret = Some(Sensitivity::Secret);
    let normal = Some(Sensitivity::Normal);
    for (rights, sensitivity, export, fallback, listed, valid) in [
        (None, None, false, None, false, true),
        (open, normal, true, None, true, false),
        (open, normal, false, open, true, false),
        (None, None, false, nda, false, true),
        (open, normal, true, nda, false, false),
        (open, normal, true, nda, true, true),
        (nda, normal, false, nda, true, false),
        (open, secret, false, nda, true, false),
    ] {
        assert_eq!(
            validate_allowlist_axes(rights, sensitivity, export, fallback, listed),
            valid,
            "{rights:?} {sensitivity:?} export={export} fallback={fallback:?} listed={listed}"
        );
    }
}

#[test]
fn unmatched_fallback_never_downgrades_nda_and_secret_alone_vetoes_export() {
    let nda = Some(DataRights::ClientNda);
    let open = Some(DataRights::OwnOpen);
    let secret = Some(Sensitivity::Secret);
    let normal = Some(Sensitivity::Normal);
    assert_eq!(
        resolve_allowlist_axes(open, secret, Some(true), nda, true),
        (open, secret, Some(false))
    );
    assert_eq!(
        resolve_allowlist_axes(nda, normal, Some(true), None, false),
        (nda, secret, Some(false))
    );
    assert_eq!(
        resolve_allowlist_axes(open, normal, None, None, false),
        (open, normal, None)
    );
}

#[test]
fn rule_metadata_and_each_independent_export_veto_survive_parsing() -> Result<(), SpecError> {
    let policy = ArchivePolicy::parse_toml(
        r"
        allow_export = true
        [[repo_rules]]
        pattern = 'git.example/org/*'
        data_rights = 'own_open'
        redact_extra_patterns = ['internal']
        exclude_paths = ['private/**']
        [[repo_rules]]
        pattern = 'git.example/org/restricted'
        data_rights = 'client_nda'
        [[path_rules]]
        pattern = '~/work/secret'
        default_sensitivity = 'secret'
        [[path_rules]]
        pattern = '/team/local'
        allow_export = false
        ",
    )?;
    let ordinary = &policy.repo_rules()[0];
    assert_eq!(ordinary.pattern(), "git.example/org/*");
    assert_eq!(ordinary.explicit_data_rights(), Some(DataRights::OwnOpen));
    assert_eq!(ordinary.redact_extra_patterns(), ["internal"]);
    assert_eq!(ordinary.exclude_paths(), ["private/**"]);
    assert_eq!(ordinary.explicit_allow_export(), None);
    assert!(!ordinary.vetoes_export());
    assert!(policy.apply_matched_rules(&[ordinary])?.allow_export());

    let nda = &policy.repo_rules()[1];
    let secret = &policy.path_rules()[0];
    let veto = &policy.path_rules()[1];
    assert_eq!(secret.explicit_sensitivity(), Some(Sensitivity::Secret));
    assert_eq!(veto.explicit_allow_export(), Some(false));
    for rule in [nda, secret, veto] {
        assert!(rule.vetoes_export(), "{}", rule.pattern());
        let resolved = policy.apply_matched_rules(&[rule, ordinary])?;
        assert_eq!(resolved.explicit_allow_export(), Some(false));
    }
    Ok(())
}

#[test]
fn escalation_clears_grants_and_rules_but_keeps_redactions_and_exclusions() -> Result<(), SpecError>
{
    let policy = ArchivePolicy::parse_toml(
        r"
        data_rights = 'own_open'
        allow_export = true
        unmatched_data_rights = 'client_nda'
        allow_repos = ['git.example/team/*']
        allow_paths = ['~/team']
        redact_extra_patterns = ['internal']
        exclude_paths = ['private/**']
        [[repo_rules]]
        pattern = 'git.example/team/private'
        data_rights = 'client_nda'
        [[path_rules]]
        pattern = '~/team/private'
        allow_export = false
        ",
    )?;
    assert_eq!(policy.schema_version(), "0.2");
    assert_eq!(
        policy.explicit_unmatched_data_rights(),
        Some(DataRights::ClientNda)
    );
    assert_eq!(policy.allow_repos(), ["git.example/team/*"]);
    assert_eq!(policy.allow_paths(), ["~/team"]);

    let locked = policy.escalate_client_nda()?;
    assert_eq!(locked, policy.materialize_resolution(&[], false)?);
    assert_eq!(locked.explicit_data_rights(), Some(DataRights::ClientNda));
    assert_eq!(locked.explicit_sensitivity(), Some(Sensitivity::Secret));
    assert_eq!(locked.explicit_allow_export(), Some(false));
    assert!(locked.classification().is_vault_only());
    assert_eq!(locked.redact_extra_patterns(), ["internal"]);
    assert_eq!(locked.exclude_paths(), ["private/**"]);
    assert_eq!(locked.repo_rules(), []);
    assert_eq!(locked.path_rules(), []);
    assert_eq!(locked.explicit_unmatched_data_rights(), None);
    assert_eq!(locked.allow_repos(), [] as [&str; 0]);
    assert_eq!(locked.allow_paths(), [] as [&str; 0]);
    assert_eq!(locked.escalate_client_nda()?, locked);
    Ok(())
}
