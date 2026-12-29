use tv_adapters::AdapterError;

pub(super) fn isolation_unavailable<T>(result: &Result<T, AdapterError>) -> bool {
    if !matches!(result, Err(AdapterError::PluginSandboxUnavailable)) {
        return false;
    }
    assert!(
        !cfg!(target_os = "macos") && std::env::var_os("TRACEVAULT_TEST_REQUIRE_SANDBOX").is_none(),
        "OS isolation is required for this test environment"
    );
    eprintln!(
        "Verified fail-closed refusal. Set TRACEVAULT_TEST_REQUIRE_SANDBOX=1 to require execution."
    );
    true
}
