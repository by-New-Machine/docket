## Summary

<!-- Describe what changed and why. Remember: human contributors only — no AI Co-Authored-By trailers. -->

## Evidence

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings`
- [ ] `cargo clippy --locked -p docket-vault --features raw-custody --all-targets -- -D warnings`
- [ ] `cargo run --locked -p docket-spec --bin emit-schemas -- --check`
- [ ] `cargo test --locked --workspace`
- [ ] `cargo test --locked -p docket-vault --features raw-custody`
- [ ] Verified 0 `raw-custody` in `docket-gateway`, `docket-export`, `docket-improve`, `docket-daemon` and separate release build symbol checks
- [ ] Confirmed all fixtures/tests use synthetic non-identifying data (synthetic tokens assembled via `concat!`)

## Security / Data-Rights Impact

<!-- Note any custody, redaction, policy, schema, or compatibility impact, or write "None". -->
