# ADR-0001: Require independent verification for RLVR rewards

Status: accepted
Date: 2026-12-30 · Decided by: owner · Confidence: high

## Context

The [plugin protocol](../plugin-protocol.md) says “Missing or `null` becomes `"success"`.” A successful restore proves that the archive can be read. Neither the plugin label nor a restored trace establishes that the task succeeded.

## Decision

Keep the source outcome and observed checks separate from the owner's explicit [assessments](../task-evidence.md). Require a matching independent verdict for each RLVR reward, bound to the case, revision and manifest digest. Count and skip unknown verdicts, including human acceptance without verification.

## Rejected

- Deriving rewards from exit codes would allow the recorded session to grade itself.
- Updating historical manifests would invalidate existing restore proofs and change the identity of the work being assessed.

## Consequences

- Old sessions can gain observations through a separate local projection. They acquire no implicit assessment.
- An RLVR export can be empty. Revisit the file interface if an independently authenticated verifier becomes available.

Enforced by: crates/docket-export/tests/rlvr/mod.rs, crates/docket-bin/tests/evidence/mod.rs, crates/docket-adapters/tests/adapters_suite/evidence.rs
Code: crates/docket-export/src/exporter.rs
