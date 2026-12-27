# Mutation testing record

Tool: `cargo-mutants 27.1.0`, run as `cargo mutants --timeout 120 -j 1` (one mutant at a time, 120 s per-mutant timeout; a TIMEOUT would count as unconfirmed, not caught).

## Full run

- Source: `src/` of `origin/main` at `114705a`, default features.
- Baseline: unmutated build 40 s, tests 24 s.
- Result: **1122 mutants = 927 caught + 27 missed + 0 timeout + 168 unviable.**
- The 27 missed: `init_audit_logger`; `JwtContext` and `SessionContext` `get_context` and `is_valid`; `BatchResult` (`add_success`, `add_failure`, `success_rate`, `all_succeeded`, `total_operations`); `batch_check_permissions`; `batch_role_operations`; `CacheEntry::has_tag`.

## Reruns after adding tests (branch `auth-context-tests`)

- 65 mutants matching the 27 misses plus neighbours, at `228b624`: 44 caught, 5 missed, 16 unviable. All 27 originals caught. The 5 missed were bound checks in `src/temporal.rs` (lines 145, 151, 288) that the full run had caught through another test set.
- After the temporal boundary tests (`771aeb1`): the 22 `temporal.rs` mutants = 19 caught + 3 unviable + 0 missed.
- Changed cache code (`drop_ended_elevations`, `check_permission_with_context`, `src/core.rs`), at `cache-clear-local` `cd20f00`: 9 mutants = 9 caught. Control: at `ce7cc85`, before `tests/cache_ttl.rs`, the same selection gave 5 caught + 4 missed.

## Limits

- The reruns used regex selections, not a full run; a full rerun at a later head has not been done.
- Unviable mutants (do not compile) are not evidence either way.
- Caught means some test failed, not that the test is a good one.
