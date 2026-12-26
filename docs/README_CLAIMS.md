# README claims census

Measured at origin/main `114705a` (crate 2.0.1). Each README claim is one of: **TEST** (a test or doctest that fails if it is false), **HAND** (checked by hand, how stated), **UNTESTED** (no check; reason), or **FALSE** (checked, contradicted). Doctest column: the README compiled as doctests with `#[doc = include_str!("../README.md")]` under `cfg(doctest)` (4 passed, 4 failed; control: the 4 passing blocks are real examples, so the harness runs).

| README line | Claim | Status | Basis |
|---|---|---|---|
| 71, 225 | `role-system = "0.1"` | FALSE | crate is 2.0.1 (Cargo.toml:3) |
| 87-125 | Basic example (hierarchy, check) | TEST (doctest) | passes, line 87 |
| 129-175 | Conditional-permission example | TEST (doctest) | passes, line 129 |
| 179-213 | Async example | TEST (doctest) | passes, line 179 |
| 234-238 | `RoleSystem::<MemoryStorage>::new()` | TEST (doctest) | passes, line 234 |
| 242-248 | FileStorage example | FALSE as shown | `FileStorage` only exists under `persistence`; the default-feature doctest fails E0432; also uses `?` outside a fn |
| 254-272 | Custom `Storage` impl | FALSE | fragment: `Role`/`Result` unimported, `Result` needs 2 args, trait items `role_exists, delete_role, list_roles, update_role` missing |
| 298-304, 320-323 | Hierarchy / elevation snippets | UNTESTED as shown | fragments with no `role_system`, `user`, `Duration` in scope; the API calls exist (`add_role_inheritance` core.rs:240, `elevate_role` core.rs:341) |
| 18, 53 | Hierarchical roles with inheritance | TEST | tests/security_tests.rs cycle cases; integration_tests.rs |
| 19, 54, 287-292 | Wildcards, `action:resource_type` | HAND | `*` handling read in src/permission.rs; no README-keyed test of `admin:*` / `*:documents` |
| 21, 56, 338 | Conditional permissions by context | TEST | doctest line 129 |
| 26, 334-335 | Default deny, explicit grants | TEST | tests/security_tests.rs, tests/deny_semantics.rs |
| 27, 28 | "Comprehensive" audit logging, input validation/sanitization | UNTESTED | "comprehensive" is not checkable; validation helpers exist (error.rs:182, :236) |
| 22, 58, 328 | Thread-safe via `DashMap` "without locks" | FALSE in part | DashMap is used in src/cache.rs only (cache.rs:60); DashMap shards use locks |
| 34 | "Efficient lock-free data structures" | FALSE | same; no lock-free structure in src |
| 33, 62, 327 | Permission caching | TEST | tests/authz_scoping.rs `cache_does_not_leak_grant_across_instances` |
| 336 | Cycle prevention | TEST | security_tests.rs create-cycle and self-reference cases |
| 57, 306-314 | Subject types user/group/service/device/custom | HAND | enum in src/subject.rs (Custom at :33) |
| 59, 219 | `async` feature (default) | HAND | Cargo.toml:27 default = async, audit |
| 61, 221 | Audit "with tracing" | FALSE | audit feature uses `log` + `env_logger` (Cargo.toml:30), not tracing |
| 60, 220 | `persistence` = Serde | HAND | Cargo.toml:29; tests/persistence_roundtrip.rs (feature-gated) |
| 40-41 | Middleware / web-framework examples | TEST (since PR #14) | `examples` CI job compiles all four middleware bins; examples/web-frameworks/*.rs are not in any build (UNTESTED) |
| 8 | Security Audit badge points at `audit.yml` | UNTESTED | not checked that workflow exists |
| 346-349 | LICENSE-APACHE, LICENSE-MIT linked | FALSE | `git ls-files` has no LICENSE file; both links are dead |
| 12 | "Production-ready" | UNTESTED | a judgement, not a testable claim |
| 330 | "Lazy evaluation" | UNTESTED | no test pins it |
| 325-330 | Performance claims | HAND | PERFORMANCE.md and `benches/`; no numbers in README |

Totals (counted by status column, 27 rows): TEST 10, HAND 5, UNTESTED 5, FALSE 7 (includes "as shown"/"in part" rows).
Fix candidates, none made here: version string, FileStorage/Custom blocks (`ignore` or complete), DashMap/lock-free wording, tracing->log, LICENSE files (PM: licence text needs a human/PM source).
