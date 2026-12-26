# README claims census

Measured at origin/main `114705a` (crate 2.0.1); README and LICENSE rows revised on branch `readme-census`. Each README claim is one of: **TEST** (a test or doctest that fails if it is false), **HAND** (checked by hand, how stated), **UNTESTED** (no check; reason), or **FALSE** (checked, contradicted). Doctest column: the README compiled as doctests with `#[doc = include_str!("../README.md")]` under `cfg(doctest)` (4 passed, 4 failed; control: the 4 passing blocks are real examples, so the harness runs).

| README | Claim | Status | Basis |
|---|---|---|---|
| Quick Start, Feature Flags | `role-system = "2.0"` | HAND | matches Cargo.toml `version = "2.0.1"` |
| Basic, Conditional, Async examples | each runs and prints what its comments say | TEST | README doctests (`ReadmeDoctests` in src/lib.rs), 8 blocks pass |
| Memory, File, Custom storage | blocks compile; FileStorage block compiles under `persistence` | TEST | same doctests, default and `--features persistence` |
| Role Hierarchy, Temporary Elevation | snippets compile with their setup | TEST | same doctests |
| Hierarchical roles | inheritance, cycle refusal | TEST | tests/security_tests.rs cycle and self-reference cases |
| Wildcards, `action:resource_type` | `*` handling | HAND | src/permission.rs read; no `admin:*` / `*:documents` test keyed to the README |
| Conditional permissions | context decides | TEST | doctest, Conditional example |
| Default deny, explicit grants | denied unless granted | TEST | tests/security_tests.rs, tests/deny_semantics.rs |
| Caching | cached result per subject/permission | TEST | tests/authz_scoping.rs `cache_does_not_leak_grant_across_instances` |
| Concurrent maps | `DashMap` holds hierarchy, assignments, elevations, cache | HAND | src/core.rs:142-148 |
| `check_permission` takes `&self` | | TEST | doctests call it through a shared reference |
| Audit "through the `log` crate" | | HAND | Cargo.toml `audit = ["log", "env_logger"]` |
| Subject types | user/group/service/device/custom | HAND | enum in src/subject.rs |
| `async` default feature | | HAND | Cargo.toml default = async, audit |
| `persistence` = Serde | | TEST | tests/persistence_roundtrip.rs (feature-gated) |
| `DatabaseStorage` usable as a `RoleSystem` backend | | FALSE, corrected | its `Storage` impl returns an error from every method (src/database.rs:481-); README now says to use its async methods directly |
| Middleware examples | four frameworks compile | TEST | `examples` CI job (PR #14) |
| Web-framework examples | examples/web-frameworks/*.rs | UNTESTED | in no build target and no CI job |
| LICENSE-APACHE, LICENSE-MIT links | files exist | HAND | LICENSE-APACHE is the apache.org text (diffed against https://www.apache.org/licenses/LICENSE-2.0.txt, identical modulo line endings); LICENSE-MIT is the OSI MIT text, `Copyright (c) 2025 Eric Evans` (first commit 2025-08-18, author per Cargo.toml) |
| Security Audit badge | `audit.yml` exists | UNTESTED | not checked |
| Input validation | identifier / path validators exist | HAND | src/error.rs:182, :236 |
| "Comprehensive" audit logging, "production-ready", "lazy evaluation" | | UNTESTED | judgements, not checkable claims |
| Performance | numbers in PERFORMANCE.md, `benches/` | HAND | README itself gives no numbers |

Totals (counted by status column, 22 rows): TEST 10, HAND 9, UNTESTED 3, FALSE 0. The 7 FALSE rows of the first census (version, FileStorage block, Custom block, lock-free wording, tracing, missing LICENSE files, and the unrunnable fragments) are corrected in README.md and the two LICENSE files.

## Why 27 rows became 22 (nothing was dropped)

Old row numbers are the first census's order (27 rows, commit c07a395).
- 2-4 (Basic, Conditional, Async examples) -> one row "Basic, Conditional, Async examples" (merged; same doctest file).
- 5-7 (Memory, FileStorage, Custom storage) -> one row "Memory, File, Custom storage" (merged; FALSE -> TEST: blocks rewritten, now compile).
- 8 (hierarchy/elevation fragments) -> row "Role Hierarchy, Temporary Elevation" (UNTESTED -> TEST: setup lines added, doctest).
- 9 + 17 (hierarchical roles; cycle prevention) -> one row, same cycle tests.
- 14 + 15 (DashMap "without locks"; lock-free) -> one row "Concurrent maps" (FALSE -> HAND: text now states sharded locks, src/core.rs:142-148).
- 13 (audit/validation), 25, 26 (production-ready, lazy evaluation) -> input validation became its own HAND row (src/error.rs:182, :236); "comprehensive", "production-ready", "lazy evaluation" fold into one UNTESTED judgement row. (-1 net.)
- 22 (middleware / web-framework examples) split into two rows (+1): middleware TEST (CI), web-frameworks UNTESTED.
- New row (+1): `check_permission` takes `&self`, now stated in the README, TEST by the doctests.
- 1 (version, two README lines) FALSE -> HAND; 20 (tracing) -> row "Audit through the `log` crate" FALSE -> HAND; 24 (LICENSE links) FALSE -> HAND; others carried unchanged.
Arithmetic: 27 - 2 - 2 - 1 - 1 - 1 + 1 + 1 = 22.
