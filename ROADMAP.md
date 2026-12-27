# Roadmap

| Row | Work | Due | State |
|---|---|---|---|
| 1 | **Chrono exit** (RUSTSEC-2026-0543). Design: `jiff` 1, already used for time zones since 1.3.2: `Timestamp`, `civil::Time`, `civil::Weekday`, `SignedDuration`; re-export `jiff`; keep the 1.x serialized form. Breaking (chrono types are public API). | 2027-01-16 | Done: 2.0.0 published, tagged v2.0.0 (PR #12) |
| 2 | `cargo deny` CI job (was to carry a dated ignore for RUSTSEC-2026-0543; row 1 landed with it, so there is no ignore). | 2026-12-17 | Done (PR #12) |
| 3 | **CI job that builds `examples/middleware`** (a non-member package no CI builds, so it rotted). Comes first: it makes rows 4-7 checkable. | 2027-01-09 | Job `examples` written in ci.yml (PR #14), all four bins `ported: true`; then required in branch protection (PM) |
| 4 | Port `examples/middleware/axum_middleware.rs` to axum 0.8 (`async_trait` removed, `Handler` bounds; measured 14 errors at 82b9171). Done only when its bin compiles. | 2027-01-16 | Done: bin compiles (PR #14); gated by the `examples` CI job |
| 5 | Port `examples/middleware/warp_middleware.rs` to warp 0.4 (`warp::hyper`, `warp::serve`; 4 errors at 82b9171). | 2027-01-23 | Done: bin compiles (PR #14); gated by the `examples` CI job |
| 6 | Port `examples/middleware/rocket_middleware.rs` to current rocket (`Outcome::Failure` gone; 14 errors, uncompilable before PR #14). | 2027-01-30 | Done: bin compiles (PR #14); gated by the `examples` CI job |
| 7 | Port `examples/middleware/actix_middleware.rs` to current actix-web (5 errors, uncompilable before PR #14). | 2027-02-06 | Done: bin compiles (PR #14); gated by the `examples` CI job |
| 8 | **Storage for `DatabaseStorage`** (owner: role-system lane). Today every synchronous `Storage` method of `DatabaseStorage` returns an error (src/database.rs), so it cannot back a `RoleSystem`; it works only through its own `*_async` methods. Design question: keep the sync `Storage` trait and block on the pool, add an async storage trait for `AsyncRoleSystem`, or load roles from the database into a memory-backed system; what a consumer needs. [ASK] to pm-ants first. | - | Decided (pm-ants ruled option C: load from the database into a memory-backed system); built as `DatabaseBackedRoleSystem` (#15); README states the remaining behaviour of `DatabaseStorage` and a unit test pins it |
