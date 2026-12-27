# README reader trial

Reader: a Sonnet subagent (model pinned), given only README.md at `4b57cec` (394 lines), no commands, no other files. It reported 25 gaps. Each was checked against the README text by the lane (one reader, one checker: same lane wrote the README, so the verdicts are the lane's reading).

Verdicts: **real** = the README does not answer it; **dup** = same gap as another; **guess-open** = a question about design or the project that a README need not answer, or needs a measurement.

Result: **22 real, 1 dup, 2 guess-open (25).** The verified count (22) is the trend number for later trials.

| # | Gap (short) | Verdict |
|---|---|---|
| 1 | Default feature set unstated; how to turn off Tokio; does `features=[..]` add to defaults | real |
| 2 | `Subject::new` vs `Subject::user` difference | real |
| 3 | Hierarchy example never shows inheritance changing a result | real (direction is stated by the comment, the example does not exercise it) |
| 4 | Which methods take `&mut self`; sharing across threads | real |
| 5 | Panicking condition closure; plain check with no context; persistence of closures | real |
| 6 | Does the library evaluate time; forged context | guess-open |
| 7 | MSRV, changelog link, 1.x migration | real |
| 8 | Builder options; async system shareable; relation to sync system | real |
| 9 | `super_admin` vs `*` wildcards; bypasses conditions? | real |
| 10 | Parsing "read:documents"; partial globs; "Optimized Pattern Matching" undefined | real |
| 11 | Is the resource id used in matching (per-instance grants)? | real |
| 12 | `new()` vs `RoleSystem::<MemoryStorage>::new()` | real |
| 13 | `RoleSystemConfig` contents; file format, atomicity, concurrent processes | real |
| 14 | Storage `&mut self` under shared access; async storage trait | real |
| 15 | No database backend named; what `Storage` persists; `database`/`telemetry`/`all` features unlisted | real |
| 16 | Duplicated feature bullets; Custom subject constructor | dup (constructor part = gap 2; duplicated bullets noted under 1) |
| 17 | Role to a group reaches its members? | real |
| 18 | `None` duration; expiry; revocation | real |
| 19 | Error on unregistered role / cycle; max depth | real |
| 20 | Cache invalidation, bounds; no numbers for "production-ready" | real |
| 21 | What audit logs; levels; sensitive fields | real |
| 22 | What validation does; error returned | real |
| 23 | Error type; `Err` vs `Ok(false)` for unknown subject | real |
| 24 | Middleware shipped? framework versions; JWT-to-role mapping | real |
| 25 | Maturity, maintainers, COAD unexplained | guess-open |

Not done: README edits for these gaps (next PR candidates, grouped: API contract 2,4,8,9,10,11,12,14,17,18,19,23; configuration 1,7,13,15; behaviour 5,20,21,22,24).

## Round 2

Same reader setup (Sonnet, README only, nothing run) on the README at the head of the round-1 fixes. 25 gaps reported; verified against the README text: **17 real, 1 dup, 2 not a gap, 5 guess-open (25)**. Round 1 was 22 real, so the trend is down but not flat.

Real (answered in the README on this branch): assignments after restart and no export/import; how `DatabaseStorage` is built and that its sync `Storage` methods error (this also corrected a wrong README claim that it was a usable `RoleSystem` backend); custom-storage name collision, `Send + Sync`, how to plug it in; builder defaults; `init_audit_logger` feature gating, double-init panic and `enable_audit` vs the `audit` feature; elevation parameter type and difference from `assign_role`; condition closure type and conditional roles with `FileStorage`; Group wording contradiction; which constructors to use with user input; empty resource id; `jiff` in the public API; `telemetry` and the redundant `audit` in the features example; relative links and the "5-10 lines" claim; the full `Error` list; `Send + Sync` of `RoleSystem`; "Context validation" wording.
Dup: relative links (counted once). Not a gap (README already says so): cache age after a change, no early elevation revoke.
Guess-open: inheritance redundancy and depth counting, why `super_admin` says both APIs, why no `rust-version`, per-resource ownership at scale, cache eviction.

## Round 3

README at `cbda39d`, same reader setup but the prompt asked it to be exhaustive, so **this count is not comparable with rounds 1 and 2** (50 raw gaps reported). Verified by the lane against the README text (one reader, one checker): **33 real, 4 dup, 5 not a gap, 8 guess-open (50)**.

Raw numbers by verdict:
- Real: 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 17, 19, 20, 22, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 37, 38, 41, 42, 47, 48.
- Dup: 9 (of 4), 18 (of 10), 23 (of 8), 39 (of 26).
- Not a gap (README already says so): 16, 43, 44, 45, 50.
- Guess-open: 1, 21, 34, 35, 36, 40, 46, 49.

First batch of fixes is in `1be039c`. Still open (batch next, each re-gated): remove/update semantics under the cache, `Resource` wildcard matching, limits, `FileStorage` crash safety, telemetry content, builder precedence, runtime compatibility.

Next: round 4 with the rounds 1-2 prompt, so counts are like for like. Stop when verified is 0, or two equal counts have a stated reason.
