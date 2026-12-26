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
