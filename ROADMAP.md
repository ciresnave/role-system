# Roadmap

| Row | Work | Due | State |
|---|---|---|---|
| 1 | **Chrono exit** (RUSTSEC-2026-0543). Design: `jiff` 1, already used for time zones since 1.3.2: `Timestamp`, `civil::Time`, `civil::Weekday`, `SignedDuration`; re-export `jiff`; keep the 1.x serialized form. Breaking (chrono types are public API). | 2027-01-16 | In the PR that adds this file; release pending |
| 2 | `cargo deny` CI job (was to carry a dated ignore for RUSTSEC-2026-0543; row 1 landed with it, so there is no ignore). | 2026-12-17 | In the same PR |
