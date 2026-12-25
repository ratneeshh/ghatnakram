# Progress
Phase 0, partial.
- Done: evidence vault, custody chain, manifest v1, verify, CLI, 4 tests.
- Not done: API, web shell, job table, Docker Compose, CI, lint, dataset inventory, threat model.
- Limit: removing entries from the END of the custody log is not detected unless the chain head was saved elsewhere.
- Limit: a hash shows a file is unchanged since intake, not that the log was truthful before that.
- Phase 1: winjson parser. Baseline: 196081 records in 9.4 s, 0 rejected.
