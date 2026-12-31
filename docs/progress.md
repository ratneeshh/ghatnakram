# Progress
Phase 0, partial.
- Done: evidence vault, custody chain, manifest v1, verify, CLI, 4 tests.
- Not done: API, web shell, job table, Docker Compose, CI, lint, dataset inventory, threat model.
- Limit: removing entries from the END of the custody log is not detected unless the chain head was saved elsewhere.
- Limit: a hash shows a file is unchanged since intake, not that the log was truthful before that.
- Phase 1: winjson parser. Baseline: 196081 records in 9.4 s, 0 rejected.
- Sysmon 1/3 and Security 4688 mapped. APT29 day 1: 2136 mapped, 193945 unmapped, 0 rejected; 447/447 Sysmon starts pair with a 4688.
- Parse job baseline (APT29 day 1): 196081 records, 43.7 s, peak about 2.0 GB.
- Zeek conn/dns mapped. PsExec: 12 Zeek conns, 8 Sysmon 3, 11 matches, median -0.506 s through the pipeline.
- winjson mapping v4 (18 entries): APT29 day 1 83257 mapped, 112824 unmapped, 0 rejected; PsExec 2237 mapped, 0 rejected.
- Phase 3 evaluation (PsExec, injected offsets >= 3 min): plain sort 46-57% of cross-clock pairs correct; ours 94-98% correct, 0 wrong, rest cannot tell.
- Phase 4 step 1: APT29 day 1 graph: 2149 nodes; from the seed it reaches sdclt/control, sdelete, accessChk and a Startup shortcut. 32 links rejected for order (not yet examined).
