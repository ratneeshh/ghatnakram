# Time reconciliation evaluation

Pairs are from different clocks and more than 5 s apart before injection; that order is taken as the truth.
Recovery error is relative to the estimate without injection. The true offsets are unknown.
A constant injected offset does not change which connections match, so near-zero error is expected. It shows the solver is consistent, not that real skew is measured this well.

| Skewed clock | Injected | Recovery error (ms) | Pairs | Plain sort correct | Ours correct | Ours wrong | Cannot tell |
|---|---|---|---|---|---|---|---|
| WORKSTATION5 | none | 0 | 680277 | 100.0% | 98.4% | 0.0% | 1.6% |
| WORKSTATION5 | 5 s | 0 | 680277 | 100.0% | 98.4% | 0.0% | 1.6% |
| WORKSTATION5 | 3 min | 0 | 680277 | 56.8% | 98.4% | 0.0% | 1.6% |
| WORKSTATION5 | 7 min | 0 | 680277 | 56.8% | 98.4% | 0.0% | 1.6% |
| WORKSTATION5 | 2 h | 0 | 680277 | 56.8% | 98.4% | 0.0% | 1.6% |
| WORKSTATION5 | wrong zone +5:30 | 0 | 680277 | 56.8% | 98.4% | 0.0% | 1.6% |
| WORKSTATION6 | none | 0 | 727429 | 100.0% | 94.1% | 0.0% | 5.9% |
| WORKSTATION6 | 5 s | 0 | 727429 | 100.0% | 94.1% | 0.0% | 5.9% |
| WORKSTATION6 | 3 min | 0 | 727429 | 45.7% | 94.1% | 0.0% | 5.9% |
| WORKSTATION6 | 7 min | 0 | 727429 | 45.7% | 94.1% | 0.0% | 5.9% |
| WORKSTATION6 | 2 h | 0 | 727429 | 45.7% | 94.1% | 0.0% | 5.9% |
| WORKSTATION6 | wrong zone +5:30 | 0 | 727429 | 45.7% | 94.1% | 0.0% | 5.9% |
