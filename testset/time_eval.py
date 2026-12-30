"""Inject clock offsets in memory and measure recovery and event ordering.
Usage: python -m testset.time_eval CASE_DIR"""
import json
import sys
from datetime import datetime
from pathlib import Path

import duckdb

from engine import vault
from engine.timefix.anchors import network_events, reconcile

INJECT = [("none", 0), ("5 s", 5), ("3 min", 180), ("7 min", 420), ("2 h", 7200),
          ("wrong zone +5:30", 19800)]
APART_MS = 5000  # only judge pairs further apart than any doubt about the recorded order

def timed_events(case_dir):
    """Every mapped event with a trustworthy zone, as (clock, ms, precision_ms)."""
    with vault.open_db(case_dir) as db:
        declared = dict(db.execute("SELECT file_id, host FROM evidence_file").fetchall())
    db = duckdb.connect(str(Path(case_dir) / "events.duckdb"))
    rows = db.execute("SELECT data FROM event WHERE class_name <> 'Unmapped'").fetchall()
    db.close()
    out = []
    for (data,) in rows:
        e = json.loads(data)
        if e.get("zone_source") == "assumed" or not e.get("time_utc_uncorrected"):
            continue
        clock = (f"zeek:{declared.get(e['evidence_file_id'])}" if e["sensor_id"] == "zeek"
                 else f"host:{e.get('host')}")
        ms = round(datetime.fromisoformat(e["time_utc_uncorrected"]).timestamp() * 1000)
        out.append((clock, ms, e["precision_ms"]))
    return out

def score(events, solution, target, skew_ms):
    """Cross-clock pairs involving the skewed clock. Truth = order before injection."""
    skewed = [e for e in events if e[0] == target]
    others = [e for e in events if e[0] != target]
    n = naive = right = wrong = 0
    for a in skewed:
        for b in others:
            if abs(a[1] - b[1]) <= APART_MS:
                continue
            truth = "before" if a[1] < b[1] else "after"
            moved = (a[0], a[1] + skew_ms, a[2])
            n += 1
            naive += ("before" if moved[1] < b[1] else "after") == truth
            verdict = solution.order(moved, b)
            right += verdict == truth
            wrong += verdict not in (truth, "cannot tell")
    return n, naive, right, wrong

def main(case_dir):
    network, events = network_events(case_dir), timed_events(case_dir)
    base, _ = reconcile(network)
    hosts = sorted({e["clock"] for e in network if e["clock"].startswith("host:")})
    lines = ["| Skewed clock | Injected | Recovery error (ms) | Pairs | Plain sort correct |"
             " Ours correct | Ours wrong | Cannot tell |", "|---|---|---|---|---|---|---|---|"]
    for target in hosts:
        for label, seconds in INJECT:
            skew = seconds * 1000
            moved = [dict(e, ms=e["ms"] + skew) if e["clock"] == target else e for e in network]
            solution, _ = reconcile(moved)
            (low0, high0), (low, high) = base.bounds(target), solution.bounds(target)
            error = "no anchors" if None in (low, high, low0, high0) else (low + high - low0 - high0) // 2 + skew
            n, naive, right, wrong = score(events, solution, target, skew)
            pct = lambda x: f"{100 * x / n:.1f}%" if n else "-"
            lines.append(f"| {target.split(':')[1].split('.')[0]} | {label} | {error} | {n} |"
                         f" {pct(naive)} | {pct(right)} | {pct(wrong)} | {pct(n - right - wrong)} |")
    notes = ["# Time reconciliation evaluation", "",
             f"Pairs are from different clocks and more than {APART_MS / 1000:.0f} s apart before injection;"
             " that order is taken as the truth.",
             "Recovery error is relative to the estimate without injection. The true offsets are unknown.",
             "A constant injected offset does not change which connections match, so near-zero error is"
             " expected. It shows the solver is consistent, not that real skew is measured this well.", ""]
    text = "\n".join(notes + lines) + "\n"
    Path("docs/evaluation_time.md").write_text(text, encoding="utf-8")
    print(text)

if __name__ == "__main__":
    main(sys.argv[1])
