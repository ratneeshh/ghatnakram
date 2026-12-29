"""Find connections that two clocks both recorded, then solve for clock corrections.
Usage: python -m engine.timefix.anchors CASE_DIR [--skew TEXT=SECONDS]"""
import argparse
import ipaddress
import json
from collections import defaultdict
from datetime import datetime
from itertools import combinations
from pathlib import Path
from statistics import median

import duckdb

from .. import vault
from .solver import anchor, solve

SLACK_MS = 2000   # how far two sensors may differ in stamping one connection
RANK_TUPLE = 4    # unique network 5-tuple

def network_events(case_dir):
    """Network events as dicts with a clock name and recorded time in ms."""
    with vault.open_db(case_dir) as db:
        declared = dict(db.execute("SELECT file_id, host FROM evidence_file").fetchall())
    db = duckdb.connect(str(Path(case_dir) / "events.duckdb"), config={"memory_limit": "1GB"})
    try:
        rows = db.execute("SELECT data FROM event WHERE class_name='Network Activity' "
                          "ORDER BY file_id, line").fetchall()
    finally:
        db.close()
    events = []
    for (data,) in rows:
        e = json.loads(data)
        if e["sensor_id"] == "zeek":     # one capture point is one clock
            host = declared.get(e["evidence_file_id"])
            clock = f"zeek:{host if host != 'unknown' else e['evidence_file_id']}"
        else:                            # every sensor on a host shares its clock
            clock = f"host:{e.get('host')}"
        stamp = e.get("time_utc_uncorrected")
        if stamp:
            ms = round(datetime.fromisoformat(stamp).timestamp() * 1000)
            events.append(dict(e, clock=clock, ms=ms))
    return events

def _key(e):
    """Protocol and both endpoints, in either direction. None if it cannot identify."""
    ends = [(e.get("src.ip"), e.get("src.port")), (e.get("dst.ip"), e.get("dst.port"))]
    if any(ip is None or port is None for ip, port in ends):
        return None
    if any(ipaddress.ip_address(ip.split("%")[0]).is_loopback for ip, _ in ends):
        return None                      # 127.0.0.1 means something else on every host
    return (str(e.get("network.protocol")).lower(), *sorted(ends))

def find_anchors(events):
    """(clock_a, event_a, clock_b, event_b) where each clock saw the key exactly once."""
    seen = defaultdict(lambda: defaultdict(list))
    for e in events:
        if key := _key(e):
            seen[key][e["clock"]].append(e)
    found = []
    for clocks in seen.values():
        once = sorted((c, v[0]) for c, v in clocks.items() if len(v) == 1)  # else ambiguous
        found += [(a, ea, b, eb) for (a, ea), (b, eb) in combinations(once, 2)]
    return found

def reconcile(events):
    found = find_anchors(events)
    deltas = defaultdict(list)
    for a, ea, b, eb in found:
        deltas[a, b].append(eb["ms"] - ea["ms"])
    middle = {pair: median(v) for pair, v in deltas.items()}
    constraints = []
    for a, ea, b, eb in found:
        slack = SLACK_MS + ea["precision_ms"] + eb["precision_ms"]
        deviation = round(abs(eb["ms"] - ea["ms"] - middle[a, b]))
        constraints += anchor(a, ea["ms"], b, eb["ms"], -slack, slack, RANK_TUPLE,
                              f"{ea['event_id']}|{eb['event_id']}", deviation)
    clocks = sorted({e["clock"] for e in events})
    # Reference: a network sensor if there is one, then the clock with most anchors.
    used = [c for a, _, b, _ in found for c in (a, b)]
    reference = max(clocks, key=lambda c: (c.startswith("zeek:"), used.count(c)))
    return solve(constraints, reference, clocks), deltas

def main():
    p = argparse.ArgumentParser(prog="python -m engine.timefix.anchors")
    p.add_argument("case_dir")
    p.add_argument("--skew", help="TEXT=SECONDS: add skew, in memory only, to clocks containing TEXT")
    x = p.parse_args()
    events = network_events(x.case_dir)
    if not events:
        raise SystemExit("no network events in this case")
    if x.skew:
        text, seconds = x.skew.rsplit("=", 1)
        for e in events:
            if text.lower() in e["clock"].lower():
                e["ms"] += round(float(seconds) * 1000)
    solution, deltas = reconcile(events)
    print("reference:", solution.reference)
    for (a, b), v in sorted(deltas.items()):
        print(f"anchors {a} -> {b}: {len(v)}, b minus a in ms: min {min(v)} median {median(v)} max {max(v)}")
    for clock in sorted(solution.dist):
        print(f"correction for {clock} (ms): {solution.bounds(clock)}")
    print("constraints dropped as contradictory:", len(solution.dropped))

if __name__ == "__main__":
    main()
