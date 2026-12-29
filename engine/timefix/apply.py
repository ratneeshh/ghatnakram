"""Solve a case's clocks and store corrections and conflicts. Events are never rewritten."""
import json
from datetime import datetime
from pathlib import Path

import duckdb

from .. import custody, vault
from .anchors import find_anchors, network_events, reconcile

def impossible(events):
    """Orders that no clock correction can explain, because one clock recorded both."""
    found, started, logon = [], {}, {}
    def ms(e):
        return datetime.fromisoformat(e["time_utc_uncorrected"]).timestamp() * 1000
    launches = [e for e in events if e.get("activity") == "Launch" and e.get("sensor_id") == "sysmon"]
    for e in launches:
        started[e.get("host"), e.get("process.uid")] = e
    for child in launches:
        parent = started.get((child.get("host"), child.get("process.parent_uid")))
        if parent and ms(child) + child["precision_ms"] < ms(parent):
            found.append(("child before parent", [child["event_id"], parent["event_id"]]))
    sessions = [e for e in events if e.get("logon.type") is not None and e.get("session_id")]
    for e in sorted((e for e in sessions if e["activity"] == "Logon"), key=ms):
        logon.setdefault((e.get("host"), e["session_id"]), e)
    for off in (e for e in sessions if e["activity"] == "Logoff"):
        on = logon.get((off.get("host"), off["session_id"]))
        if on and ms(off) + off["precision_ms"] < ms(on):
            found.append(("logoff before logon", [off["event_id"], on["event_id"]]))
    return found

def run(case_dir, actor):
    events = network_events(case_dir)
    if not events:
        raise ValueError("no network events: nothing can anchor the clocks")
    solution, _ = reconcile(events)
    times = {}
    for a, ea, b, eb in find_anchors(events):
        times.setdefault(a, []).append(ea["ms"])
        times.setdefault(b, []).append(eb["ms"])
    offsets = []
    for clock in sorted(solution.dist):
        low, high = solution.bounds(clock)
        seen = times.get(clock, [])
        bounded = low is not None and high is not None
        offsets.append({"clock": clock, "low_ms": low, "high_ms": high,
                        "offset_ms": (low + high) // 2 if bounded else None,
                        "anchors": len(seen), "anchor_span_ms": max(seen) - min(seen) if seen else None,
                        "status": "reference" if clock == solution.reference
                        else "corrected" if bounded else "uncorrected: not enough anchors"})
    with vault.open_db(case_dir) as db:
        declared = dict(db.execute("SELECT file_id, host FROM evidence_file").fetchall())
    db = duckdb.connect(str(Path(case_dir) / "events.duckdb"), config={"memory_limit": "1GB"})
    try:
        by_clock = {o["clock"]: o for o in offsets}
        rows = []
        for file_id, host, source in db.execute(
                "SELECT DISTINCT file_id, host, source_type FROM event").fetchall():
            name = declared.get(file_id)
            clock = (f"zeek:{name if name != 'unknown' else file_id}" if source == "zeek"
                     else f"host:{host}")
            o = by_clock.get(clock)
            if o and o["offset_ms"] is not None:
                rows.append((file_id, host, o["offset_ms"], (o["high_ms"] - o["low_ms"]) // 2))
        data = [json.loads(r[0]) for r in db.execute(
            "SELECT data FROM event WHERE class_name IN ('Process Activity', 'Authentication')").fetchall()]
        conflicts = [{"kind": kind, "events": ids} for kind, ids in impossible(data)]
        conflicts += [{"kind": "contradictory anchors", "events": c.why.split("|")}
                      for c, _ in solution.dropped]
        db.execute("BEGIN")
        db.execute("CREATE OR REPLACE TABLE correction(file_id VARCHAR, host VARCHAR, "
                   "offset_ms BIGINT, uncertainty_ms BIGINT)")
        if rows:
            db.executemany("INSERT INTO correction VALUES (?,?,?,?)", rows)
        db.execute("CREATE OR REPLACE TABLE timefix(data VARCHAR)")
        result = {"reference": solution.reference, "offsets": offsets, "conflicts": conflicts}
        db.execute("INSERT INTO timefix VALUES (?)", [json.dumps(result)])
        db.execute("COMMIT")
    finally:
        db.close()
    with vault.open_db(case_dir) as db:
        custody.append(db, actor, "timefix.run", "case",
                       {"reference": solution.reference, "conflicts": len(conflicts)})
    return result
