"""Build causal edges from events using the YAML rules. Knows no attack or dataset.
Usage: python -m engine.link.graph CASE_DIR SEED_TEXT"""
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import duckdb
import yaml

RULES = Path(__file__).resolve().parents[2] / "rules" / "edges"
MAX_DEPTH, MAX_FANOUT = 10, 25

def load_rules(folder=RULES):
    return [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.yaml"))]

def _matches(event, want):
    return (event.get("class_name") == want["class_name"] and event.get("activity") == want["activity"]
            and ("has" not in want or event.get(want["has"]) is not None))

def _key(event, fields):
    """Lower-cased join values, or None if any is missing: never join on a blank."""
    values = [event.get(f) for f in fields]
    return None if any(v in (None, "") for v in values) else tuple(str(v).lower() for v in values)

def _ms(event):
    return datetime.fromisoformat(event["time_utc_uncorrected"]).timestamp() * 1000

def _timing(cause, effect):
    """Both events come from one host clock. A guessed zone proves nothing either way."""
    if "assumed" in (cause.get("zone_source"), effect.get("zone_source")):
        return "cannot tell"
    if _ms(cause) - cause["precision_ms"] > _ms(effect) + effect["precision_ms"]:
        return "cause is later"
    return "ok" if _ms(cause) <= _ms(effect) else "cannot tell"

def build(events, rules):
    """Return (nodes, edges, number rejected because the cause came after the effect)."""
    events = [e for e in events if e.get("time_utc_uncorrected")]
    nodes, edges, rejected = {}, {}, 0

    def node(event, spec):
        key = _key(event, spec["key"])
        if key is None:
            return None
        ident = (spec["type"], *key)
        nodes.setdefault(ident, {"type": spec["type"], "label": None})
        nodes[ident]["label"] = nodes[ident]["label"] or event.get(spec["label"])
        return ident

    def link(rule, source, target, evidence, timing):
        if source and target and source != target:
            edge = edges.setdefault((rule["id"], source, target), {
                "rule": rule["id"], "sentence": rule["sentence"], "causal": rule["causal"],
                "from": source, "to": target, "time": timing, "events": []})
            edge["events"] += [i for i in evidence if i not in edge["events"]]

    for rule in rules:
        if "event" in rule:                    # one record states the whole edge
            for e in events:
                if _matches(e, rule["event"]):
                    link(rule, node(e, rule["from"]), node(e, rule["to"]), [e["event_id"]], "ok")
            continue
        causes = defaultdict(list)
        for e in events:
            if _matches(e, rule["cause"]) and (key := _key(e, rule["cause"]["join"])):
                causes[key].append(e)
        for found in causes.values():
            found.sort(key=_ms)
        for e in events:
            if not _matches(e, rule["effect"]):
                continue
            candidates = causes.get(_key(e, rule["effect"]["join"]), [])
            usable = [c for c in candidates if _timing(c, e) != "cause is later"]
            rejected += bool(candidates) and not usable
            if usable:                         # the latest cause that can precede it
                c = usable[-1]
                link(rule, node(c, rule["from"]), node(e, rule["to"]),
                     [c["event_id"], e["event_id"]], _timing(c, e))
    return nodes, list(edges.values()), rejected

def chain(nodes, edges, seed):
    """Walk causes back from the seed and effects forward, with limits. Return text lines."""
    forward, back = defaultdict(list), defaultdict(list)
    for e in edges:
        if e["causal"]:
            forward[e["from"]].append(e)
            back[e["to"]].append(e)
    name = lambda n: f"{nodes[n]['type']} {nodes[n]['label'] or n[-1]}"
    lines, seen = [], set()

    def walk(at, table, end, depth, arrow):
        found = table.get(at, [])
        folders = defaultdict(list)      # files written and never run, by folder
        for e in found:
            if arrow == "->" and e["rule"] == "wrote" and e["to"] not in table:
                folders[str(nodes[e["to"]]["label"]).rsplit("\\", 1)[0]].append(e)
        bulk = {folder: group for folder, group in folders.items() if len(group) >= 3}
        for folder, group in sorted(bulk.items()):
            lines.append(f"{'  ' * depth}-> wrote -> {len(group)} files in {folder}")
        found = [e for e in found if not any(e in group for group in bulk.values())]
        shown = sorted(found, key=lambda e: (e["rule"] == "wrote", str(e[end])))[:MAX_FANOUT]
        for e in shown:
            other = e[end]
            note = "" if e["time"] == "ok" else f" [order: {e['time']}]"
            lines.append(f"{'  ' * depth}{arrow} {e['sentence']} {arrow} {name(other)[:110]}{note}")
            if depth < MAX_DEPTH and other not in seen:
                seen.add(other)
                walk(other, table, end, depth + 1, arrow)
        if len(found) > len(shown):
            lines.append(f"{'  ' * depth}... {len(found) - len(shown)} more not shown")

    lines.append(f"SEED {name(seed)}")
    lines.append("Causes (walking back):")
    walk(seed, back, "from", 1, "<-")
    lines.append("Effects (walking forward):")
    walk(seed, forward, "to", 1, "->")
    return lines

def load_events(case_dir):
    db = duckdb.connect(str(Path(case_dir) / "events.duckdb"))
    rows = db.execute("SELECT data FROM event WHERE class_name <> 'Unmapped' ORDER BY file_id, line").fetchall()
    db.close()
    events = [json.loads(r[0]) for r in rows]
    for e in events:
        e.pop("unmapped", None)
    return events

def main():
    case_dir, text = sys.argv[1], sys.argv[2].lower()
    nodes, edges, rejected = build(load_events(case_dir), load_rules())
    by_rule = defaultdict(int)
    for e in edges:
        by_rule[e["rule"]] += 1
    print("nodes:", len(nodes), "edges:", dict(by_rule), "rejected for order:", rejected)
    starts = {e["from"] for e in edges}
    seeds = [n for n in sorted(nodes, key=str) if nodes[n]["type"] == "process"
             and text in str(nodes[n]["label"]).lower() and n in starts]
    if not seeds:
        raise SystemExit(f"no process with '{text}' in its path")
    print(len(seeds), "matching process(es); showing the first")
    print("\n".join(chain(nodes, edges, seeds[0])[:80]))

if __name__ == "__main__":
    main()
