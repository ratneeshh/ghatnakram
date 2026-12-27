"""Pick 20 real records per sensor for hand checking.
Usage: python -m tests.make_golden FILE...   (writes tests/golden/)"""
import json
import sys
from collections import defaultdict
from pathlib import Path

from engine.normalize import mapping
from engine.parsers import winjson

OUT = Path("tests/golden")

def normalize(raw, log_name, rules):
    record = winjson._decode(1, raw.encode())
    offset = mapping.parse_offset("-04:00")
    return mapping.normalize(record, rules, "golden", "0" * 64, offset, log_name).event

def main(paths):
    rules = {n: mapping.load(f"mappings/{n}.yaml") for n in ("winjson", "zeek")}
    groups = defaultdict(lambda: defaultdict(list))  # sensor -> event type -> cases
    for path in map(Path, paths):
        source = "zeek" if path.suffix == ".log" else "winjson"
        for record in winjson.parse(path):
            if record.error or len(record.raw) > 4000:  # keep them readable
                continue
            raw = record.raw.decode()
            event = normalize(raw, path.name, rules[source])
            if not event or event["class_name"] == "Unmapped":
                continue
            kind = groups[event["sensor_id"]][str(event.get("log_stream") or record.fields.get("EventID"))]
            if len(kind) < 20:
                kind.append({"source": source, "log_name": path.name, "raw": raw,
                             "expected": event})
    OUT.mkdir(exist_ok=True)
    review = ["# Golden fixtures: check each normalized value against its raw record\n"]
    for sensor, kinds in sorted(groups.items()):
        queues, cases = [list(v) for _, v in sorted(kinds.items())], []
        while len(cases) < 20 and any(queues):  # one of each type in turn
            cases += [q.pop(0) for q in queues if q][: 20 - len(cases)]
        (OUT / f"{sensor}.json").write_text(json.dumps(cases, indent=1))
        for i, case in enumerate(cases, 1):
            fields = {k: v for k, v in json.loads(case["raw"]).items() if k != "Message"}
            shown = {k: v for k, v in case["expected"].items() if k != "unmapped"}
            review.append(f"## {sensor} {i}: {shown['class_name']} / {shown['activity']}\n\n"
                          f"Raw:\n```json\n{json.dumps(fields, indent=1)}\n```\n"
                          f"Normalized:\n```json\n{json.dumps(shown, indent=1)}\n```\n")
        print(sensor, len(cases), "cases,", len(kinds), "event types")
    (OUT / "review.md").write_text("\n".join(review))

if __name__ == "__main__":
    main(sys.argv[1:])
