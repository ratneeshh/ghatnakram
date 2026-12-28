"""Apply a YAML mapping to raw records. Knows no dataset, host, user or attack."""
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

import yaml

NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "ghatnakram/event")

@dataclass(frozen=True)
class Result:
    status: str                 # mapped, unmapped or rejected
    event: dict | None = None
    reason: str | None = None

def load(path):
    with open(path, encoding="utf-8") as f:
        mapping = yaml.safe_load(f)
    index = {}
    for number, rule in enumerate(mapping["events"]):
        if "name" in rule:                  # for mappings that match any record
            index[("any", number)] = rule
            continue
        if "pattern" in rule:
            rule["regex"] = re.compile(rule["pattern"])
            index[("pattern", number)] = rule
            continue
        key = (("stream", rule["stream"]) if "stream" in rule
               else (rule["channel"].lower(), str(rule["event_id"])))
        if key in index:
            raise ValueError(f"two mapping entries for {key}")
        index[key] = rule
    mapping["index"] = index
    return mapping

def _hash_list(text):
    """'SHA1=AB,MD5=CD' -> {'sha1': 'ab', 'md5': 'cd'}"""
    pairs = (item.split("=", 1) for item in str(text).split(","))
    return {name.strip().lower(): value.strip().lower() for name, value in pairs}

CONVERT = {None: str, "int": lambda v: int(str(v), 0), "hash_list": _hash_list,
           "lower": lambda v: str(v).lower()}

def _list(value):
    if not isinstance(value, list):
        raise ValueError("not a list")
    return [str(item) for item in value]

CONVERT["list"] = _list
CONVERT["keep"] = lambda v: v
CONVERT["float"] = float

def _utc(value):
    """A time field the source defines as UTC -> ISO 8601 ending in Z."""
    t = datetime.fromisoformat(str(value))
    t = t.astimezone(timezone.utc) if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")

CONVERT["utc"] = _utc
# Seconds since 1970 -> the same ISO form.
CONVERT["epoch_utc"] = lambda v: _utc(datetime.fromtimestamp(float(v), timezone.utc).isoformat())
# Not every non-zero code is a failed password (some are MFA prompts), so say Error.
CONVERT["success_if_zero"] = lambda v: "Success" if str(v) == "0" else "Error"

def _get(fields, name):
    """A literal key first (Zeek has "id.orig_h"), else a path into nested objects."""
    if name in fields:
        return fields[name]
    value = fields
    for part in name.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value

def _resolve(spec, fields, nulls):
    """Return the value and the record fields it came from."""
    spec = spec if isinstance(spec, dict) else {"field": spec}
    if "or" in spec:                      # first part that has a value
        for part in spec["or"]:
            value, used = _resolve(part, fields, nulls)
            if value is not None:
                return value, used
        return None, set()
    if "join" in spec:                    # DOMAIN\\name, only if every part has a value
        parts = [_resolve(part, fields, nulls) for part in spec["join"]]
        if any(value is None for value, _ in parts):
            return None, set()
        return "\\".join(str(v) for v, _ in parts), set().union(*(u for _, u in parts))
    if "hashes" in spec:                  # {name: field} -> {name: lower-case hash}
        found = {name: str(fields[key]).lower() for name, key in spec["hashes"].items()
                 if fields.get(key) not in nulls}
        return (found or None), set(spec["hashes"].values())
    value = _get(fields, spec["field"])
    return (None if value in nulls else value), {spec["field"]}

def _syslog_time(text, year):
    """'Dec 10 06:55:46' has no year: use the declared one, else the year of receipt
    (the year before, if that would put the event after receipt)."""
    declared, received = year
    guess = declared or received.year
    t = datetime.strptime(f"{guess} {text}", "%Y %b %d %H:%M:%S")
    if not declared and t.date() > received.date():
        t = t.replace(year=guess - 1)
    return t, "declared" if declared else "assumed"

def _time(fields, spec, declared_offset, year=None):
    """Return the raw text, the field used, UTC, and where the zone came from."""
    name = spec["field"]
    if _get(fields, name) is None and spec.get("otherwise"):
        name = spec["otherwise"]
    raw = _get(fields, name)
    out = {"time_raw": None if raw is None else str(raw), "time_field": name, "time_utc_uncorrected": None,
           "zone_source": None, "precision_ms": spec["precision_ms"]}
    if raw is None:
        return out
    if spec.get("type") == "syslog" and not str(raw)[:4].isdigit():
        t, out["year_source"] = _syslog_time(str(raw), year)
    elif spec.get("type") == "epoch":     # seconds since 1970, UTC by definition
        t = datetime.fromtimestamp(float(raw), timezone.utc)
    else:
        t = datetime.fromisoformat(str(raw))
    if t.tzinfo:
        source = "stated"
    elif spec["zone"] == "stated":      # the field is defined to be UTC
        t, source = t.replace(tzinfo=timezone.utc), "stated"
    elif declared_offset is not None:
        t, source = t.replace(tzinfo=timezone(declared_offset)), "declared"
    else:
        t, source = t.replace(tzinfo=timezone.utc), "assumed"
    utc = t.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    out.update(time_utc_uncorrected=utc.replace("+00:00", "Z"), zone_source=source)
    return out

def parse_offset(text):
    """'-04:00' -> timedelta. 'unknown' or None -> None."""
    if text in (None, "unknown"):
        return None
    return datetime.fromisoformat("2000-01-01T00:00:00" + text).utcoffset()

def _from_message(message):
    """'Key: value' lines. The first occurrence wins, so later text cannot overwrite it.
    Split on newline only: splitlines() would also split on characters an attacker can type."""
    found = {}
    for line in str(message).split("\n"):
        match = re.match(r"([A-Za-z0-9]+): (.*)", line.rstrip("\r"))
        if match:
            found.setdefault(match[1], match[2])
    return found

def normalize(record, mapping, file_id, file_sha256, declared_offset=None, log_name="", year=None):
    if record.error:
        return Result("rejected", reason=record.error)
    fields = record.fields
    stream = None
    if mapping.get("match") == "stream":
        stream = fields.get("@stream")
        source = "@stream" if stream else "file name"
        stream = str(stream or log_name.removesuffix(".log"))
        key = ("stream", stream)
    else:
        key = (str(fields.get("Channel")).lower(), str(fields.get("EventID")))
    rule = mapping["events"][0] if mapping.get("match") == "any" else mapping["index"].get(key)
    if mapping.get("match") == "pattern":
        for candidate in mapping["events"]:
            found = (fields.get("program") == candidate["program"]
                     and candidate["regex"].fullmatch(fields.get("message", "")))
            if found:
                rule, fields = candidate, fields | found.groupdict()
                break
    event = {
        "event_id": str(uuid.uuid5(NAMESPACE, f"{file_sha256}|{record.locator}|{record.sha256}")),
        "source_type": mapping["source_type"], "mapping_version": mapping["version"],
        "evidence_file_id": file_id, "locator": record.locator, "record_sha256": record.sha256,
        "time_corrected": None, "uncertainty_ms": None,
    }
    if stream is not None:
        event.update(log_stream=stream, stream_from=source)
    try:
        if rule is None:
            event.update(class_name="Unmapped", **_time(fields, mapping["fallback_time"],
                                                         declared_offset, year))
            for target, spec in mapping.get("fallback_map", {}).items():
                event[target] = _resolve(spec, fields, [None, ""])[0]
            event["unmapped"] = dict(fields)
            return Result("unmapped", event)
        if fields.get(rule["time"]["field"]) is None and fields.get("Message"):
            structured = {k: v for k, v in fields.items() if v is not None}
            fields = _from_message(fields["Message"]) | structured  # structured wins
            event["fields_from"] = "Message"
        time = _time(fields, rule["time"], declared_offset, year)
        if time["time_utc_uncorrected"] is None:
            return Result("rejected", reason=f"missing time field {rule['time']['field']}")
        event.update(time, class_name=rule["class_name"], class_uid=rule["class_uid"],
                     activity=rule["activity"], sensor_id=rule["sensor"], **rule.get("set", {}))
        used = {"Channel", "EventID", time["time_field"]}
        nulls = [None, "", *rule.get("null_values", [])]
        for target, spec in rule["map"].items():
            value, consumed = _resolve(spec, fields, nulls)
            used |= consumed
            kind = spec.get("type") if isinstance(spec, dict) else None
            event[target] = None if value is None else CONVERT[kind](value)
    except (ValueError, TypeError, OverflowError, OSError) as e:
        return Result("rejected", reason=f"{type(e).__name__}: {e}")
    event["unmapped"] = {k: v for k, v in record.fields.items() if k not in used}
    return Result("mapped", event)
