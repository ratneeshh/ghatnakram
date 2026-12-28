"""CloudTrail: one JSON object per line, or AWS's {"Records": [...]} file.
In a Records file, "line:N" means the Nth record."""
import hashlib
import json
import re
from dataclasses import replace

from . import winjson
from .winjson import RawRecord

MAX_FILE = 256 * 1024 * 1024
START = re.compile(rb'(?:\xef\xbb\xbf)?\s*\{\s*"Records"\s*:\s*\[')
GAP = re.compile(r"[\s,]*")

def _with_id(record):
    event_id = (record.fields or {}).get("eventID")
    return replace(record, record_id=None if event_id is None else str(event_id))

def _bad(number, raw, reason):
    return RawRecord(f"line:{number}", None, raw, hashlib.sha256(raw).hexdigest(), None, reason)

def _records(path):
    data = path.read_bytes()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        yield _bad(1, data, "file is not UTF-8")
        return
    decoder, at, number = json.JSONDecoder(), text.index("[") + 1, 0
    while True:
        at = GAP.match(text, at).end()
        if text.startswith("]", at):
            return
        number += 1
        try:
            value, end = decoder.raw_decode(text, at)
        except (ValueError, RecursionError):
            yield _bad(number, text[at:].encode(), "broken JSON: this and any later records")
            return
        raw = text[at:end].encode()  # the record's exact original bytes
        if isinstance(value, dict):
            yield RawRecord(f"line:{number}", None, raw, hashlib.sha256(raw).hexdigest(), value)
        else:
            yield _bad(number, raw, "not a JSON object")
        at = end

def parse(path):
    with open(path, "rb") as f:
        is_records = START.match(f.read(4096))
    if not is_records:
        records = winjson.parse(path)
    elif path.stat().st_size <= MAX_FILE:
        records = _records(path)
    else:
        records = [_bad(1, b"", "Records file too large")]
    for record in records:
        yield _with_id(record)
