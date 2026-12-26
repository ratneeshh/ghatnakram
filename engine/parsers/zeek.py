"""Zeek JSON logs: same line reader as winjson, with the Zeek uid as record id."""
from dataclasses import replace

from . import winjson

def parse(path):
    for record in winjson.parse(path):
        uid = (record.fields or {}).get("uid")
        yield replace(record, record_id=None if uid is None else str(uid))
