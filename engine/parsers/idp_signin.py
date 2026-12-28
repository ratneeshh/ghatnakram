"""Entra (Azure AD) sign-in diagnostic logs, one JSON object per line."""
from dataclasses import replace

from . import winjson

def parse(path):
    for record in winjson.parse(path):
        properties = (record.fields or {}).get("properties")
        rid = properties.get("id") if isinstance(properties, dict) else None
        yield replace(record, record_id=None if rid is None else str(rid))
