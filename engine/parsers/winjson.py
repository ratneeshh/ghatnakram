"""JSON-lines Windows export parser. Reads and decodes; never interprets."""
import hashlib
import json
from dataclasses import dataclass

MAX_LINE = 16 * 1024 * 1024

@dataclass(frozen=True)
class RawRecord:
    locator: str           # "line:N", counted from 1
    record_id: str | None  # RecordNumber, if the line has one
    raw: bytes             # exact line without its ending; empty if oversized
    sha256: str            # of the exact line without its ending
    fields: dict | None    # None when the line is rejected
    error: str | None = None

def _strip(line):
    return line.removesuffix(b"\n").removesuffix(b"\r")

def _decode(number, raw):
    locator, sha = f"line:{number}", hashlib.sha256(raw).hexdigest()
    try:
        fields = json.loads(raw.decode("utf-8"))
        if not isinstance(fields, dict):
            raise ValueError("not a JSON object")
    except (ValueError, RecursionError) as e:
        return RawRecord(locator, None, raw, sha, None, f"{type(e).__name__}: {e}")
    rid = fields.get("RecordNumber")
    return RawRecord(locator, None if rid is None else str(rid), raw, sha, fields)

def parse(path, max_line=MAX_LINE):
    """Yield one RawRecord per line, so read == decoded + rejected."""
    with open(path, "rb") as f:
        number = 0
        while line := f.readline(max_line + 1):
            number += 1
            if len(line) <= max_line or line.endswith(b"\n"):
                yield _decode(number, _strip(line))
                continue
            digest = hashlib.sha256()  # oversized: hash in chunks, do not keep it
            while not line.endswith(b"\n") and (chunk := f.readline(max_line)):
                digest.update(line[:-1])
                line = line[-1:] + chunk  # hold one byte back in case of "\r\n"
            digest.update(_strip(line))
            yield RawRecord(f"line:{number}", None, b"", digest.hexdigest(), None,
                            "line too long")
