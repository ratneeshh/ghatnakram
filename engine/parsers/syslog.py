"""Syslog and auth.log: one line per record, old "Dec 10 06:55:46" or ISO timestamps."""
import hashlib
import re

from .winjson import MAX_LINE, RawRecord

LINE = re.compile(r"(?:<\d+>)?(?P<timestamp>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
                  r"(?P<hostname>\S+) (?P<program>[^\[:]+?)(?:\[(?P<pid>\d+)\])?: (?P<message>.*)")

def parse(path):
    with open(path, "rb") as f:
        number = 0
        while line := f.readline(MAX_LINE + 1):
            number += 1
            error = None
            if len(line) > MAX_LINE:
                while not line.endswith(b"\n") and (line := f.readline(MAX_LINE)):
                    pass
                line, error = b"", "line too long"
            raw = line.removesuffix(b"\n").removesuffix(b"\r")
            match = None if error else LINE.fullmatch(raw.decode("utf-8", "replace").rstrip())
            yield RawRecord(f"line:{number}", None, raw, hashlib.sha256(raw).hexdigest(),
                            match.groupdict() if match else None,
                            None if match else error or "not a syslog line")
