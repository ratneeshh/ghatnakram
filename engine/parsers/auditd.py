"""Linux auditd text logs: lines sharing audit(time:serial) form one record."""
import hashlib
import re
import shlex
from collections import OrderedDict

from .winjson import MAX_LINE, RawRecord

HEADER = re.compile(r"^(?:node=(\S+) )?type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):")
PAIR = re.compile(r"""([A-Za-z_]\w*(?:\[\d+\])?)=("[^"]*"|'[^']*'|[^\s\x1d]*)""")
TEXT = {"comm", "exe", "cwd", "proctitle", "name", "ocomm"}  # auditd may hex-encode these
WINDOW, MAX_GROUP = 1000, 5000

def _text(value):
    """Quoted values are literal; unquoted text fields are hex when they need escaping."""
    if value[:1] in "\"'":
        return value[1:-1]
    if value and len(value) % 2 == 0 and re.fullmatch(r"[0-9A-F]+", value):
        return bytes.fromhex(value).decode("utf-8", "replace").rstrip("\0").replace("\0", " ")
    return value

def _fields(lines):
    fields, args, paths, types = {}, {}, [], []
    for line in lines:
        head = HEADER.match(line)
        node, kind, ts, serial = head.groups()
        types.append(kind)
        fields.update(Channel="auditd", ts=ts, serial=serial)
        if node:
            fields["node"] = node
        for key, value in PAIR.findall(line[head.end():]):
            arg = re.fullmatch(r"a(\d+)(?:\[\d+\])?", key)
            if kind == "EXECVE" and arg:
                args.setdefault(int(arg[1]), []).append(_text(value))
            elif kind == "PATH" and key == "name":
                paths.append(_text(value))
            elif key in TEXT:
                fields[key] = _text(value)
            else:
                fields.setdefault(key, value.strip("\"'"))
    if args:
        argv = ["".join(args[i]) for i in sorted(args)]
        fields.update(argv=argv, command_line=shlex.join(argv))
    if paths:
        fields["paths"] = paths
    ptrace = fields.get("SYSCALL") == "ptrace" or (
        fields.get("arch") == "c000003e" and fields.get("syscall") == "101")
    fields["EventID"] = "EXECVE" if args else "ptrace" if ptrace else types[0]
    fields["record_types"] = types
    return fields

def _record(group, split):
    raw = b"\n".join(group["raw"])
    fields = _fields(group["text"])
    if split:
        fields["split"] = True
    return RawRecord(f"line:{group['first']}", fields["serial"], raw,
                     hashlib.sha256(raw).hexdigest(), fields)

def _bad(number, raw, reason):
    return RawRecord(f"line:{number}", None, raw, hashlib.sha256(raw).hexdigest(), None, reason)

def parse(path):
    open_groups, closed = OrderedDict(), set()  # least recently extended first
    with open(path, "rb") as f:
        number = 0
        while line := f.readline(MAX_LINE + 1):
            number += 1
            if len(line) > MAX_LINE:
                while not line.endswith(b"\n") and (line := f.readline(MAX_LINE)):
                    pass
                yield _bad(number, b"", "line too long")
                continue
            raw = line.removesuffix(b"\n").removesuffix(b"\r")
            text = raw.decode("utf-8", "replace")
            head = HEADER.match(text)
            if not head:
                interpreted = re.search(r"msg=audit\(\d\d/\d\d/\d{4} ", text)
                yield _bad(number, raw, "ausearch -i output is not supported yet; upload the raw audit.log"
                           if interpreted else "not an audit record")
                continue
            key = (head[1], head[3], head[4])
            group = open_groups.setdefault(key, {"first": number, "raw": [], "text": []})
            group["raw"].append(raw)
            group["text"].append(text)
            group["last"] = number
            open_groups.move_to_end(key)
            while open_groups:
                oldest, g = next(iter(open_groups.items()))
                if number - g["last"] < WINDOW and len(group["raw"]) < MAX_GROUP:
                    break
                yield _record(open_groups.pop(oldest), oldest in closed)
                closed.add(oldest)
        for key, group in open_groups.items():
            yield _record(group, key in closed)
