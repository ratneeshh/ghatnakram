import tempfile
import unittest
from pathlib import Path

from engine.normalize import mapping
from engine.parsers import auditd

M = mapping.load("mappings/auditd.yaml")
A = b"type=SYSCALL msg=audit(10.500:1): arch=c000003e syscall=59 ppid=1 pid=2 auid=4294967295 uid=0 exe=\"/bin/x\"\x1dUID=\"root\" AUID=\"unset\""
B = b'type=EXECVE msg=audit(10.500:1): argc=2 a0="x" a1=612062'
P = b"type=SYSCALL msg=audit(11.000:2): arch=c000003e syscall=101 a0=4206 pid=3"
O = b"type=OBJ_PID msg=audit(11.000:2): opid=4 ocomm=\"y\""

def parse(data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "synthetic_audit.log"
        path.write_bytes(data)
        return list(auditd.parse(path))

class AuditdTest(unittest.TestCase):
    def test_interleaved_lines_join(self):
        launch, ptrace = parse(b"\n".join([A, P, B, O]) + b"\n")
        self.assertEqual(launch.raw, A + b"\n" + B)
        e = mapping.normalize(launch, M, "f", "0" * 64).event
        self.assertEqual((e["activity"], e["process.command_line"]), ("Launch", "x 'a b'"))
        self.assertEqual((e["user"], e["login_user"], e["host"]), ("root", None, None))
        self.assertEqual(e["time_utc_uncorrected"], "1970-01-01T00:00:10.500Z")
        e = mapping.normalize(ptrace, M, "f", "0" * 64).event
        self.assertEqual((e["activity"], e["target.process.pid"]), ("Open", 4))

    def test_bad_line_and_late_line(self):
        filler = b"".join(b"type=X msg=audit(1.000:%d): k=v\n" % i for i in range(100, 1200))
        records = parse(b"junk\n" + A + b"\n" + filler + B + b"\n")
        self.assertEqual(records[0].error, "not an audit record")
        parts = [r for r in records if r.record_id == "1"]
        self.assertEqual([r.fields.get("split") for r in parts], [None, True])
