import hashlib
import tempfile
import unittest
from pathlib import Path

from engine.parsers import winjson

class WinJsonTest(unittest.TestCase):
    def records(self, data, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic_events.json"
            path.write_bytes(data)
            return list(winjson.parse(path, **kw))

    def test_hash_is_of_exact_bytes(self):
        line = b'{"RecordNumber": 7,  "EventID":1}'
        for ending in (b"\n", b"\r\n", b""):
            (r,) = self.records(line + ending)
            self.assertEqual((r.raw, r.record_id), (line, "7"))
            self.assertEqual(r.sha256, hashlib.sha256(line).hexdigest())

    def test_bad_lines_are_kept_and_explained(self):
        rs = self.records(b'{"a":1}\n\nnot json\n[1]\n\xff\n{"b":2}\n')
        self.assertEqual([r.locator for r in rs], [f"line:{i}" for i in range(1, 7)])
        self.assertEqual([r.error is None for r in rs], [True, False, False, False, False, True])

    def test_oversized_line(self):
        big = b"x" * 50
        rs = self.records(big + b"\r\n{}\n", max_line=10)
        self.assertEqual(rs[0].error, "line too long")
        self.assertEqual(rs[0].sha256, hashlib.sha256(big).hexdigest())
        self.assertEqual((rs[1].locator, rs[1].fields), ("line:2", {}))
