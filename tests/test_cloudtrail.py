import tempfile
import unittest
from pathlib import Path

from engine.normalize import mapping
from engine.parsers import cloudtrail

M = mapping.load("mappings/cloudtrail.yaml")
ONE = (b'{"eventID":"e1", "eventName":"AssumeRole","@timestamp":"2001-02-03T04:05:06Z",'
       b'"userIdentity":{"arn":"synthetic"},'
       b'"responseElements":{"credentials":{"accessKeyId":"K"}}}')

def parse(data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "synthetic_trail.json"
        path.write_bytes(data)
        return list(cloudtrail.parse(path))

class CloudTrailTest(unittest.TestCase):
    def test_both_shapes_keep_exact_bytes(self):
        for data in (ONE + b"\n", b'{"Records": [\n  ' + ONE + b",\n  " + ONE + b"\n]}"):
            for record in parse(data):
                self.assertEqual((record.raw, record.record_id), (ONE, "e1"))
        e = mapping.normalize(parse(ONE)[0], M, "f", "0" * 64).event
        self.assertEqual((e["user"], e["issued_access_key"]), ("synthetic", "K"))
        self.assertEqual((e["time_field"], e["api.operation"]), ("@timestamp", "AssumeRole"))

    def test_broken_records_file(self):
        rs = parse(b'{"Records": [' + ONE + b', {"eventID": ')
        self.assertEqual([r.error is None for r in rs], [True, False])
