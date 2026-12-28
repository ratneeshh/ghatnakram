import unittest

from engine.normalize import mapping
from engine.parsers.winjson import _decode

M = mapping.load("mappings/idp_signin.yaml")

def run(code):
    line = (b'{"time":"2001-02-03T04:00:00.1234567Z","properties":{"createdDateTime":'
            b'"2001-02-03T04:05:06.9660188+00:00","userPrincipalName":"synthetic@example.test",'
            b'"status":{"errorCode":%d},"mfaDetail":{}}}' % code)
    return mapping.normalize(_decode(1, line), M, "f", "0" * 64).event

class SignInTest(unittest.TestCase):
    def test_nested_time_and_status(self):
        e = run(0)
        self.assertEqual((e["status"], e["user"]), ("Success", "synthetic@example.test"))
        self.assertEqual(e["time_utc_uncorrected"], "2001-02-03T04:05:06.966Z")
        self.assertEqual(e["signin.envelope_time"], "2001-02-03T04:00:00.123Z")
        self.assertEqual(run(50126)["status"], "Error")
