import json
import unittest
from datetime import timedelta

from engine.normalize import mapping
from engine.parsers.winjson import _decode

M = mapping.load("mappings/winjson.yaml")
SYSMON1 = {
    "Channel": "microsoft-windows-sysmon/operational", "EventID": 1,
    "UtcTime": "2001-02-03 04:05:06.789", "Hostname": "synthetic-host", "User": "X\\alice",
    "AccountName": "SYSTEM", "ProcessId": "42", "ParentProcessId": "-",
    "Hashes": "SHA1=AB,MD5=CD",
}

def run(fields, offset=None):
    record = _decode(1, json.dumps(fields).encode())
    return mapping.normalize(record, M, "file-1", "0" * 64, offset)

class NormalizeTest(unittest.TestCase):
    def test_sysmon_process(self):
        r = run(SYSMON1)
        self.assertEqual(r.status, "mapped")
        e = r.event
        self.assertEqual((e["user"], e["process.pid"], e["process.parent_pid"]),
                         ("X\\alice", 42, None))
        self.assertEqual(e["file.hashes"], {"sha1": "ab", "md5": "cd"})
        self.assertEqual(e["time_utc_uncorrected"], "2001-02-03T04:05:06.789Z")
        self.assertEqual(e["unmapped"], {"AccountName": "SYSTEM"})
        self.assertEqual(e["event_id"], run(SYSMON1).event["event_id"])

    def test_unmapped_zone_is_declared_or_assumed(self):
        fields = {"Channel": "Other", "EventID": 9, "EventTime": "2001-02-03 00:05:06"}
        declared = run(fields, mapping.parse_offset("-04:00")).event
        self.assertEqual((declared["zone_source"], declared["time_utc_uncorrected"]),
                         ("declared", "2001-02-03T04:05:06.000Z"))
        self.assertEqual(run(fields).event["zone_source"], "assumed")
        self.assertEqual(mapping.parse_offset("+05:30"), timedelta(hours=5, minutes=30))

    def test_bad_values_are_rejected_with_a_reason(self):
        for change in ({"ProcessId": "abc"}, {"UtcTime": "noon"}, {"UtcTime": None},
                       {"Hashes": "nohash"}):
            r = run(SYSMON1 | change)
            self.assertEqual(r.status, "rejected", change)
            self.assertTrue(r.reason)

    def test_recovery_from_message(self):
        fields = {"Channel": SYSMON1["Channel"], "EventID": 1, "ProcessId": 42, "Message": (
            "Process Create:\r\nUtcTime: 2001-02-03 04:05:06.789\r\nProcessId: 7\r\n"
            "CommandLine: x\nUtcTime: 1999-01-01 00:00:00\r\nUser: X\\alice\r\n")}
        e = run(fields).event
        self.assertEqual(e["fields_from"], "Message")
        self.assertEqual(e["time_utc_uncorrected"], "2001-02-03T04:05:06.789Z")  # first wins
        self.assertEqual((e["process.pid"], e["user"]), (42, "X\\alice"))  # structured wins
        self.assertEqual(e["unmapped"], {"Message": fields["Message"]})
        self.assertNotIn("fields_from", run(SYSMON1 | {"Message": "User: other"}).event)

    def test_security_process_and_fallbacks(self):
        fields = {"Channel": "security", "EventID": 4688, "EventTime": "2001-02-03 00:05:06",
                  "NewProcessId": "0x2a", "ProcessId": "0x10", "TargetUserName": "-",
                  "TargetDomainName": "-", "TargetLogonId": "0x0", "SubjectDomainName": "D",
                  "SubjectUserName": "alice", "SubjectLogonId": "0x3ABC"}
        e = run(fields).event
        self.assertEqual((e["process.pid"], e["process.parent_pid"]), (42, 16))
        self.assertEqual((e["user"], e["session_id"]), ("D\\alice", "0x3abc"))
        other = run(fields | {"TargetDomainName": "D", "TargetUserName": "bob",
                              "TargetLogonId": "0x5"}).event
        self.assertEqual((other["user"], other["session_id"]), ("D\\bob", "0x5"))
        self.assertEqual(other["unmapped"]["SubjectUserName"], "alice")  # creator is kept

    def test_field_traps(self):
        sec = {"Channel": "Security", "EventTime": "2001-02-03 00:00:00"}
        e = run(sec | {"EventID": 4689, "ProcessId": "0x10"}).event
        self.assertEqual((e["activity"], e["process.pid"]), ("Terminate", 16))
        e = run(sec | {"EventID": 4648, "SubjectDomainName": "D", "SubjectUserName": "a",
                       "TargetDomainName": "D", "TargetUserName": "b"}).event
        self.assertEqual((e["user"], e["target.user"]), ("D\\a", "D\\b"))
        for event_id, key in ((8, "SourceProcessGuid"), (10, "SourceProcessGUID")):
            e = run({"Channel": SYSMON1["Channel"], "EventID": event_id,
                     "UtcTime": "2001-02-03 00:00:00", key: "{g}"}).event
            self.assertEqual(e["process.uid"], "{g}")
