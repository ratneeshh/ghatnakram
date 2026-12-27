import unittest
from datetime import datetime

from engine.normalize import mapping
from engine.parsers.syslog import LINE
from engine.parsers.winjson import RawRecord

M = mapping.load("mappings/syslog.yaml")

def run(text, year=None):
    record = RawRecord("line:1", None, text.encode(), "0", LINE.fullmatch(text).groupdict())
    return mapping.normalize(record, M, "f", "0" * 64, None, "auth.log",
                             (year, datetime(2001, 6, 1))).event

class SyslogTest(unittest.TestCase):
    def test_login_and_forged_username(self):
        e = run("Dec 10 06:55:46 synthetic sshd[7]: Failed password for invalid user "
                "a from 1.1.1.1 port 1 ssh2 from 2.2.2.2 port 22 ssh2")
        self.assertEqual((e["src.ip"], e["status"]), ("2.2.2.2", "Failure"))
        self.assertEqual(e["user"], "a from 1.1.1.1 port 1 ssh2")

    def test_year_is_assumed_or_declared(self):
        line = "Dec 10 06:55:46 synthetic cron[1]: x"
        self.assertEqual(run(line)["time_utc_uncorrected"][:4], "2000")
        self.assertEqual(run(line, 1999)["year_source"], "declared")
        self.assertEqual(run("2001-02-03T04:05:06+05:30 synthetic x: y")["zone_source"], "stated")
