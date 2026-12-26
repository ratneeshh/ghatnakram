import shutil
import tempfile
import unittest
from pathlib import Path

import duckdb

from engine import ingest, vault

LINES = (b'{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,'
         b'"UtcTime":"2001-02-03 04:05:06.000","User":"\\ud800"}\n'
         b'{"Channel":"Other","EventID":2}\nnot json\n')

class IngestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        source = self.tmp / "synthetic_events.json"
        source.write_bytes(LINES)
        self.case = vault.create_case(self.tmp, "synthetic", "tester")
        self.file = vault.add_file(self.case, source, "winjson", "tester")

    def ids(self):
        db = duckdb.connect(str(self.case / "events.duckdb"))
        rows = db.execute("SELECT event_id FROM event ORDER BY line").fetchall()
        db.close()
        return rows

    def test_counts_and_rerun(self):
        job = ingest.parse_file(self.case, self.file["file_id"], "tester")
        self.assertEqual([job[k] for k in ("read", "mapped", "unmapped", "rejected")], [3, 1, 1, 1])
        first = self.ids()
        ingest.parse_file(self.case, self.file["file_id"], "tester")
        self.assertEqual(self.ids(), first)
        self.assertEqual(len(first), 2)
        self.assertTrue(vault.verify(self.case, "tester")["valid"])

    def test_changed_vault_file_is_not_parsed(self):
        stored = self.case / "vault" / self.file["sha256"]  # a throwaway case
        stored.chmod(0o644)
        stored.write_bytes(b"{}\n")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            ingest.parse_file(self.case, self.file["file_id"], "tester")

    def test_zeek_log_type_from_file_name(self):
        source = self.tmp / "conn.log"
        source.write_bytes(b'{"ts":1,"uid":"synthetic","id.orig_h":"a"}\n')
        info = vault.add_file(self.case, source, "zeek", "tester")
        self.assertEqual(ingest.parse_file(self.case, info["file_id"], "tester")["mapped"], 1)
