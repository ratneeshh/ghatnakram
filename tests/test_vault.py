import os, shutil, sqlite3, tempfile, unittest
from pathlib import Path
from engine import vault

class VaultTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.src = self.tmp / "synthetic_auth.log"
        self.src.write_bytes(b"synthetic line one\n")
        self.case = vault.create_case(self.tmp / "data", "synthetic case", "tester")
        self.info = vault.add_file(self.case, self.src, "syslog", "tester")

    def copy(self):
        return Path(shutil.copytree(self.case, self.tmp / "copy"))

    def test_clean_case_verifies(self):
        self.assertTrue(vault.verify(self.case, "tester")["valid"])

    def test_duplicate_rejected(self):
        with self.assertRaises(vault.DuplicateFile):
            vault.add_file(self.case, self.src, "syslog", "tester")
        self.assertEqual(len(os.listdir(self.case / "vault")), 1)

    def test_one_byte_edit_fails(self):
        f = self.copy() / "vault" / self.info["sha256"]
        f.chmod(0o644)
        f.write_bytes(b"Synthetic line one\n")
        r = vault.verify(f.parent.parent, "tester")
        self.assertIn("hash mismatch", r["first_failure"])

    def test_custody_edit_fails(self):
        case = self.copy()
        db = sqlite3.connect(case / "case.db")
        db.execute("UPDATE custody SET actor_name='other' WHERE seq=2")
        db.commit(); db.close()
        self.assertIn("entry 2", vault.verify(case, "tester")["first_failure"])
