import unittest

from engine.mapping_docs import ROOT, render

class MappingDocsTest(unittest.TestCase):
    def test_document_is_current(self):
        stored = (ROOT / "docs" / "mappings.md").read_text(encoding="utf-8")
        self.assertEqual(stored, render(), "run: python -m engine.mapping_docs")
