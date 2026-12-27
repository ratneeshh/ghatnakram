import json
import unittest

from engine.normalize import mapping
from tests.make_golden import OUT, normalize

class GoldenTest(unittest.TestCase):
    def test_fixtures_still_normalize_the_same(self):
        rules = {n: mapping.load(f"mappings/{n}.yaml") for n in ("winjson", "zeek")}
        for path in OUT.glob("*.json"):
            for i, case in enumerate(json.loads(path.read_text()), 1):
                with self.subTest(file=path.name, case=i):
                    event = normalize(case["raw"], case["log_name"], rules[case["source"]])
                    self.assertEqual(event, case["expected"])
