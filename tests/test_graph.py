import unittest

from engine.link.graph import build, chain, load_rules

def event(ident, cls, activity, second, **extra):
    return {"event_id": ident, "class_name": cls, "activity": activity, "host": "h",
            "precision_ms": 1, "time_utc_uncorrected": f"2001-01-01T00:00:{second:02d}.000Z", **extra}

def launch(ident, second, uid, parent, path, **extra):
    return event(ident, "Process Activity", "Launch", second, **{
        "process.uid": uid, "process.parent_uid": parent, "process.path": path, **extra})

class GraphTest(unittest.TestCase):
    def test_chain_through_a_written_file(self):
        events = [launch("1", 1, "a", "root", "shell"),
                  event("2", "File System Activity", "Create", 2,
                        **{"process.uid": "a", "file.path": "X.EXE"}),
                  launch("3", 3, "b", "a", "x.exe")]
        nodes, edges, rejected = build(events, load_rules())
        self.assertEqual(sorted(e["rule"] for e in edges),
                         ["spawned", "spawned", "wrote", "wrote_then_ran"])
        self.assertEqual(rejected, 0)
        text = "\n".join(chain(nodes, edges, ("process", "h", "b")))
        self.assertIn("was later run as", text)
        self.assertIn("process shell", text)

    def test_cause_after_effect_and_blank_keys_are_not_linked(self):
        events = [event("1", "File System Activity", "Create", 9,
                        **{"process.uid": "a", "file.path": "x"}),
                  launch("2", 3, "b", None, "x")]
        _, edges, rejected = build(events, load_rules())
        self.assertEqual(([e["rule"] for e in edges], rejected), (["wrote"], 1))

    def test_bulk_files_are_grouped_but_single_ones_stay(self):
        def wrote(i, path):
            return event(str(i), "File System Activity", "Create", 2, **{"process.uid": "a", "file.path": path})
        events = [launch("s", 1, "a", "root", "shell")] + [wrote(i, f"d\\f{i}") for i in range(5)]
        nodes, edges, _ = build(events + [wrote(9, "startup\\x.lnk")], load_rules())
        text = "\n".join(chain(nodes, edges, ("process", "h", "a")))
        self.assertIn("5 files in d", text)
        self.assertIn("startup\\x.lnk", text)
        self.assertNotIn("d\\f1", text)
