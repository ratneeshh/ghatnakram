import unittest

from engine.timefix.anchors import find_anchors, reconcile

def event(clock, ms, port=5000, ident=None, ip="10.0.0.1"):
    return {"clock": clock, "ms": ms, "precision_ms": 1, "event_id": ident or f"{clock}{ms}",
            "src.ip": ip, "src.port": port, "dst.ip": "10.0.0.2", "dst.port": 445,
            "network.protocol": "tcp"}

class AnchorTest(unittest.TestCase):
    def test_skew_is_recovered(self):
        events = []
        for port in (1, 2, 3):
            events += [event("zeek:a", port * 1000, port), event("host:h", port * 1000 + 420_500, port)]
        solution, _ = reconcile(events)
        low, high = solution.bounds("host:h")
        self.assertTrue(low <= -420_500 <= high)
        self.assertLess(high - low, 4100)

    def test_ambiguous_and_loopback_are_not_anchors(self):
        twice = [event("zeek:a", 1), event("zeek:a", 2), event("host:h", 3)]
        self.assertEqual(find_anchors(twice), [])
        self.assertEqual(find_anchors([event("zeek:a", 1, ip="::1"), event("host:h", 1, ip="::1")]), [])
