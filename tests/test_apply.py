import unittest

from engine.timefix.apply import impossible

def event(ident, activity, second, **extra):
    return {"event_id": ident, "activity": activity, "precision_ms": 1, "host": "h",
            "time_utc_uncorrected": f"2001-01-01T00:00:{second:02d}.000Z", **extra}

class ImpossibleTest(unittest.TestCase):
    def test_child_before_parent_and_logoff_before_logon(self):
        events = [event("p", "Launch", 9, sensor_id="sysmon", **{"process.uid": "1"}),
                  event("c", "Launch", 5, sensor_id="sysmon", **{"process.parent_uid": "1", "process.uid": "2"}),
                  event("on", "Logon", 9, session_id="s", **{"logon.type": 3}),
                  event("off", "Logoff", 5, session_id="s", **{"logon.type": 3})]
        self.assertEqual([kind for kind, _ in impossible(events)],
                         ["child before parent", "logoff before logon"])
