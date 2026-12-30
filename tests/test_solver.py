import random
import unittest

from engine.timefix.solver import Constraint, anchor, solve

class SolverTest(unittest.TestCase):
    def test_recovers_seven_minutes(self):
        s = solve(anchor("net", 1000, "host", 1000 + 420_000 + 30, 0, 100, 4, "x"), "net")
        low, high = s.bounds("host")
        self.assertTrue(low <= -420_000 <= high)
        self.assertEqual(high - low, 100)

    def test_bad_anchor_is_dropped_and_kept_visible(self):
        good = [c for i in (1, 2, 3) for c in anchor("a", 0, "b", 5000 + i, -10, 10, 4, f"good{i}")]
        bad = anchor("a", 0, "b", 90_000, -10, 10, 4, "bad", deviation=85_000)
        s = solve(good + bad, "a")
        self.assertEqual({c.why for c, _ in s.dropped}, {"bad"})
        self.assertTrue(-5013 <= s.bounds("b")[0] <= s.bounds("b")[1] <= -4989)

    def test_impossible_sequence_on_one_clock(self):
        s = solve([Constraint("h", "h", -500, 5, "child before parent")], "h")
        self.assertEqual(s.dropped[0][0].why, "child before parent")

    def test_no_anchor_stays_unknown(self):
        s = solve(anchor("a", 0, "b", 5, 0, 10, 4, "x"), "a", clocks=["lonely"])
        self.assertEqual(s.bounds("lonely"), (None, None))
        self.assertEqual(s.order(("a", 0, 1), ("lonely", 10**9, 1)), "cannot tell")

    def test_verdicts(self):
        s = solve(anchor("a", 0, "b", 0, -100, 100, 4, "x"), "a")
        self.assertEqual(s.order(("a", 0, 1), ("b", 500, 1)), "before")
        self.assertEqual(s.order(("a", 0, 1), ("b", -500, 1)), "after")
        self.assertEqual(s.order(("a", 0, 1), ("b", 50, 1)), "cannot tell")
        self.assertEqual(s.order(("a", 0, 1000), ("a", 0, 1000)), "cannot tell")

    def test_truth_is_always_inside_the_bounds(self):
        rng = random.Random(1)
        for _ in range(200):
            offsets = {c: rng.randint(-10**6, 10**6) for c in "bcd"} | {"a": 0}
            constraints = []
            for i in range(8):
                x, y = rng.sample("abcd", 2)
                constraints.append(Constraint(x, y, offsets[x] - offsets[y] + rng.randint(0, 50), 4, str(i)))
            s = solve(constraints, "a", clocks="abcd")
            self.assertEqual(s.dropped, [])
            for clock, true in offsets.items():
                low, high = s.bounds(clock)
                self.assertTrue((low is None or low <= true) and (high is None or true <= high))

    def test_clock_unknown_to_the_solver(self):
        s = solve(anchor("a", 0, "b", 0, -10, 10, 4, "x"), "a")
        self.assertEqual(s.order(("new", 0, 1), ("a", 10**9, 1)), "cannot tell")
        self.assertEqual(s.order(("new", 0, 1), ("new", 10, 1)), "before")
