"""Clock corrections as difference constraints, solved with Bellman-Ford.
o(c) is the milliseconds added to clock c: true time = recorded time + o(c)."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Constraint:
    """o(x) - o(y) <= limit."""
    x: str
    y: str
    limit: int
    rank: int             # higher is stronger evidence
    why: str
    deviation: int = 0    # distance from the other anchors of this clock pair

def anchor(a, ta, b, tb, dmin, dmax, rank, why, deviation=0):
    """One action seen at ta on clock a and tb on clock b, where the true
    delay (b - a) lies in [dmin, dmax]."""
    return [Constraint(b, a, dmax - (tb - ta), rank, why, deviation),
            Constraint(a, b, (tb - ta) - dmin, rank, why, deviation)]

def _negative_cycle(clocks, constraints):
    """Return the constraints of one negative cycle, or None."""
    dist, via = dict.fromkeys(clocks, 0), {}
    changed = None
    for _ in clocks:
        changed = None
        for c in constraints:             # edge y -> x with weight limit
            if dist[c.y] + c.limit < dist[c.x]:
                dist[c.x], via[c.x], changed = dist[c.y] + c.limit, c, c.x
        if changed is None:
            return None
    node = changed
    for _ in clocks:                      # walk back until inside the cycle
        node = via[node].y
    cycle, at = [], node
    while True:
        cycle.append(via[at])
        at = via[at].y
        if at == node:
            return cycle

def _distances(clocks, constraints, start):
    """Shortest path from start; None where there is no path."""
    dist = dict.fromkeys(clocks)
    dist[start] = 0
    for _ in clocks:
        for c in constraints:
            if dist[c.y] is not None and (dist[c.x] is None or dist[c.y] + c.limit < dist[c.x]):
                dist[c.x] = dist[c.y] + c.limit
    return dist

class Solution:
    def __init__(self, clocks, kept, dropped, reference):
        self.reference, self.dropped = reference, dropped
        self.dist = {c: _distances(clocks, kept, c) for c in clocks}

    def bounds(self, clock):
        """(low, high) of the correction; None on a side the evidence does not limit."""
        high = self.dist[self.reference][clock]
        back = self.dist[clock][self.reference]
        return (None if back is None else -back), high

    def order(self, a, b):
        """a and b are (clock, recorded_ms, precision_ms). Is a before b?"""
        (clock_a, ta, pa), (clock_b, tb, pb) = a, b
        if clock_a == clock_b:           # one clock needs no correction between its records
            up = down = 0
        else:                            # a clock the solver never saw has no bounds
            up = self.dist.get(clock_a, {}).get(clock_b)
            down = self.dist.get(clock_b, {}).get(clock_a)
        if down is not None and (tb - ta) - down - pa > 0:
            return "before"
        if up is not None and (tb - ta) + up + pb < 0:
            return "after"
        return "cannot tell"

def solve(constraints, reference, clocks=()):
    """Drop the weakest constraint of each contradiction until the rest agree."""
    names = sorted({reference, *clocks, *(c.x for c in constraints), *(c.y for c in constraints)})
    kept, dropped = list(constraints), []
    while cycle := _negative_cycle(names, kept):
        worst = min(cycle, key=lambda c: (c.rank, -c.deviation, c.why, c.x))
        kept.remove(worst)
        dropped.append((worst, cycle))   # the cycle is the explanation
    return Solution(names, kept, dropped, reference)
