# Time reconciliation: the solver
- o(c) is what we add to clock c. An anchor says the true delay between two records lies in [dmin, dmax].
- That gives two limits of the form o(x) - o(y) <= limit, i.e. a graph edge y -> x.
- Highest possible o(c) = shortest path reference -> c. Lowest = -(shortest path c -> reference).
- A negative cycle means the limits contradict each other. The weakest is dropped (lowest rank,
  then furthest from its pair's other anchors) and reported with the cycle.
- No path on a side means no bound. Nothing is guessed.
- Order of two events is before, after or cannot tell.
- Not handled yet: drift and clock jumps.
