"""A bounded recency-ordered answer keeper.

Keys are the *full* question signature (object plus band, facet, floor and
limit), so two questions about the same host but different filters never share
a shelf entry.  A stored answer list never leaves the store by reference: both
fetch and keep copy the row dictionaries, so a caller that mutates the list it
was handed cannot poison a later answer.

Capacity ``0`` disables the shelf entirely: every question is assembled fresh
and nothing is retained.
"""

from __future__ import annotations

from collections import OrderedDict


class Keeper:
    """LRU store of answer lists keyed by a full question signature."""

    __slots__ = ("capacity", "slots", "hits", "misses", "evictions")

    def __init__(self, capacity):
        self.capacity = max(0, int(capacity))
        # key -> list[dict]; most recently used at the right end.
        self.slots = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    @staticmethod
    def _copy_rows(rows):
        return [dict(row) for row in rows]

    def get(self, key):
        """Return an independent copy of the cached rows, or ``None``."""
        if key in self.slots:
            self.hits += 1
            self.slots.move_to_end(key)
            return self._copy_rows(self.slots[key])
        self.misses += 1
        return None

    def put(self, key, rows):
        """Store an independent copy of ``rows`` under ``key``."""
        if self.capacity <= 0:
            return
        if key in self.slots:
            self.slots.move_to_end(key)
            self.slots[key] = self._copy_rows(rows)
            return
        self.slots[key] = self._copy_rows(rows)
        while len(self.slots) > self.capacity:
            self.slots.popitem(last=False)
            self.evictions += 1

    def stats(self):
        return {
            "hits": self.hits,
            "misses": self.misses,
            "evictions": self.evictions,
            "held": len(self.slots),
        }

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Keeper(capacity=%d, held=%d, hits=%d, misses=%d, evictions=%d)" % (
            self.capacity, len(self.slots), self.hits, self.misses, self.evictions)
