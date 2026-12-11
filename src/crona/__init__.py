"""crontab audit ledger.

Stages exchange plain dicts; the shapes below are the frozen contract.

    Record = {"id": int, "host": str, "owner": str, ..., "weight": int, "band": str}
    Row    = {"host": str, "band": str, "hits": int, "worst": int}
    Spec   = {"host": str, "band": str, "facet": str, "floor": int, "limit": int}

One line is one audited object; the weight is the sum of the risk points its
attributes earn, and the band is that weight cut at fixed thresholds.  Rows
answer one question by grouping the surviving records by object and band.

Every stage bills abstract work units for what it touches.  A caller may hand
in a :class:`Meter`; without one the stage keeps a throw-away counter, so two
passes over one export bill the same.
"""

from __future__ import annotations

__all__ = ["BANDS", "BAND_AT", "GROUPS", "Meter"]

BANDS = ("critical", "high", "medium", "low")

BAND_AT = {name: position for position, name in enumerate(BANDS)}

GROUPS = (
    "h-build01",
    "h-build02",
    "h-build03",
    "h-build04",
    "h-build05",
    "h-db01",
    "h-db02",
    "h-db03",
    "h-web01",
    "h-web02",
    "h-web03",
    "h-web04",
    "h-web05",
    "h-app01",
    "h-app02",
    "h-app03",
    "h-app04",
    "h-edge01",
    "h-edge02",
    "h-edge03"
)


class Meter:
    """Counts abstract work units billed by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def spend(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Meter(units=%d)" % self.units
