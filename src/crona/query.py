"""Validating and answering one question."""

from __future__ import annotations

from . import BAND_AT, BANDS, GROUPS

KEYS = ("host", "band", "facet", "floor", "limit")


def check(spec):
    """Return (ok, reason); a refused question touches nothing."""
    if not isinstance(spec, dict) or set(spec) != set(KEYS):
        return False, "shape"
    group = spec["host"]
    band = spec["band"]
    facet = spec["facet"]
    floor = spec["floor"]
    limit = spec["limit"]
    if not isinstance(group, str) or (group != "*" and group not in GROUPS):
        return False, "group"
    if not isinstance(band, str) or (band != "*" and band not in BANDS):
        return False, "band"
    if not isinstance(facet, str) or not facet or len(facet) > 32:
        return False, "facet"
    if not isinstance(floor, int) or isinstance(floor, bool) or not 0 <= floor <= 130:
        return False, "floor"
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 40:
        return False, "limit"
    return True, ""


def _row_key(row):
    # Strongest risk first; ties follow the fixed band order, then host name.
    return (-row["worst"], BAND_AT[row["band"]], row["host"])


def run(state, spec, meter):
    """Return the rows one question asks for.

    The keeper is keyed by the whole signature, so filters that share an
    object but differ in band/facet/floor/limit never collide.  A cache hit
    bills no work: the answer is a copy of the shelf entry.
    """
    key = (spec["host"], spec["band"], spec["facet"], spec["floor"], spec["limit"])
    kept = state["keeper"].get(key)
    if kept is not None:
        return kept

    names = GROUPS if spec["host"] == "*" else (spec["host"],)
    cells = {}
    for name in names:
        for record_id in state["index"]["buckets"].get(name, ()):
            meter.spend(1)  # one posting record touched
            rec = state["by_id"][record_id]
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec["owner"] != spec["facet"]:
                continue
            # The floor is inclusive: a record whose weight equals the floor
            # still belongs to the answer.
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {
                    "host": name, "band": rec["band"], "hits": 1,
                    "worst": rec["weight"],
                }
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=_row_key)
    rows = rows[: spec["limit"]]
    state["keeper"].put(key, rows)
    # Return a fresh list; the keeper keeps its own independent copy.
    return [dict(row) for row in rows]
