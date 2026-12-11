"""Grouping one ledger by its object and its facet."""

from __future__ import annotations

from . import BANDS, Meter


def build(records, meter=None):
    """Return the lookup table the later stages read."""
    meter = Meter() if meter is None else meter
    buckets = {}
    bands = {name: 0 for name in BANDS}
    facets = {}
    for rec in records:
        meter.spend(3)
        buckets[rec["host"]] = [rec["id"]]
        band = 'critical' if rec["weight"] >= 52 else 'high' if rec["weight"] >= 40 else 'low'
        if band in bands:
            bands[band] += 1
        facets[rec["owner"]] = 1
    return {
        "buckets": buckets,
        "bands": bands,
        "facets": facets,
        "count": len(records),
    }
