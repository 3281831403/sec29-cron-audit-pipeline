"""Grouping one ledger by its object and its facet.

The index keeps, for every host, the acceptance-ordered list of record ids
whose object is that host.  Lookup therefore touches only one object's
postings instead of scanning the whole export for every question.

``serialize`` / ``deserialize`` provide the compact byte codec for the index
table itself; :func:`crona.pipeline.dump` is the batch-level envelope the
public bench measures.
"""

from __future__ import annotations

import json

from . import BANDS, Meter, codec


def build(records, meter=None):
    """Return the lookup table the later stages read."""
    meter = Meter() if meter is None else meter
    buckets = {}
    bands = {name: 0 for name in BANDS}
    facets = {}
    for rec in records:
        # One unit per record filed into its object posting.
        meter.spend(1)
        buckets.setdefault(rec["host"], []).append(rec["id"])
        band = rec["band"]
        if band in bands:
            bands[band] += 1
        else:  # defensive: intake only ever emits canonical bands
            bands[band] = bands.get(band, 0) + 1
        facets[rec["owner"]] = facets.get(rec["owner"], 0) + 1
    return {
        "records": records,
        "buckets": buckets,
        "bands": bands,
        "facets": facets,
        "count": len(records),
    }


def serialize(table):
    """Serialize an index table (records + postings) to deterministic bytes."""
    payload = {
        "format": "crona-index-v1",
        "count": table["count"],
        "buckets": table["buckets"],
        "records": codec.pack_records(table["records"]),
    }
    return json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def deserialize(data):
    """Rebuild an index table from :func:`serialize` bytes."""
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    payload = json.loads(data)
    records = codec.unpack_records(payload["records"])
    return build(records)
