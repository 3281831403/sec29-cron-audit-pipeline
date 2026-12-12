"""Compact deterministic byte codec for a crona audit batch.

The persisted envelope keeps the four frozen top-level keys
``count / bands / owners / records`` that the public bench parses.  The
``records`` value is a self-contained vocabulary-coded row table: every
string field is interned into one payload-local vocabulary and each record
becomes a short integer row.  The encoding is fully general (it does not
assume the generator's fixed vocabularies), has no clock or hash-seed
dependence, and unpacking restores the exact record dictionaries so
``dump -> load -> dump`` is bit-identical.
"""

from __future__ import annotations

import json

# Canonical Record field order; id and weight are integers, the other eight
# positions (including the derived band) are vocabulary-coded strings.
ROW_FIELDS = (
    "id", "host", "owner", "schedule", "command",
    "target", "mode", "run_as", "weight", "band",
)
INTEGER_FIELDS = frozenset(("id", "weight"))
FORMAT = "crona-rows-v1"


def _intern(value, vocab, index):
    code = index.get(value)
    if code is None and value not in index:
        code = len(vocab)
        index[value] = code
        vocab.append(value)
    return index[value]


def pack_records(records):
    """Pack record dicts into the compact ``records`` envelope value."""
    vocab = []
    vindex = {}
    rows = []
    for rec in records:
        row = []
        for field in ROW_FIELDS:
            value = rec[field]
            if field in INTEGER_FIELDS:
                row.append(int(value))
            else:
                row.append(_intern(str(value), vocab, vindex))
        rows.append(row)
    return {"format": FORMAT, "vocab": vocab, "rows": rows}


def unpack_records(packed):
    """Inverse of :func:`pack_records`; returns fresh record dicts."""
    if isinstance(packed, list):
        # Tolerate a plain list of full record dicts.
        return [dict(rec) for rec in packed]
    if not isinstance(packed, dict) or packed.get("format") != FORMAT:
        raise ValueError("unknown crona records envelope")
    vocab = packed["vocab"]
    records = []
    for row in packed["rows"]:
        rec = {}
        for field, value in zip(ROW_FIELDS, row):
            if field in INTEGER_FIELDS:
                rec[field] = int(value)
            else:
                rec[field] = vocab[value]
        records.append(rec)
    return records


def _sorted_counts(records, field, canonical=()):
    counts = {name: 0 for name in canonical}
    for rec in records:
        name = rec[field]
        counts[name] = counts.get(name, 0) + 1
    return dict(sorted(counts.items()))


def dump_bytes(state):
    """Serialise one batch state to deterministic UTF-8 JSON bytes."""
    records = state["records"]
    payload = {
        "count": state["index"]["count"],
        # Sorted key order is part of the published envelope contract.
        "bands": _sorted_counts(records, "band", canonical=("critical", "high", "medium", "low")),
        "owners": _sorted_counts(records, "owner"),
        "records": pack_records(records),
    }
    return json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def load_payload(data):
    """Parse ``dump_bytes`` output back into ``(payload, records)``."""
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    payload = json.loads(data)
    records = unpack_records(payload["records"])
    return payload, records
