"""End to end wiring for one crontab audit."""

from __future__ import annotations

from . import Meter
from . import codec
from .cache import Keeper
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 3


def open_batch(lines, capacity=DEFAULT_CAPACITY, meter=None):
    """Build the state one raw export is read into.

    ``capacity`` is the answer-keeper size (``0`` disables caching); every
    capacity answers the same questions because the keeper only memoises.
    A caller may hand in a :class:`Meter` to account for intake and indexing;
    otherwise the batch owns a fresh one.
    """
    meter = Meter() if meter is None else meter
    records, refused = ingest_mod.read(lines, meter)
    table = index_mod.build(records, meter)
    return {
        "capacity": max(0, int(capacity)),
        "records": records,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": Keeper(capacity),
        "meter": meter,
        "stats": {"lines": len(lines), "records": len(records),
                  "refused": refused, "asks": 0, "served": 0, "rows": 0},
    }


def ask(state, spec):
    """Answer one question.

    An out-of-range question is rejected with ``ok: False`` before any
    counter, meter or keeper state is touched, so a battery of bad questions
    leaves the summary text and the persisted bytes unchanged.
    """
    ok, why = query_mod.check(spec)
    if not ok:
        return {"ok": False, "reason": why, "rows": []}
    rows = query_mod.run(state, spec, state["meter"])
    state["stats"]["asks"] += 1
    state["stats"]["served"] += 1
    state["stats"]["rows"] += len(rows)
    return {"ok": True, "reason": "", "rows": rows}


def summary(state):
    """Return the batch summary for one state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered summary for one state."""
    return report_mod.render(report_mod.build(state))


def dump(state):
    """Serialise the batch to deterministic compact JSON bytes."""
    return codec.dump_bytes(state)


def load(data, capacity=DEFAULT_CAPACITY):
    """Restore a batch state from :func:`dump` bytes.

    The restored state holds the exact records and a rebuilt lookup table;
    questions answered against it are identical to those answered against
    the original batch, and ``dump(load(data))`` is bit-identical to
    ``data``.  Runtime-only pieces (the meter and the answer keeper) start
    fresh.
    """
    _payload, records = codec.load_payload(data)
    meter = Meter()
    table = index_mod.build(records, meter)
    return {
        "capacity": max(0, int(capacity)),
        "records": records,
        "by_id": {rec["id"]: rec for rec in records},
        "index": table,
        "keeper": Keeper(capacity),
        "meter": meter,
        "stats": {"lines": len(records), "records": len(records),
                  "refused": {}, "asks": 0, "served": 0, "rows": 0},
    }


def loads(data, capacity=DEFAULT_CAPACITY):
    """Alias for :func:`load` accepting a JSON string as well."""
    return load(data, capacity)


# Re-exported for callers that prefer the codec namespace.
__all__ = ["DEFAULT_CAPACITY", "open_batch", "ask", "summary", "text",
           "dump", "load", "loads"]
