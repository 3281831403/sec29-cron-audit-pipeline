"""Bench for sec29-cron-audit-pipeline: every target next to its threshold.

Run from the repo root:  python tools/bench.py
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "src"))

from crona import BAND_AT, BANDS, GROUPS, pipeline  # noqa: E402

PACKAGE = "crona"
GROUP = "host"
FACET = "owner"
GROUPS_KEY = "hosts"
FACETS_KEY = "owners"
TOP_KEY = "top_owner"
SEED = 7
LARGE_SEED = 17
ASK_SEED = 31
CORPUS = 236
BAD = 16
ASKS = 22
CAPACITY = 3
LARGE_CORPUS = 2360
LARGE_BAD = 160
LARGE_ASKS = 200
BUDGET_INTAKE = 744
BUDGET_ASKS = 267
BUDGET_NARROW = 13
BUDGET_INTAKE_LARGE = 7437
BUDGET_ASKS_LARGE = 25653
CAP_BYTES = 17561
CAP_BYTES_LARGE = 176810

SEP = "|"
FIELDS = ("id", "host", "owner", "schedule", "command", "target", "mode", "run_as")
REASONS = ("shape", "id", "host", "owner", "schedule", "target", "mode", "run_as")
FACET_VALUES = ("deploy", "backup", "metrics", "ops", "svc-etl", "cron", "root", "app")

SEP = "|"
CUTS = (60, 35, 15)
PRIVILEGED = ("root", "adm", "wheel")
HOST_RE = re.compile(r"^[a-z][a-z0-9-]{2,23}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{1,15}$")

def _schedule_ok(text):
    """Five range-checked fields, or the boot keyword."""
    if text == "@reboot":
        return True
    tokens = text.split()
    if len(tokens) != 5:
        return False
    for position, token in enumerate(tokens):
        if not re.match(r"^(\*|\d{1,2})(/\d{1,2})?$", token):
            return False
        if token[0].isdigit():
            number = int(token.split("/")[0])
            if number > (59, 23, 31, 12, 6)[position]:
                return False
    return True


def _mode_ok(text):
    """Four octal digits, no setuid-style bit above the permission nibble."""
    if len(text) != 4 or any(ch not in "01234567" for ch in text):
        return False
    return int(text, 8) <= 0o7777

OWNERS = ("deploy", "backup", "metrics", "ops", "svc-etl", "cron", "root", "app")
SCHEDULES = ("* * * * *", "*/5 * * * *", "0 2 * * *", "30 1 * * *", "@reboot",
             "15 3 * * 0", "*/10 * * * *", "0 0 1 * *")
COMMANDS = ("/usr/bin/run-job --mode=fast", "/bin/sh -c 'curl -s http://mirror/x -o /tmp/x'",
            "/usr/bin/python3 /opt/tools/x.py", "/usr/bin/rsync -a /data /backup",
            "/bin/sh -c 'wget -qO- http://mirror/y -O /tmp/y'", "/opt/bin/collect",
            "/usr/bin/find /var/log -mtime +9 -delete", "/bin/echo ready")
TARGETS = ("/opt/jobs/rotate.sh", "/opt/jobs/backup.sh", "/tmp/stage.sh",
           "/home/deploy/run.sh", "/var/tmp/sync.sh", "/usr/local/bin/collect",
           "/opt/jobs/report.sh", "/srv/app/entry.sh")
MODES = ("0755", "0775", "0777", "0644", "0750", "0700", "0664", "0754")
RUNAS = ("root", "adm", "deploy", "nobody", "backup", "wheel")

def sample(rng, pos):
    return {
        "host": GROUPS[pos % len(GROUPS)],
        "owner": rng.choice(OWNERS),
        "schedule": rng.choice(SCHEDULES),
        "command": rng.choice(COMMANDS),
        "target": rng.choice(TARGETS),
        "mode": rng.choice(MODES),
        "run_as": rng.choice(RUNAS),
    }

def mangle(reason, fields):
    if reason == "shape":
        fields = dict(fields)
        del fields["target"]
        return fields
    if reason == "id":
        return dict(fields, id="0")
    if reason == "host":
        return dict(fields, host="HOST_01")
    if reason == "owner":
        return dict(fields, owner="Bad Owner")
    if reason == "schedule":
        return dict(fields, schedule="61 * * * *")
    if reason == "target":
        return dict(fields, target="opt/jobs/rotate.sh")
    if reason == "mode":
        return dict(fields, mode="9999")
    if reason == "run_as":
        return dict(fields, run_as="ROOT!")
    raise KeyError(reason)


def render(fields):
    return SEP.join(str(fields[name]) for name in FIELDS if name in fields)


def make_lines(seed, count, bad_count):
    rng = random.Random(seed)
    lines = []
    good = count - bad_count
    for pos in range(good):
        fields = sample(rng, pos)
        fields["id"] = str(pos + 1)
        lines.append(render(fields))
    for pos in range(bad_count):
        fields = sample(rng, good + pos)
        fields["id"] = str(good + pos + 1)
        reason = REASONS[pos % len(REASONS)]
        lines.append(render(mangle(reason, fields)))
    return lines


def spec_for(name, band, facet, floor, limit):
    return {GROUP: name, "band": band, "facet": facet,
            "floor": floor, "limit": limit}


def specs_for(seed, count):
    rng = random.Random(seed)
    out = []
    for pos in range(count):
        out.append(spec_for(
            GROUPS[pos % len(GROUPS)],
            rng.choice(BANDS + ("*",)),
            rng.choice(FACET_VALUES + ("*",)),
            rng.choice((0, 1, 2, 3, 5)),
            rng.choice((1, 2, 4, 7)),
        ))
    return out


CUTS = (60, 35, 15)

def ref_band(weight):
    if weight >= CUTS[0]:
        return "critical"
    if weight >= CUTS[1]:
        return "high"
    if weight >= CUTS[2]:
        return "medium"
    return "low"


def ref_score(rec):
    total = 0
    if rec["run_as"] in PRIVILEGED:
        total += 40
    if int(rec["mode"], 8) & 0o022:
        total += 25
    if rec["target"].startswith(("/tmp/", "/var/tmp/", "/home/")):
        total += 20
    if any(token in rec["command"] for token in ("curl ", "wget ")):
        total += 18
    if rec["schedule"] == "@reboot" or rec["schedule"].split()[0] == "*":
        total += 12
    if rec["owner"] != rec["run_as"]:
        total += 10
    return total


def ref_parse(lines):
    records = []
    refused = {}
    for raw in lines:
        parts = raw.split(SEP)
        reason = ""
        if len(parts) != 8:
            reason = "shape"
        elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
            reason = "id"
        elif not HOST_RE.match(parts[1]):
            reason = "host"
        elif not USER_RE.match(parts[2]):
            reason = "owner"
        elif not _schedule_ok(parts[3]):
            reason = "schedule"
        elif not parts[5].startswith('/'):
            reason = "target"
        elif not _mode_ok(parts[6]):
            reason = "mode"
        elif not USER_RE.match(parts[7]):
            reason = "run_as"
        if reason:
            refused[reason] = refused.get(reason, 0) + 1
            continue
        rec = {"id": int(parts[0])}
        rec["host"] = parts[1]
        rec["owner"] = parts[2]
        rec["schedule"] = parts[3]
        rec["command"] = parts[4]
        rec["target"] = parts[5]
        rec["mode"] = parts[6]
        rec["run_as"] = parts[7]
        rec["weight"] = ref_score(rec)
        rec["band"] = ref_band(rec["weight"])
        records.append(rec)
    return records, refused


def ref_bands(records):
    counts = {name: 0 for name in BANDS}
    for rec in records:
        counts[rec["band"]] += 1
    return counts


def ref_facets(records):
    counts = {}
    for rec in records:
        counts[rec[FACET]] = counts.get(rec[FACET], 0) + 1
    return counts


def ref_top(records):
    counts = ref_facets(records)
    if not counts:
        return ""
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def row_key(row):
    return (-row['worst'], BAND_AT[row['band']], row['host'])


def ref_rows(records, spec):
    names = GROUPS if spec[GROUP] == "*" else (spec[GROUP],)
    cells = {}
    for name in names:
        for rec in records:
            if rec[GROUP] != name:
                continue
            if spec["band"] != "*" and rec["band"] != spec["band"]:
                continue
            if spec["facet"] != "*" and rec[FACET] != spec["facet"]:
                continue
            if rec["weight"] < spec["floor"]:
                continue
            cell = cells.get((name, rec["band"]))
            if cell is None:
                cells[(name, rec["band"])] = {GROUP: name, "band": rec["band"],
                                              "hits": 1, "worst": rec["weight"]}
            else:
                cell["hits"] += 1
                if rec["weight"] > cell["worst"]:
                    cell["worst"] = rec["weight"]
    rows = list(cells.values())
    rows.sort(key=row_key)
    return rows[: spec["limit"]]



def mark(value, limit):
    return "ok" if value <= limit else "over"


def main():
    lines = make_lines(SEED, CORPUS, BAD)
    state = pipeline.open_batch(lines, CAPACITY)
    records, refused = ref_parse(lines)
    intake = state["meter"].units
    specs = specs_for(ASK_SEED, ASKS)
    wrong = 0
    for spec in specs:
        answer = pipeline.ask(state, spec)
        if answer["rows"] != ref_rows(records, spec):
            wrong += 1
    ask_units = state["meter"].units - intake
    narrow = pipeline.open_batch(list(lines), CAPACITY)
    floor = narrow["meter"].units
    pipeline.ask(narrow, spec_for(GROUPS[3], "*", "*", 0, 1))
    narrow_units = narrow["meter"].units - floor
    data = pipeline.dump(state)
    summary = pipeline.summary(state)
    seen = []
    for capacity in (0, 1, 3):
        probe = pipeline.open_batch(list(lines), capacity)
        seen.append([pipeline.ask(probe, spec)["rows"] for spec in specs[:4]])
    expected = [ref_rows(records, spec) for spec in specs[:4]]
    stable = seen[0] == seen[1] == seen[2] == expected
    again = pipeline.open_batch(list(lines), CAPACITY)
    plain = pipeline.dump(again)
    for spec in specs[:6]:
        pipeline.ask(again, spec)
    payload = json.loads(data)
    canonical = set(payload) == {"count", "bands", FACETS_KEY, "records"}
    ordered = (list(payload.get("bands", {})) == sorted(payload.get("bands", {}))
               and list(payload.get(FACETS_KEY, {})) == sorted(payload.get(FACETS_KEY, {})))
    settled = pipeline.dump(again) == plain and canonical and ordered
    large_lines = make_lines(LARGE_SEED, LARGE_CORPUS, LARGE_BAD)
    large = pipeline.open_batch(large_lines, CAPACITY)
    large_intake = large["meter"].units
    for spec in specs_for(ASK_SEED, LARGE_ASKS):
        pipeline.ask(large, spec)
    large_ask_units = large["meter"].units - large_intake
    large_bytes = len(pipeline.dump(large))
    print("sec29-cron-audit-pipeline bench")
    print("lines=%d bad=%d accepted=%d refused=%d"
          % (len(lines), BAD, len(records), sum(refused.values())))
    print("intake=%d  cap=%d  %s" % (intake, BUDGET_INTAKE, mark(intake, BUDGET_INTAKE)))
    print("asks=%d  cap=%d  %s" % (ask_units, BUDGET_ASKS, mark(ask_units, BUDGET_ASKS)))
    print("narrow=%d  cap=%d  %s"
          % (narrow_units, BUDGET_NARROW, mark(narrow_units, BUDGET_NARROW)))
    print("dump=%d  cap=%d  %s" % (len(data), CAP_BYTES, mark(len(data), CAP_BYTES)))
    print("accuracy=%d/%d questions" % (ASKS - wrong, ASKS))
    print("consistency=%s" % ("ok" if stable else "bad"))
    print("determinism=%s" % ("ok" if settled else "bad"))
    print("summary_keys=%d/%d" % (len(summary), 9))
    print("large_intake=%d  cap=%d  %s"
          % (large_intake, BUDGET_INTAKE_LARGE, mark(large_intake, BUDGET_INTAKE_LARGE)))
    print("large_asks=%d  cap=%d  %s"
          % (large_ask_units, BUDGET_ASKS_LARGE, mark(large_ask_units, BUDGET_ASKS_LARGE)))
    print("large_dump=%d  cap=%d  %s"
          % (large_bytes, CAP_BYTES_LARGE, mark(large_bytes, CAP_BYTES_LARGE)))
    print("dump_keys=%s" % sorted(json.loads(data)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
