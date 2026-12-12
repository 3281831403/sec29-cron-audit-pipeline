"""Reading one raw crontab audit export line by line.

A line that fails any check is refused with one reason code and never
reaches the ledger; the remaining fields are copied as they arrived and
the risk weight is summed from the attribute rules.
"""

from __future__ import annotations

import re

from . import Meter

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

def _refuse(parts):
    if len(parts) != 8:
        return "shape"
    elif not parts[0].isdigit() or not 1 <= int(parts[0]) <= 999999999:
        return "id"
    elif not HOST_RE.match(parts[1]):
        return "host"
    elif not USER_RE.match(parts[2]):
        return "owner"
    elif not _schedule_ok(parts[3]):
        return "schedule"
    elif not parts[5].startswith('/'):
        return "target"
    elif not _mode_ok(parts[6]):
        return "mode"
    elif not USER_RE.match(parts[7]):
        return "run_as"
    return ""


def _band(weight):
    critical, high, medium = CUTS
    if weight >= critical:
        return "critical"
    if weight >= high:
        return "high"
    if weight >= medium:
        return "medium"
    return "low"

SCORING = (
    (40, lambda rec: rec["run_as"] in PRIVILEGED),
    (25, lambda rec: int(rec["mode"], 8) & 0o022),
    (20, lambda rec: rec["target"].startswith(("/tmp/", "/var/tmp/", "/home/"))),
    (18, lambda rec: any(token in rec["command"] for token in ("curl ", "wget "))),
    (12, lambda rec: rec["schedule"] == "@reboot" or rec["schedule"].split()[0] == "*"),
    (10, lambda rec: rec["owner"] != rec["run_as"]),
)


def _score(rec):
    total = 0
    for points, hit in SCORING:
        if hit(rec):
            total += points
    return total


def _shape(parts):
    rec = {"id": int(parts[0])}
    rec["host"] = parts[1]
    rec["owner"] = parts[2]
    rec["schedule"] = parts[3]
    rec["command"] = parts[4]
    rec["target"] = parts[5]
    rec["mode"] = parts[6]
    rec["run_as"] = parts[7]
    return rec


def read(lines, meter=None):
    """Parse one export into records plus a refusal tally."""
    meter = Meter() if meter is None else meter
    records = []
    refused = {}
    for raw in lines:
        # One unit per raw line read and screened; the line's byte length is
        # not billed so a busy export does not inflate the intake budget.
        meter.spend(1)
        if not isinstance(raw, str):
            refused["shape"] = refused.get("shape", 0) + 1
            continue
        parts = raw.split(SEP)
        why = _refuse(parts)
        if why:
            refused[why] = refused.get(why, 0) + 1
            continue
        rec = _shape(parts)
        rec["weight"] = _score(rec)
        rec["band"] = _band(rec["weight"])
        records.append(rec)
    return records, refused
