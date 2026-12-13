"""hsi — the fwupd Host Security ID, recomputed and checked against policy.

Recomputes the HSI from ``bios/fwupd-hsi.json``: every attribute that
carries a ``HsiLevel`` must have ``HsiResult`` equal to its
``HsiResultSuccess``.  The score starts at the highest level present and
each mismatching attribute drops it to ``min(score, level - 1)`` — so a
failure at HSI-3 caps the score at 2, exactly how ``fwupdmgr security``
scales.  The recomputed score must be at least the fwaudit policy's
mandatory ``hsi_level``; below it the section FAILs.

As a sanity check the score ``bios/fwupd-hsi.txt`` states (``HSI:2!``,
ANSI codes and trailing ``!`` ignored) must agree with the recomputation;
a mismatch WARNs (data or parser drift) without stopping the report.
The tests that did not reach their expected result are listed per HSI
level — like the ``✘`` lines of ``fwupdmgr security``, using each
attribute's ``Name`` — linked to the attribute's ``Uri`` documentation
when one is present, with a blank line between the level blocks.

Status: SUCCESS when the recomputed score meets the policy and matches the
text report; WARN when an input (the JSON dump, the text dump or the
policy) is missing so a check cannot be made, or the sanity check
disagrees; FAIL when the score is below the policy's ``hsi_level``.
"""

from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from ..policy import hsi_level as policy_hsi_level
from ..policy import load_policy
from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

#: ANSI SGR sequences fwupd sprinkles over its text output.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

#: The ``HSI:NN`` marker of ``fwupdmgr security``'s score line.
_HSI_SCORE_RE = re.compile(r"HSI[:=]\s*(\d+)")


@register(title="HSI",
          description="fwupd Host Security ID against the policy")
def hsi(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    _heading(lines, "HSI score")
    raw = report.read("bios", "fwupd-hsi.json")
    if raw is None:
        _note(lines, statuses, "no `bios/fwupd-hsi.json` (the "
                               "`collect-fwupd` step): the HSI cannot be "
                               "recomputed.")
        _text_score(report, lines, None, statuses)
        add_references(lines, report, ("bios", "fwupd-hsi.json"),
                       ("bios", "fwupd-hsi.txt"), report.policy,
                       ("logs", "steps", "collect-fwupd.log"))
        return FAIL if FAIL in statuses else WARN, lines
    try:
        obj = json.loads(raw)
    except ValueError as exc:
        _note(lines, statuses, "`bios/fwupd-hsi.json` is not valid JSON: %s"
                               % exc)
        _text_score(report, lines, None, statuses)
        add_references(lines, report, ("bios", "fwupd-hsi.json"),
                       ("bios", "fwupd-hsi.txt"), report.policy,
                       ("logs", "steps", "collect-fwupd.log"))
        return FAIL if FAIL in statuses else WARN, lines

    attrs = obj.get("SecurityAttributes") if isinstance(obj, dict) else None
    attrs = [a for a in attrs if isinstance(a, dict)] \
        if isinstance(attrs, list) else []
    leveled = [a for a in attrs if isinstance(a.get("HsiLevel"), int)]
    if not leveled:
        _note(lines, statuses, "`bios/fwupd-hsi.json` carries no HSI "
                               "attribute with a level; the HSI cannot be "
                               "recomputed.")
        _text_score(report, lines, None, statuses)
        add_references(lines, report, ("bios", "fwupd-hsi.json"),
                       ("bios", "fwupd-hsi.txt"), report.policy,
                       ("logs", "steps", "collect-fwupd.log"))
        return FAIL if FAIL in statuses else WARN, lines

    score = max(a["HsiLevel"] for a in leveled)
    by_level: Dict[int, List[Tuple[str, str, str, Optional[str]]]] = {}
    for attr in leveled:
        result = attr.get("HsiResult")
        success = attr.get("HsiResultSuccess")
        if result != success:
            level = attr["HsiLevel"]
            score = min(score, level - 1)
            by_level.setdefault(level, []).append((
                attr.get("Name") or attr.get("AppstreamId") or "?",
                str(result), str(success), attr.get("Uri")))

    lines.append("Recomputed from `bios/fwupd-hsi.json`: **%d**." % score)
    required = _policy_hsi_level(report, lines, statuses)
    if required is not None:
        if score >= required:
            lines.append("The policy requires **HSI ≥ %d**: reached."
                         % required)
        else:
            lines.append("The policy requires **HSI ≥ %d**; the machine "
                         "reaches **%d** — below it." % (required, score))
            statuses.append(FAIL)
    if not by_level:
        lines.append("All HSI attributes match their expected result.")
    lines.append("")
    _text_score(report, lines, score, statuses)
    add_references(lines, report, ("bios", "fwupd-hsi.json"),
                   ("bios", "fwupd-hsi.txt"), report.policy,
                   ("logs", "steps", "collect-fwupd.log"))

    if by_level:
        lines.append("### Failed tests by level")
        lines.append("")
        for level in sorted(by_level):
            note = "" if required is None else " (required)" if level <= required else " (not required)"
            lines.append("#### HSI-%d%s" % (level, note))
            lines.append("")
            for name, result, success, uri in by_level[level]:
                label = "[%s](<%s>)" % (name, uri) if uri else name
                lines.append("- ✘ **%s**: `%s` (expected `%s`)"
                             % (label, result, success))
            lines.append("")     # blank line between levels (and after)
        add_references(lines, report, ("bios", "fwupd-hsi.json"),
                       report.policy,
                       ("logs", "steps", "collect-fwupd.log"))

    status = FAIL if FAIL in statuses else WARN if WARN in statuses else SUCCESS
    return status, lines


def _heading(lines: List[str], title: str) -> None:
    lines.append("### %s" % title)
    lines.append("")


def _note(lines: List[str], statuses: List[str], message: str) -> None:
    lines.append(message)
    lines.append("")
    statuses.append(WARN)


def _text_score(report: Report, lines: List[str], recomputed: Optional[int],
                statuses: List[str]) -> None:
    """The sanity check against the HSI score ``fwupdmgr security`` prints."""
    raw = report.read("bios", "fwupd-hsi.txt")
    if raw is None:
        _note(lines, statuses, "no `bios/fwupd-hsi.txt`: the text report's "
                               "HSI score cannot be cross-checked.")
        return
    text_score: Optional[int] = None
    for line in raw.splitlines():
        cleaned = _ANSI_RE.sub("", line)
        match = _HSI_SCORE_RE.search(cleaned)
        if match:
            text_score = int(match.group(1))
            break
    if text_score is None:
        _note(lines, statuses, "no `HSI:NN` score found in "
                               "`bios/fwupd-hsi.txt`.")
        return
    if recomputed is None:
        _note(lines, statuses, "`fwupdmgr security` reports **HSI:%d** in "
                               "`bios/fwupd-hsi.txt`, but the JSON dump "
                               "cannot be scored." % text_score)
        return
    if text_score == recomputed:
        lines.append("`fwupdmgr security` reports **HSI:%d** in "
                     "`bios/fwupd-hsi.txt` — matches the recomputation."
                     % text_score)
    else:
        _note(lines, statuses,
              "sanity check mismatch: `fwupdmgr security` reports **HSI:%d** "
              "in `bios/fwupd-hsi.txt`, the recomputation reaches **%d**."
              % (text_score, recomputed))
    lines.append("")


def _policy_hsi_level(report: Report, lines: List[str],
                      statuses: List[str]) -> Optional[int]:
    """The policy's required HSI target, or ``None`` when it cannot be read
    (a note is appended so callers WARN — the score is then informational)."""
    if report.policy is None:
        _note(lines, statuses, "no fwaudit policy (pass `--policy`): the "
                               "required HSI cannot be checked.")
        return None
    try:
        data = load_policy(report.policy)
    except Exception as exc:
        _note(lines, statuses, "%s: %s" % (report.policy, exc))
        return None
    try:
        return policy_hsi_level(data)
    except Exception as exc:
        _note(lines, statuses, "%s: %s" % (report.policy, exc))
        return None
