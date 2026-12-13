"""chipsec — the CHIPSEC platform hardening test results.

The ``collect-chipsec`` step saves chipsec_main's per-module results into
``bios/chipsec.json`` (``{"<module>": {"result": "<status>"}}``), or — for
audits taken before the JSON layout — a per-version markdown summary
(``bios/chipsec_v…``, ``# <status>:<count>`` lines with ``#### <module>``
entries).  The section summarizes the result counts from whichever
report is present and lists the modules behind the failing (and
warning/failed-to-run) results.  A transcript (``bios/chipsec.txt``, or
the historical ``bios/chipsec.log``) is additionally checked for
chipsec's ``Unknown Platform`` / ``Platform is not supported`` error: on
such a machine the module results are not trustworthy, which WARNs.

Status: SUCCESS when no module FAILed and none warned — only Passed,
Information, NotApplicable, Deprecated and Archived results; WARN when a
module warned, failed to run (the ``Error`` summary bucket — the results
are incomplete), or the platform is unsupported; FAIL when any module
FAILed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

#: chipsec's summary buckets, in the order chipsec_main prints them.
CATEGORIES = ("Passed", "Failed", "Error", "Warning", "Information",
              "NotApplicable", "Deprecated", "Archived")

#: The ``# <bucket>:<count>`` names of the historical markdown summary.
_MARKDOWN_BUCKETS = {
    "passed": "Passed", "failed": "Failed", "error": "Error",
    "warning": "Warning", "information": "Information",
    "notapplicable": "NotApplicable", "not applicable": "NotApplicable",
    "deprecated": "Deprecated", "archived": "Archived",
}

#: Substrings chipsec prints when it could not match the platform; module
#: results on such systems are unreliable.  The newer versions print
#: ``ERROR: Unknown Platform: …``, the older ``Platform is not supported``.
_UNSUPPORTED_MARKERS = ("Platform is not supported", "Unknown Platform")


def _counts(raw: str) -> Dict[str, List[str]]:
    """``{bucket: [module, …]}`` from a chipsec report (``.json`` or ``.md``).

    The JSON (``collect-chipsec``) maps every module to its ``result``; the
    historical markdown records a ``###``/``####`` entry per module under
    its ``# <bucket>:<count>`` summary line.  Both yield the same buckets.
    """
    buckets: Dict[str, List[str]] = {cat: [] for cat in CATEGORIES}
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = None
    if isinstance(obj, dict):
        for module, info in obj.items():
            if not isinstance(info, dict):
                continue
            bucket = _bucket((info.get("result") or ""))
            if bucket is not None:
                buckets[bucket].append(module)
        return buckets
    current: Optional[str] = None
    for line in raw.splitlines():
        match = re.match(r"^#\s*([A-Za-z ]+?)\s*:\s*\d+\s*$", line.strip())
        if match:
            current = _bucket(match.group(1))
            continue
        if current is not None and line.startswith("#### "):
            buckets[current].append(line[len("#### "):].strip())
    return buckets


def _bucket(name: str) -> Optional[str]:
    key = name.strip().lower()
    if key in _MARKDOWN_BUCKETS:
        return _MARKDOWN_BUCKETS[key]
    for bucket in CATEGORIES:
        if bucket.lower() == key:
            return bucket
    return None


def _unsupported_note(report: Report) -> Optional[str]:
    """One unsupported-platform error line from the chipsec transcript, if
    any (best effort — an unreadable/absent transcript yields ``None``)."""
    for name in ("bios", "chipsec.txt"), ("bios", "chipsec.log"):
        raw = report.read(*name)
        if raw is None:
            continue
        for line in raw.splitlines():
            if any(marker in line for marker in _UNSUPPORTED_MARKERS):
                return line.strip()
    return None


@register(title="Chipsec",
          description="CHIPSEC platform hardening test results")
def chipsec(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    buckets, source = _results(report)
    if buckets is None:
        lines.append("no chipsec results (`bios/chipsec.json` from the "
                     "`collect-chipsec` step, or the historical "
                     "`bios/chipsec_v*.md`): the CHIPSEC tests cannot be "
                     "summarized.")
        lines.append("")
        add_references(lines, report, *_reference_files(report),
                       ("logs", "steps", "collect-chipsec.log"))
        return WARN, lines

    lines.append("Result counts (from %s):" % source)
    lines.append("")
    lines.append("| result | modules |")
    lines.append("|---|---|")
    total = sum(len(buckets[cat]) for cat in CATEGORIES)
    for cat in CATEGORIES:
        if buckets[cat]:
            lines.append("| %s | %d |" % (cat, len(buckets[cat])))
    lines.append("| **Total** | **%d** |" % total)
    lines.append("")

    unsupported = _unsupported_note(report)
    if unsupported is not None:
        lines.append("chipsec reports an **unsupported platform** "
                     "(`%s`) — the module results above are not "
                     "trustworthy." % unsupported.replace("`", "'"))
        lines.append("")
        statuses.append(WARN)

    failed = buckets["Failed"]
    if failed:
        lines.append("**%d module%s FAILed:**"
                     % (len(failed), "" if len(failed) == 1 else "s"))
        lines.append("")
        for module in failed:
            lines.append("- `%s`" % module)
        lines.append("")
        statuses.append(FAIL)

    warned = buckets["Warning"] + buckets["Error"]
    if warned:
        lines.append("**%d module%s warned or failed to run:**"
                     % (len(warned), "" if len(warned) == 1 else "s"))
        lines.append("")
        for module in warned:
            lines.append("- `%s`" % module)
        lines.append("")
        statuses.append(WARN)
    elif not failed and unsupported is None:
        lines.append("No module FAILed.")
        lines.append("")

    status = (FAIL if FAIL in statuses
              else WARN if WARN in statuses else SUCCESS)
    add_references(lines, report, *_reference_files(report),
                   ("logs", "steps", "collect-chipsec.log"))
    return status, lines


def _reference_files(report: Report) -> List[Path]:
    """The chipsec evidence files: the per-module report (JSON or historical
    summary) and the transcript checked for unsupported platforms."""
    return ([report.path("bios", "chipsec.json")]
            + sorted(report.path("bios").glob("chipsec_v*.md"))
            + [report.path("bios", "chipsec.txt"),
               report.path("bios", "chipsec.log")])


def _results(report: Report) -> Tuple[Optional[Dict[str, List[str]]], str]:
    """The per-bucket module lists from ``chipsec.json`` or the markdown
    summary, with a source label.  ``(None, …)`` when neither exists."""
    raw = report.read("bios", "chipsec.json")
    if raw is not None:
        return _counts(raw), "`bios/chipsec.json`"
    for path in sorted(report.path("bios").glob("chipsec_v*.md")):
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if raw:
            return _counts(raw), "`%s`" % path.name
    return None, "`bios/chipsec.json`"
