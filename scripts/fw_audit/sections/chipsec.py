"""chipsec — the CHIPSEC platform hardening test results.

The ``collect-chipsec`` step saves chipsec_main's per-module results into
``bios/chipsec.json`` (``{"<module>": {"result": "<status>"}}``).  The
section summarizes the result counts and lists the modules behind the
failing (and warning/failed-to-run) results.  The transcript
(``bios/chipsec.txt``) is additionally checked for chipsec's
``Unknown Platform`` / ``Platform is not supported`` error: on such a
machine the module results are not trustworthy, which WARNs.

Status: SUCCESS when no module FAILed and none warned — only Passed,
Information, NotApplicable, Deprecated and Archived results; WARN when a
module warned, failed to run (the ``Error`` summary bucket — the results
are incomplete), or the platform is unsupported; FAIL when any module
FAILed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

#: chipsec's summary buckets, in the order chipsec_main prints them.
CATEGORIES = ("Passed", "Failed", "Error", "Warning", "Information",
              "NotApplicable", "Deprecated", "Archived")

#: Lowercase result/bucket names -> canonical bucket: the JSON report uses
#: these names, occasionally space-variant ("not applicable").
_RESULT_NAMES = {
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
    """``{bucket: [module, …]}`` from the chipsec JSON report."""
    buckets: Dict[str, List[str]] = {cat: [] for cat in CATEGORIES}
    try:
        obj = json.loads(raw)
    except ValueError:
        return buckets
    if not isinstance(obj, dict):
        return buckets
    for module, info in obj.items():
        if not isinstance(info, dict):
            continue
        bucket = _bucket((info.get("result") or ""))
        if bucket is not None:
            buckets[bucket].append(module)
    return buckets


def _bucket(name: str) -> Optional[str]:
    key = name.strip().lower()
    if key in _RESULT_NAMES:
        return _RESULT_NAMES[key]
    for bucket in CATEGORIES:
        if bucket.lower() == key:
            return bucket
    return None


def _unsupported_note(report: Report) -> Optional[str]:
    """One unsupported-platform error line from the chipsec transcript, if
    any (best effort — an unreadable/absent transcript yields ``None``)."""
    raw = report.read("bios", "chipsec.txt")
    if raw is None:
        return None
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
                     "`collect-chipsec` step): the CHIPSEC tests cannot be "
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
    """The chipsec evidence: the per-module JSON report and the transcript
    checked for unsupported platforms."""
    return [report.path("bios", "chipsec.json"),
            report.path("bios", "chipsec.txt")]


def _results(report: Report) -> Tuple[Optional[Dict[str, List[str]]], str]:
    """The per-bucket module lists from ``chipsec.json``, with a source
    label.  ``(None, …)`` when the file is absent."""
    raw = report.read("bios", "chipsec.json")
    if raw is None:
        return None, "`bios/chipsec.json`"
    return _counts(raw), "`bios/chipsec.json`"
