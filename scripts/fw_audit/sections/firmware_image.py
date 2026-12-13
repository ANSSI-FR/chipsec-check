"""firmware-image — FwHunt scan results for the dumped firmware images.

``analyze-firmware`` runs ``fwhunt_scan_analyzer.py scan-firmware`` over
every non-empty ``bios/spibios_*.bin`` dump, writing one report per image
into ``bios/fwhunt/<image>.txt`` (a ``# fwhunt_scan_analyzer.py …``
header followed by one ``Scanner result …`` line per rule — reviewed, not
a step failure).  The historical dump_bios loop concatenated every scan
into a single ``bios/fwhunt.txt`` (``*** fwhunt_scan_analyzer.py … ***``
section headers); both layouts are understood.

Every scanner line is checked for the ``triggered`` marker — the FwHunt
rule's “… threat detected!” verdict — and the offending lines are shown
verbatim.  A machine with no FwHunt report at all (``dump-firmware`` or
``analyze-firmware`` never ran, or the dump did not land) WARNs, as does
an image whose scan produced no scanner results (``ERROR check image
path``, ``No modules were found for scanning``, …) — the dump could not
be scanned.

Status: SUCCESS when every scanned image reports no triggered rule; WARN
when the firmware image could not be dumped or scanned; FAIL when any
FwHunt rule triggered.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from ..report import FAIL, SUCCESS, WARN, Report, SectionBody, register

#: The command inside a report (or section) header marking one
#: ``scan-firmware`` invocation over one image.
_ANALYZER = "fwhunt_scan_analyzer.py scan-firmware"

#: The scanner's verdict substring meaning a rule's conditions held.
_TRIGGERED = "triggered"


@dataclass
class _Scan:
    """The lines of one ``scan-firmware`` invocation over one image.

    ``results`` carries every ``Scanner result …`` line, ``triggered`` the
    subset with the ``_TRIGGERED`` verdict, and ``notes`` the remaining
    diagnostic output (e.g. ``ERROR check image path``).
    """
    name: str
    results: List[str] = field(default_factory=list)
    triggered: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


@register(title="Firmware image",
          description="FwHunt scans of the dumped firmware images")
def firmware_image(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    lines.append("### Firmware image scans")
    lines.append("")
    raw, source = _report_text(report)
    if raw is None:
        lines.append("no FwHunt report (`bios/fwhunt/*.txt` from the "
                     "`analyze-firmware` step, or the historical "
                     "`bios/fwhunt.txt`): the firmware image could not be "
                     "dumped or scanned.")
        lines.append("")
        return WARN, lines

    scans = _split_scans(raw)
    triggered = [line for s in scans for line in s.triggered]
    if not scans:
        lines.append("`%s` carries no `scan-firmware` invocation; the "
                     "firmware image could not be dumped or scanned."
                     % source)
        lines.append("")
        return WARN, lines

    scanned = [s for s in scans if s.results]
    empty = [s for s in scans if not s.results]
    total = sum(len(s.results) for s in scans)

    lines.append("Analyzed %s (from %s)." % (_join_images(scans), source))
    lines.append("")
    for scan in scans:
        lines.append("- `%s`: **%d** scanner result%s"
                     % (scan.name, len(scan.results),
                        "" if len(scan.results) == 1 else "s"))
    lines.append("")

    if triggered:
        lines.append("**%d FwHunt rule%s triggered:**"
                     % (len(triggered), "" if len(triggered) == 1 else "s"))
        lines.append("")
        lines.append("```")
        lines.extend(triggered)
        lines.append("```")
        lines.append("")
        statuses.append(FAIL)

    if empty:
        lines.append("**%d firmware image%s produced no scanner "
                     "result%s** — it could not be dumped or scanned:"
                     % (len(empty), "" if len(empty) == 1 else "s",
                        "" if len(empty) == 1 else "s"))
        lines.append("")
        for scan in empty:
            lines.append("- `%s`" % scan.name)
            for note in scan.notes:
                lines.append("  - `%s`" % note)
        lines.append("")
        statuses.append(WARN)
    elif not triggered and scanned:
        lines.append("No FwHunt rule triggered across **%d** scanner "
                     "result%s in **%d** firmware image%s."
                     % (total, "" if total == 1 else "s",
                        len(scanned), "" if len(scanned) == 1 else "s"))
        lines.append("")

    status = (FAIL if FAIL in statuses
              else WARN if WARN in statuses else SUCCESS)
    return status, lines


def _report_text(report: Report) -> Tuple[Optional[str], str]:
    """The concatenated FwHunt reports, preferring the per-image directory."""
    fwhunt_dir = report.path("bios", "fwhunt")
    if fwhunt_dir.is_dir():
        chunks = []
        for path in sorted(p for p in fwhunt_dir.iterdir()
                           if p.is_file() and p.suffix == ".txt"):
            try:
                chunks.append(path.read_text(encoding="utf-8",
                                             errors="replace"))
            except OSError:
                continue
        if chunks:
            return "\n".join(chunks), "`bios/fwhunt/*.txt`"
    raw = report.read("bios", "fwhunt.txt")
    if raw is not None:
        return raw, "`bios/fwhunt.txt`"
    return None, "`bios/fwhunt.txt`"


def _split_scans(raw: str) -> List[_Scan]:
    """Split a concatenated report into per-image scans.

    Every header containing the analyzer command starts a new scan; the
    lines that follow it are classified as scanner results, triggered
    verdicts, or notes.
    """
    scans: List[_Scan] = []
    current: Optional[_Scan] = None
    for line in raw.splitlines():
        if _ANALYZER in line:
            current = _Scan(name=_image_name(line))
            scans.append(current)
            continue
        if current is None:
            continue
        if "Scanner result" in line:
            current.results.append(line.strip())
            if _TRIGGERED in line:
                current.triggered.append(line.strip())
        elif _TRIGGERED in line:
            current.triggered.append(line.strip())
        elif line.strip():
            current.notes.append(line.strip())
    return scans


def _image_name(header: str) -> str:
    """The image path of a header line, as its bare file name."""
    tokens = header.strip().rstrip("*").strip().split()
    return Path(tokens[-1]).name if tokens else "?"


def _join_images(scans: List[_Scan]) -> str:
    names = [s.name for s in scans]
    if not names:
        return "no firmware images"
    if len(names) == 1:
        return "**%d** firmware image (`%s`)" % (1, names[0])
    return "**%d** firmware images (`%s`)" % (
        len(names), "`, `".join(names))
