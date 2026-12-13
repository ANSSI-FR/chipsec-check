"""firmware-image — firmware image dumps and the FwHunt rules they match.

Two subsections under one section heading:

- **Firmware dumps** — lists the ``dump-firmware`` output
  (``bios/spibios_*.bin`` with their sizes) and checks each dump was taken
  correctly: a 0-byte dump (a failed ``dump-firmware`` run —
  ``analyze-firmware`` skips empty dumps), a dump the scanner never analyzed
  (no report for it in ``bios/fwhunt/``), and a scan whose report carries no
  scanner results (``ERROR check image path``, ``No modules were found for
  scanning``, … — the dump could not be analyzed) each WARN.
- **Known vulnerabilities (FwHunt)** — the FwHunt verdicts on those images.
  ``analyze-firmware`` runs ``fwhunt_scan_analyzer.py scan-firmware`` over
  every non-empty dump, writing one report per image into
  ``bios/fwhunt/<image>.txt`` (a ``# fwhunt_scan_analyzer.py …`` header
  followed by one ``Scanner result …`` line per rule — reviewed, not a step
  failure).  The historical dump_bios loop concatenated every scan into a
  single ``bios/fwhunt.txt`` (``*** fwhunt_scan_analyzer.py … ***``
  section headers); both layouts are understood.

Status: SUCCESS when every dump is non-empty and was scanned and no FwHunt
rule triggered; WARN when a dump could not be dumped or scanned; FAIL when
any FwHunt rule triggered.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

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
          description="firmware image dumps and the FwHunt rules they match")
def firmware_image(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    # -- the dumps ------------------------------------------------------------
    lines.append("### Firmware dumps")
    lines.append("")
    dumps = _dumps(report)
    raw, source = _report_text(report)
    scans = _split_scans(raw) if raw is not None else []
    scanned = {s.name for s in scans}

    if not dumps:
        lines.append("no firmware dumps (`bios/spibios_*.bin`, the "
                     "`dump-firmware` step's output): the firmware image "
                     "could not be dumped.")
        lines.append("")
        statuses.append(WARN)
    else:
        for name, size in dumps:
            lines.append("- `%s`: **%d** bytes" % (name, size))
        lines.append("")

        empty = [name for name, size in dumps if size == 0]
        if empty:
            lines.append("**%d empty dump%s** (0 bytes — a failed "
                         "`dump-firmware` run; `analyze-firmware` skips "
                         "empty dumps):"
                         % (len(empty), "" if len(empty) == 1 else "s"))
            lines.append("")
            lines.extend("- `%s`" % name for name in empty)
            lines.append("")
            statuses.append(WARN)

        unscanned = [name for name, size in dumps
                     if size > 0 and name not in scanned]
        if unscanned:
            lines.append("**%d dump%s never scanned** (no `scan-firmware` "
                         "report for it in %s):"
                         % (len(unscanned),
                            "" if len(unscanned) == 1 else "s", source))
            lines.append("")
            lines.extend("- `%s`" % name for name in unscanned)
            lines.append("")
            statuses.append(WARN)

        no_results = [scan for scan in scans if not scan.results]
        if no_results:
            lines.append("**%d firmware image%s produced no scanner "
                         "result%s** — it could not be dumped or scanned:"
                         % (len(no_results),
                            "" if len(no_results) == 1 else "s",
                            "" if len(no_results) == 1 else "s"))
            lines.append("")
            for scan in no_results:
                lines.append("- `%s`" % scan.name)
                for note in scan.notes:
                    lines.append("  - `%s`" % note)
            lines.append("")
            statuses.append(WARN)
        elif not empty and not unscanned:
            lines.append("Every firmware image was dumped non-empty and "
                         "scanned.")
            lines.append("")
    add_references(lines, report,
                   *[report.path("bios", name) for name, _ in dumps],
                   *_report_paths(report),
                   ("logs", "steps", "dump-firmware.log"),
                   ("logs", "steps", "analyze-firmware.log"))

    # -- the known vulnerabilities --------------------------------------------
    if scans:
        lines.append("### Known vulnerabilities (FwHunt)")
        lines.append("")
        lines.append("Analyzed %s (from %s)." % (_join_images(scans), source))
        lines.append("")
        triggered = [line for s in scans for line in s.triggered]
        if triggered:
            lines.append("**%d FwHunt rule%s triggered:**"
                         % (len(triggered),
                            "" if len(triggered) == 1 else "s"))
            lines.append("")
            lines.append("```")
            lines.extend(triggered)
            lines.append("```")
            lines.append("")
            statuses.append(FAIL)
        else:
            total = sum(len(s.results) for s in scans)
            images = [s for s in scans if s.results]
            lines.append("No FwHunt rule triggered across **%d** scanner "
                         "result%s in **%d** firmware image%s."
                         % (total, "" if total == 1 else "s",
                            len(images), "" if len(images) == 1 else "s"))
            lines.append("")
        add_references(lines, report, *_report_paths(report),
                       ("logs", "steps", "analyze-firmware.log"))

    status = (FAIL if FAIL in statuses
              else WARN if WARN in statuses else SUCCESS)
    return status, lines


def _dumps(report: Report) -> List[Tuple[str, int]]:
    """The ``dump-firmware`` output as ``(name, size)`` pairs."""
    out: List[Tuple[str, int]] = []
    for path in sorted(report.path("bios").glob("spibios_*.bin")):
        try:
            out.append((path.name, path.stat().st_size))
        except OSError:
            continue
    return out


def _report_text(report: Report) -> Tuple[Optional[str], str]:
    """The concatenated FwHunt reports, preferring the per-image directory."""
    if _report_paths(report):
        chunks = []
        for path in _report_paths(report):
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


def _report_paths(report: Report) -> List[Path]:
    """The FwHunt report file(s) the section actually reads (per-image
    directory, else the historical combined ``bios/fwhunt.txt``)."""
    fwhunt_dir = report.path("bios", "fwhunt")
    if fwhunt_dir.is_dir():
        paths = sorted(p for p in fwhunt_dir.iterdir()
                       if p.is_file() and p.suffix == ".txt")
        if paths:
            return paths
    path = report.path("bios", "fwhunt.txt")
    return [path] if path.is_file() else []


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
