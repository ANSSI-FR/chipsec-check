"""Report registry and one-shot writer ('fwaudit report').

A report section is a plain function ``func(report) -> (status, body)``
registered via ``@register`` — the same pattern as steps, but sections are
**never** run incrementally: ``fwaudit report`` analyzes one directory and
runs every section once (registration order, ``init`` first), then renders
a single ``fwaudit-results.md`` at the root of that directory.

Each section returns one of ``INFO``/``SUCCESS``/``WARN``/``FAIL`` plus a
markdown body (a ``str`` or a list of lines).  Sections display under a
``title`` — in the summary and the ``## …`` heading — falling back to the
dashed module name when no title is set.  A summary grouping every
section by status sits at the top of the report, right after the title;
each section name links to its section, and every section heading carries its
id as a heading attribute (``## Audited machine — INFO {#init}``), which is
what those links point at.  A section that raises is rendered as
a FAIL block with the error text — one broken section never kills the
report.

When pandoc is on PATH and a ``fwaudit-report.yaml`` default-settings file
resolves (the copy bundled with the package, or an
``/etc/fwaudit/fwaudit-report.yaml`` present there),
``fwaudit report`` also renders the
markdown to ``fwaudit-results.html`` next to it; without pandoc (or
without the config) the HTML render is skipped in silence.

Sections read the audit tree through the read-only :class:`Report` view:
the ``state/manifest.json`` identity and any collected file below the
directory.  Add a section by dropping a module into ``fw_audit/sections/``
that imports ``register`` and decorates its function.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple, Union

from . import __version__
from .state import AuditError, _timestamp

#: Section outcomes, most pressing first (the summary groups by this order).
SUCCESS = "SUCCESS"
WARN = "WARN"
FAIL = "FAIL"
INFO = "INFO"
STATUSES = (SUCCESS, WARN, FAIL, INFO)
STATUS_ORDER = (FAIL, WARN, SUCCESS, INFO)

#: The bundled pandoc default-settings file.  A bare name resolves in the
#: package's ``config/`` directory (``fw_audit/config/fwaudit-report.yaml``
#: in a checkout, the pip-shipped copy in an install); it may be an
#: absolute path (tests override it).
REPORT_PANDOC_CONFIG = "fwaudit-report.yaml"
#: System-level override point (same role as policy.py's INSTALLED_POLICY):
#: ``mkosi.extra`` or the operator drops a file here and it wins over the
#: bundled copy.
INSTALLED_PANDOC_CONFIG = "/etc/fwaudit/fwaudit-report.yaml"

SECTIONS: Dict[str, "Section"] = {}

#: A section body: markdown text, possibly several lines.
SectionBody = Union[str, List[str], None]


@dataclass
class Section:
    name: str
    func: Callable[["Report"], Tuple[str, SectionBody]]
    description: str = ""
    #: human-readable report heading; falls back to the dashed name.
    title: Optional[str] = None
    #: always the report header, whatever the registration order.
    first: bool = False


def register(*, description: str = "",
             title: Optional[str] = None,
             first: bool = False) -> Callable:
    """Register a report section; ``title`` is the heading shown in the
    report (``## <title> — <status>`` and in the summary), falling back to
    the dashed function name."""

    def deco(func: Callable[["Report"], Tuple[str, SectionBody]]
             ) -> Callable[["Report"], Tuple[str, SectionBody]]:
        name = func.__name__.replace("_", "-")
        if name in SECTIONS:
            raise ValueError("duplicate section %r" % name)
        SECTIONS[name] = Section(name=name, func=func, description=description,
                                 title=title, first=first)
        return func

    return deco


def display_title(name: str) -> str:
    """The section's report heading: its ``title``, or the dashed name."""
    sec = SECTIONS.get(name)
    if sec is not None and sec.title:
        return sec.title
    return name


def ordered_sections() -> List[Section]:
    """All sections: ``first`` ones first, then registration order."""
    return sorted(SECTIONS.values(), key=lambda s: not s.first)


class Report:
    """Read-only view of one audit directory for the sections.

    ``host_dir`` is the root of the analyzed audit (the directory the
    report is written into); the manifest it must contain is loaded here so
    a bogus directory fails loudly before any section runs.  ``policy`` is
    the resolved fwaudit policy file (``--policy``/``$FWAUDIT_POLICY``),
    passed through for sections that run fwsetup.
    """

    def __init__(self, host_dir: Path, policy: Optional[Path] = None):
        self.host_dir = Path(host_dir)
        self.policy = policy
        manifest_path = self.host_dir / "state" / "manifest.json"
        try:
            self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise AuditError(
                "cannot read the audit manifest %s: %s" % (manifest_path, exc)
            ) from exc

    def path(self, *rel: str) -> Path:
        """An artifact's path relative to the analyzed directory."""
        return self.host_dir.joinpath(*rel)

    def read(self, *rel: str) -> Optional[str]:
        """An artifact's text, or ``None`` when absent/not a readable file."""
        try:
            return self.path(*rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None


def add_references(lines: List[str], report: Report, *paths) -> None:
    """Append a ``#### References {.unnumbered}`` block to a section body.

    ``paths`` name the audit files that subsection assessed — each a
    ``host_dir``-relative string, a tuple of path components, or an
    absolute ``Path``.  Only files that actually exist get a link, so a
    subsection warning over missing inputs shows no references.  Links are
    comma-separated, ``[`<file name>`](<relative-path>)``, so they work
    from the report in a browser next to the audit directory.
    """
    links = []
    seen = set()
    for item in paths:
        if item is None:
            continue
        if isinstance(item, (tuple, list)):
            path = report.host_dir.joinpath(*item)
        else:
            path = Path(item)
            if not path.is_absolute():
                path = report.host_dir / path
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(report.host_dir).as_posix()
        except ValueError:
            rel = path.as_posix()
        if rel in seen:
            continue
        seen.add(rel)
        links.append("[`%s`](<%s>)" % (path.name, rel))
    if not links:
        return
    if lines and lines[-1] != "":
        lines.append("")
    lines.append("#### References {.unnumbered}")
    lines.append("")
    lines.append(", ".join(links))
    lines.append("")


# -- running and rendering ----------------------------------------------------

def _as_lines(body: SectionBody) -> List[str]:
    if body is None:
        return []
    if isinstance(body, str):
        return body.splitlines()
    return list(body)


def run_sections(report: Report,
                 note: Optional[Callable[[str], None]] = None
                 ) -> List[Tuple[str, str, List[str]]]:
    """Run every section once; returns ``(name, status, body_lines)``.

    The runner is deliberately exception-proof: a section that raises (or
    returns an unknown status) becomes a FAIL block carrying the error, so
    the one-shot report is always produced.
    """
    results: List[Tuple[str, str, List[str]]] = []
    for sec in ordered_sections():
        try:
            status, body = sec.func(report)
            status = str(status).upper()
            if status not in STATUSES:
                raise ValueError(
                    "unknown section status %r; use one of %s"
                    % (status, ", ".join(STATUSES))
                )
            lines = _as_lines(body)
        except Exception as exc:  # a broken section must not break the report
            status = FAIL
            lines = ["the section raised: %s: %s"
                     % (type(exc).__name__, exc)]
        results.append((sec.name, status, lines))
        if note is not None:
            note("[fwaudit] report: %s: %s" % (sec.name, status))
    return results


def render_report(report: Report,
                  results: List[Tuple[str, str, List[str]]]) -> str:
    """The full ``fwaudit-results.md`` document for ``results``.

    In the summary every section name is a link to its section's id; each
    ``## …`` heading carries that id as a heading attribute
    (``## <title> — <status> {#<id>}``), so the links have a stable target
    whatever the title or status.
    """
    grouped: Dict[str, List[str]] = {status: [] for status in STATUSES}
    for name, status, _body in results:
        grouped[status].append(name)

    out: List[str] = [
        "# fwaudit report",
        "",
        "Analysis of the fwaudit audit in `%s`, generated %s by "
        "fwaudit %s." % (report.host_dir, _timestamp(), __version__),
        "",
        "## Summary",
        "",
    ]
    for status in STATUS_ORDER:
        names = grouped[status]
        out.append("**%s** (%d)%s" % (
            status, len(names),
            ": " + ", ".join("[%s](#%s)" % (display_title(name), name)
                             for name in names) if names else ""))
        out.append("")
    for name, status, body in results:
        out.append("---")
        out.append("")
        out.append("## %s — %s {#%s}" % (display_title(name), status, name))
        desc = SECTIONS.get(name)
        if desc is not None and desc.description:
            out.append("")
            out.append("*%s.*" % desc.description)
        if body:
            out.append("")
            out.extend(body)
        out.append("")
    return "\n".join(out) + "\n"


def write_report(report: Report,
                 note: Optional[Callable[[str], None]] = None) -> Path:
    """Run all sections and write ``fwaudit-results.md`` in ``report.host_dir``.

    The file is replaced atomically (``*.tmp`` then rename), so a failed
    render never truncates a previous report.  When pandoc is on PATH and a
    ``fwaudit-report.yaml`` default-settings file resolves, the markdown is
    also rendered to ``fwaudit-results.html`` next to it (best effort: a
    machine without pandoc is skipped in silence — see :func:`_render_html`).
    """
    results = run_sections(report, note)
    md = render_report(report, results)
    out = report.host_dir / "fwaudit-results.md"
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(md, encoding="utf-8")
    tmp.replace(out)
    if note is not None:
        note("[fwaudit] report written to %s" % out)
    _render_html(out, note)
    return out


def _render_html(md: Path, note: Optional[Callable[[str], None]]) -> None:
    """Best-effort HTML of the markdown report via pandoc.

    Runs ``pandoc -d <fwaudit-report.yaml> <report.md> -o <report.html>``
    when pandoc is on PATH and the default-settings file resolves (the
    copy bundled with the package — ``fw_audit/config/fwaudit-report.yaml``
    — or `/etc/fwaudit/fwaudit-report.yaml` when the `mkosi.extra` /
    operator places one there).  Otherwise it is simply skipped:
    a machine without pandoc (or without the config) does not even warn.
    A pandoc failure is noted but never fails the report.
    """
    if shutil.which("pandoc") is None:
        return
    config = _pandoc_config_path()
    if config is None:
        return
    html = md.with_suffix(".html")
    proc = subprocess.run(
        ["pandoc", "-d", str(config), str(md), "-o", str(html)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace")
    if proc.returncode == 0:
        if note is not None:
            note("[fwaudit] report: pandoc: wrote %s" % html)
        return
    fail = proc.stdout.strip()
    if note is not None:
        note("[fwaudit] report: pandoc failed (rc=%d)%s"
             % (proc.returncode, ": " + fail if fail else ""))


def _pandoc_config_path() -> Optional[Path]:
    """The pandoc default-settings file: the system's, else the bundled.

    ``INSTALLED_PANDOC_CONFIG`` (``/etc/fwaudit/fwaudit-report.yaml``)
    wins when present — ``mkosi.extra`` or the operator places it there.
    Otherwise the copy ships with the package:
    ``fw_audit/config/fwaudit-report.yaml`` (the checkout's file in a
    checkout, the pip-shipped file in an install), so the HTML render
    fires whatever directory the CLI runs from, even without a checkout.
    An absolute ``REPORT_PANDOC_CONFIG`` (tests) is used in place of the
    bundled copy.  ``None`` when nothing resolves (the HTML render is then
    skipped).
    """
    own = Path(REPORT_PANDOC_CONFIG)
    if not own.is_absolute():
        own = Path(__file__).resolve().parent / "config" / own
    for candidate in (Path(INSTALLED_PANDOC_CONFIG), own):
        path = candidate.expanduser()
        if path.is_file():
            return path.resolve()
    return None
