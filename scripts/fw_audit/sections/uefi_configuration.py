"""uefi-configuration — firmware setup options vs the fwaudit policy.

Runs ``fwsetup check`` on every collected configuration dump against the
fwsetup policy the fwaudit policy file points at (``--policy`` /
``$FWAUDIT_POLICY``, default the bundled ``policy/fwaudit.json``), all under
one section
heading: the fwupdmgr version first (``bios/firmware-attributes.json``, the
``collect-fwupd`` step), then the HP setup report (``bios/HpSetup.txt``,
``collect-hp-attributes``) when present.  Violation and unknown options are
sorted alphabetically so the two sources can be compared side by side; when
the second source's violations (respectively unknowns) are a subset of the
first's, its listing collapses to ``*same as above*`` / ``*subset of above*``
instead of repeating them.  With only one source the section renders a
single analysis.  Presents policy
**violations** (with the policy-accepted values worth spelling out) and the
options each source's dump does not cover yet, plus a copy-pastable review
workflow (``fwsetup policy review`` / ``policy update``).

``fwsetup`` is looked up on PATH first, then — necessarily colocated: same
``scripts/`` checkout, or both console scripts pip-installed into the same
``bin/`` — next to the currently running ``fwaudit`` (``sys.argv[0]``), so
the report works without putting the checkout on PATH.

Status: INFO when every dump fully conforms, WARN when unknown options need
review or a required input (dump, policy, ``fwsetup`` binary) is missing,
FAIL when the policy is violated or ``fwsetup check`` itself fails.

When unknown options exist, ``fwsetup check --review`` first collects this
run's review decisions into a scratch file (one per analyzed source at the
audit root — ``fwsetup-review.json`` for a single source, or
``fwsetup-review-fwupdmgr.json`` / ``fwsetup-review-hpsetup.json`` when both
are analyzed).  The unknown options are listed from that scratch file, which
is then copied to the editable review file.  An existing review file is
never clobbered: if it already matches this run the copy is skipped; if it
differs (it may hold review edits) this run's copy is saved as
``<review>.new`` and the report warns about the conflict.  Delete the review
file(s) after merging so they are regenerated fresh.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..policy import fwsetup_policy_path, load_policy
from ..report import FAIL, INFO, WARN, Report, SectionBody, add_references, register

REVIEW_NAME = "fwsetup-review.json"

#: The fwaudit step that recorded each analyzed source (its ``logs/steps/``
#: log is linked from the block's references).
_STEP_BY_SOURCE = {
    "firmware-attributes.json": "collect-fwupd",
    "HpSetup.txt": "collect-hp-attributes",
}

#: fwsetup appends this marker to a violation line, followed by the
#: policy-accepted values worth spelling out (obvious enable/disable
#: booleans are dropped there itself).
_ACCEPTABLE_MARKER = " [acceptable: "


def find_fwsetup(argv0: Optional[str] = None) -> Optional[Path]:
    """The ``fwsetup`` executable: on PATH, else next to the running fwaudit.

    fwsetup and fwaudit are necessarily colocated — the same ``scripts/``
    checkout, or both console scripts pip-installed into the same ``bin/`` —
    so when ``fwsetup`` is not on PATH (e.g. ``scripts/`` is not added to
    it) the section falls back to the directory of the currently running
    ``fwaudit`` (``sys.argv[0]``).  ``None`` when neither resolves; the
    ``argv0`` parameter lets tests choose the running fwaudit's path.
    """
    found = shutil.which("fwsetup")
    if found is not None:
        return Path(found)
    here = Path(sys.argv[0] if argv0 is None else argv0) \
        .expanduser().resolve().parent
    candidate = here / "fwsetup"
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return candidate
    return None


@dataclass
class _Analysis:
    """One source's ``fwsetup check`` outcome and render inputs."""

    status: str
    heading: Optional[str]
    source: Path
    # ---- present when the check ran cleanly -------------------------------
    spec: Optional[Path] = None
    summary: Optional[Dict[str, int]] = None
    violations: Optional[List[Tuple[str, str, List[str]]]] = None
    unknown_options: Optional[List[Tuple[str, Optional[str], List[str]]]] = None
    review: Optional[Path] = None
    have_review: bool = False
    unknown_count: int = 0
    freshly_written: bool = False
    review_conflict: bool = False
    # ---- present instead when the check could not run / failed ------------
    error_lines: Optional[List[str]] = None


@register(title="UEFI configuration",
          description="firmware setup options vs the fwaudit policy")
def uefi_configuration(report: Report) -> Tuple[str, SectionBody]:
    hpsetup = report.path("bios", "HpSetup.txt")
    attrs = report.path("bios", "firmware-attributes.json")
    sources: List[Tuple[Path, str, str]] = []
    if attrs.is_file():
        sources.append((attrs, "fwupd-json", "fwupdmgr"))
    if hpsetup.is_file():
        sources.append((hpsetup, "hp-setup", "hpsetup"))
    if not sources:
        return WARN, [
            "no `bios/HpSetup.txt` (the `collect-hp-attributes` step) nor "
            "`bios/firmware-attributes.json` (the `collect-fwupd` step); "
            "the configuration cannot be checked.",
        ]

    if report.policy is None:
        return WARN, [
            "no fwaudit policy (pass --policy or export $%s)."
            % "FWAUDIT_POLICY",
        ]
    try:
        policy_data = load_policy(report.policy)
    except Exception as exc:
        return WARN, ["%s: %s" % (report.policy, exc)]
    spec = fwsetup_policy_path(report.policy, policy_data)
    if not spec.exists():
        return WARN, [
            "fwsetup policy not found: `%s` (from %r in %s)."
            % (spec, policy_data["fwsetup_policy"], report.policy),
        ]
    fwsetup_path = find_fwsetup()
    if fwsetup_path is None:
        return WARN, [
            "fwsetup is not on PATH (and none is next to the running "
            "fwaudit); install the chipsec-check scripts.",
        ]

    multi = len(sources) > 1
    analyses: List[_Analysis] = []
    for source, fmt, label in sources:
        review = report.host_dir / (REVIEW_NAME if not multi
                                    else "fwsetup-review-%s.json" % label)
        analyses.append(_check_source(source, fmt, spec, review, fwsetup_path,
                                      heading=source.name if multi else None))
    blocks = [_render_analysis(a, analyses[i - 1] if i and multi else None,
                               report)
              for i, a in enumerate(analyses)]
    return _combined_status([a.status for a in analyses]), _join_blocks(blocks)


def _check_source(source: Path, fmt: str, spec: Path, review: Path,
                  fwsetup: Path, heading: Optional[str]) -> _Analysis:
    """Run ``fwsetup check`` for one dump.

    ``review`` is the editable review file for this source.  fwsetup always
    writes this run's decisions to a scratch file (never to ``review``): the
    report needs the current unknown options even when ``review`` already
    exists, and the scratch result is copied into place — or saved as
    ``<review>.new`` when the on-disk file differs — without ever clobbering
    an edited review file.
    """
    have_review = review.is_file()
    tmp = review.with_name(review.name + ".tmp")
    _remove(tmp)
    argv = [str(fwsetup), "check", str(source), "--format", fmt,
            "--policy", str(spec), "--review", str(tmp)]
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True,
                              errors="replace", timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _Analysis(status=FAIL, heading=heading, source=source,
                         error_lines=_error_block(
                             heading, "could not run %s: %s"
                             % (" ".join(argv), exc)))

    out = proc.stdout or ""
    if proc.returncode != 0:
        # fwsetup's own stderr belongs in the failure block; on success its
        # informational stderr (e.g. "no review file written") must not reach
        # the stdout parsers below.
        out += (proc.stderr or "")
        return _Analysis(status=FAIL, heading=heading, source=source,
                         error_lines=_error_block(
                             heading,
                             "`fwsetup check` failed (rc=%d):" % proc.returncode,
                             code=out.strip() or "(no output)"))

    summary = _summary_counts(out)
    violations = sorted(_violations(out), key=lambda v: v[0].casefold())
    unknown_count = (summary.get("UNKNOWN_OPTION", 0)
                     + summary.get("UNKNOWN_VALUE", 0))
    unknown_options = _review_entries(tmp)

    # Install this run's decisions into the editable review file.
    freshly_written = False
    review_conflict = False
    if unknown_count and tmp.is_file():
        if not have_review:
            _copy_file(tmp, review)
            freshly_written = True
        elif not _same_review(tmp, review):
            # The on-disk review differs (edited, or from another run): keep
            # it untouched and save this run's copy separately.
            _copy_file(tmp, review.with_name(review.name + ".new"))
            review_conflict = True
    _remove(tmp)

    status = FAIL if violations else WARN if unknown_count else INFO
    return _Analysis(status=status, heading=heading, source=source,
                     spec=spec, summary=summary, violations=violations,
                     unknown_options=unknown_options, review=review,
                     have_review=have_review, unknown_count=unknown_count,
                     freshly_written=freshly_written,
                     review_conflict=review_conflict)


def _render_analysis(a: _Analysis,
                     prev: Optional[_Analysis],
                     report: Report) -> List[str]:
    """A source's body; collapses to 'same/subset of above' when its
    violations or unknown options are covered by the previous source's, and
    ends with the files that block assessed."""
    if a.error_lines is not None:
        lines = a.error_lines
    else:
        assert a.summary is not None and a.spec is not None
        lines = _render(a.source, a.spec, a.summary, a.violations or [],
                        a.unknown_options or [], a.review, a.have_review,
                        a.unknown_count, a.freshly_written, a.review_conflict,
                        a.heading, prev=prev)
    step = _STEP_BY_SOURCE.get(a.source.name)
    add_references(lines, report, a.source, a.spec, a.review,
                   ("logs", "steps", "%s.log" % step) if step else None)
    return lines


def _same_review(a: Path, b: Path) -> bool:
    """Whether two review files carry the same decisions (JSON-equal)."""
    try:
        return (json.loads(a.read_text(encoding="utf-8"))
                == json.loads(b.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return False


def _copy_file(src: Path, dst: Path) -> None:
    """Copy ``src`` to ``dst`` (bytes-identical; used for review files)."""
    shutil.copyfile(src, dst)


def _remove(path: Path) -> None:
    """Unlink ``path`` if it exists (scratch cleanup, races tolerated)."""
    try:
        path.unlink()
    except OSError:
        pass


def _error_block(heading: Optional[str], msg: str,
                 code: Optional[str] = None) -> List[str]:
    lines = []
    if heading:
        lines += ["### %s" % heading, ""]
    lines.append(msg)
    if code is not None:
        lines += ["", "```", code, "```"]
    return lines


def _combined_status(statuses: List[str]) -> str:
    """Worst of the per-source statuses (FAIL > WARN > INFO)."""
    if FAIL in statuses:
        return FAIL
    if WARN in statuses:
        return WARN
    return INFO


def _join_blocks(blocks: List[List[str]]) -> List[str]:
    """Stack each source's rendered block into the section body."""
    out: List[str] = []
    for i, block in enumerate(blocks):
        if i:
            out.append("")
        out.extend(block)
    return out


def _summary_counts(out: str) -> Dict[str, int]:
    """The per-status counts from fwsetup's 'Summary:' block."""
    block = out.split("Summary:", 1)[-1]
    counts: Dict[str, int] = {}
    for line in block.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].isdigit():
            counts[parts[0]] = int(parts[1])
    return counts


def _violations(out: str) -> List[Tuple[str, str, List[str]]]:
    """The 'Violations:' block as ``(option, current_value, acceptable)``.

    ``acceptable`` are the policy-accepted values fwsetup spelled out on the
    line (self-evident enable/disable-style booleans are dropped there), or
    an empty list when nothing needs spelling out.
    """
    block = out.split("Violations:", 1)
    if len(block) < 2:
        return []
    items: List[Tuple[str, str, List[str]]] = []
    for line in block[1].splitlines():
        if not line.strip():
            continue
        name, _, value = line.strip().partition(":")
        value = value.strip()
        acceptable: List[str] = []
        pos = value.rfind(_ACCEPTABLE_MARKER)
        if pos != -1 and value.endswith("]"):
            acceptable = [v.strip()
                          for v in value[pos + len(_ACCEPTABLE_MARKER):-1]
                          .split(",")]
            value = value[:pos].strip()
        items.append((name.strip(), value, acceptable))
    return items


def _review_entries(review: Path) -> List[Tuple[str, Optional[str], List[str]]]:
    """``(path, current value, values not covered)`` per review entry."""
    try:
        data = json.loads(review.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    entries = data.get("review") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        return []
    out: List[Tuple[str, Optional[str], List[str]]] = []
    for path in sorted(entries, key=lambda p: p.casefold()):
        entry = entries[path]
        if not isinstance(entry, dict):
            continue
        unknown = entry.get("unknown")
        out.append((path, entry.get("current"),
                    unknown if isinstance(unknown, list) else []))
    return out


def _relation(ours, prev_items, key):
    """'same as above' / 'subset of above' vs the previous source's list.

    ``None`` when ours is not covered by the previous list (render the full
    list) or there is nothing to compare against.
    """
    if prev_items is None:
        return None
    our_set = {key(v) for v in ours}
    prev_set = {key(v) for v in prev_items}
    if not our_set <= prev_set:
        return None
    return "same as above" if our_set == prev_set else "subset of above"


def _violation_key(v: Tuple[str, str, List[str]]) -> Tuple[str, str, Tuple[str, ...]]:
    return (v[0].casefold(), v[1], tuple(v[2]))


def _unknown_key(u: Tuple[str, Optional[str], List[str]]
                 ) -> Tuple[str, str, Tuple[str, ...]]:
    return (u[0].casefold(), u[1] or "", tuple(u[2]))


def _render(source, spec, summary, violations, unknown_options,
            review: Path, have_review: bool, unknown_count: int,
            freshly_written: bool, review_conflict: bool = False,
            heading: Optional[str] = None,
            prev: Optional[_Analysis] = None) -> List[str]:
    lines = []
    if heading:
        lines += ["### %s" % heading, ""]
    lines += [
        "Analyzed `%s` against the fwsetup policy `%s`." % (source, spec),
        "",
        "| outcome | count |",
        "|---|---|",
        "| OK | %d |" % summary.get("OK", 0),
        "| VIOLATION | %d |" % summary.get("VIOLATION", 0),
        "| UNKNOWN_OPTION | %d |" % summary.get("UNKNOWN_OPTION", 0),
        "| UNKNOWN_VALUE | %d |" % summary.get("UNKNOWN_VALUE", 0),
    ]
    for key in ("DENIED", "IGNORED"):
        if summary.get(key):
            lines.append("| %s | %d |" % (key, summary[key]))

    if violations:
        lines += ["", "#### Policy violations", ""]
        rel = _relation(violations, prev.violations if prev else None,
                        _violation_key)
        if rel:
            lines.append("*%s*" % rel)
        else:
            for name, value, acceptable in violations:
                line = "- **%s**: `%s`" % (name, value)
                if acceptable:
                    line += " (acceptable: %s)" % ", ".join(
                        "`%s`" % v for v in acceptable)
                lines.append(line)

    if unknown_options:
        lines += ["", "#### Unknown options", ""]
        rel = _relation(unknown_options,
                        prev.unknown_options if prev else None, _unknown_key)
        if rel:
            lines.append("*%s*" % rel)
        else:
            for path, current, unknown in unknown_options:
                value = current or "(no current value)"
                if unknown:
                    lines.append("- **%s**: `%s` (values not covered: %s)"
                                 % (path, value,
                                    ", ".join("`%s`" % v for v in unknown)))
                else:
                    lines.append("- **%s**: `%s`" % (path, value))

    if unknown_count:
        lines += ["", "#### Review the unknown options", ""]
        if review_conflict:
            lines.append(
                "The review file `%s` already exists and does not match "
                "this run — it may hold edits — so this run's options were "
                "saved as `%s` instead.  Merge both into the policy, then "
                "delete them and re-run `fwaudit report`."
                % (review, review.with_name(review.name + ".new")))
        elif have_review:
            lines.append(
                "A review file already exists at `%s` and already covers "
                "these options; merge it into the policy, then delete it "
                "and re-run `fwaudit report` so a fresh one is generated."
                % review)
        else:
            written = " (freshly written by this run)" if freshly_written else ""
            lines.append("The options to decide are listed in `%s`%s."
                         % (review, written))
        update = _update_commands(review, spec)
        lines += ["", "```"]
        lines.append("fwsetup policy review --review %s" % review)
        if len(update) > 1:
            # Several policy files to choose from: point out that only one of
            # the update commands below should be run.
            lines.append("# choose one of the following commands to merge "
                         "reviews into the appropriate policy")
        lines += update
        lines += ["```"]
        lines += ["",
                  "`fwsetup policy review` walks the unknown options "
                  "interactively; `fwsetup policy update` merges the "
                  "decisions into the policy.",
                  "Inspect the current policy with `fwsetup policy show "
                  "--policy %s`." % spec]
    elif have_review:
        lines += ["",
                  "No unknown options remain; the existing review file "
                  "`%s` is stale — delete it (after any pending merge) and "
                  "re-run `fwaudit report`." % review]
    return lines


def _update_commands(review: Path, spec: Path) -> List[str]:
    """Copy-pastable ``policy update`` command(s).

    ``policy update`` merges into a single policy FILE, while the check may
    have used a directory (or list).  A single file spec keeps it
    unambiguous; a directory with exactly one ``*.json`` uses that file;
    otherwise one command per candidate file is listed.
    """
    if spec.is_file():
        files = [spec]
    else:
        files = sorted(p for p in spec.glob("*.json")) if spec.is_dir() else []
    if not files:
        return ["# no policy file in %s: create one (or point fwaudit.json's "
                "fwsetup_policy at a file) to merge the review into" % spec]
    return ["fwsetup policy update --review %s --policy %s --backup"
            % (review, f) for f in files]
