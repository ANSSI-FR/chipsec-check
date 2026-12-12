"""uefi-configuration — firmware setup options vs the fwaudit policy.

Runs ``fwsetup check`` on the collected configuration dump against the
fwsetup policy the fwaudit policy file points at (``--policy`` /
``$FWAUDIT_POLICY``, default ``policy/fwaudit.json``).  The preferred source
is the HP setup report ``bios/HpSetup.txt`` (the ``collect-hp-attributes``
step); when absent the ``collect-fwupd`` dump
``bios/firmware-attributes.json`` (``fwupdmgr get-bios-settings --json``) is
used instead.  The analyzed file and its format are named in the report.
Presents policy **violations** (with the policy-accepted values worth
spelling out) and the options the policy does not cover yet, plus a
copy-pastable review workflow (``fwsetup policy review`` / ``policy update``)
that turns those unknowns into policy entries.

Status: INFO when the dump fully conforms, WARN when unknown options need
review or a required input (dump, policy, ``fwsetup`` binary) is missing,
FAIL when the policy is violated or ``fwsetup check`` itself fails.

When unknown options exist, ``fwsetup check --review`` writes
``fwsetup-review.json`` at the audit root.  An existing review file is
never overwritten (it may hold review edits in progress); the instructions
say to delete it after merging so a fresh one is regenerated.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ..policy import fwsetup_policy_path, load_policy
from ..report import FAIL, INFO, WARN, Report, SectionBody, register

REVIEW_NAME = "fwsetup-review.json"

#: fwsetup appends this marker to a violation line, followed by the
#: policy-accepted values worth spelling out (obvious enable/disable
#: booleans are dropped there itself).
_ACCEPTABLE_MARKER = " [acceptable: "


@register(title="UEFI configuration",
          description="firmware setup options vs the fwaudit policy")
def uefi_configuration(report: Report) -> Tuple[str, SectionBody]:
    hpsetup = report.path("bios", "HpSetup.txt")
    attrs = report.path("bios", "firmware-attributes.json")
    if hpsetup.is_file():
        # The HP report names the *applied* setup authoritatively; prefer it
        # over the fwupdmgr dump whenever the collect-hp-attributes step left
        # one behind.
        source, fmt = hpsetup, "hp-setup"
    elif attrs.is_file():
        source, fmt = attrs, "fwupd-json"
    else:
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
    if shutil.which("fwsetup") is None:
        return WARN, [
            "fwsetup is not on PATH; install the chipsec-check scripts.",
        ]

    review = report.host_dir / REVIEW_NAME
    have_review = review.is_file()
    argv = ["fwsetup", "check", str(source), "--format", fmt,
            "--policy", str(spec)]
    if not have_review:
        argv += ["--review", str(review)]
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True,
                              errors="replace", timeout=180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return FAIL, ["could not run %s: %s" % (" ".join(argv), exc)]

    out = proc.stdout or ""
    if proc.returncode != 0:
        # fwsetup's own stderr belongs in the failure block; on success its
        # informational stderr (e.g. "no review file written") must not reach
        # the stdout parsers below.
        out += (proc.stderr or "")
        return FAIL, [
            "`fwsetup check` failed (rc=%d):" % proc.returncode,
            "",
            "```",
            out.strip() or "(no output)",
            "```",
        ]

    summary = _summary_counts(out)
    violations = _violations(out)
    unknown_count = (summary.get("UNKNOWN_OPTION", 0)
                     + summary.get("UNKNOWN_VALUE", 0))
    freshly_written = not have_review and review.is_file()
    unknown_options = _review_entries(review) if freshly_written else []

    lines = _render(source, spec, summary, violations, unknown_options,
                    review, have_review, unknown_count, freshly_written)

    if violations:
        status = FAIL
    elif unknown_count:
        status = WARN
    else:
        status = INFO
    return status, lines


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
    for path in sorted(entries):
        entry = entries[path]
        if not isinstance(entry, dict):
            continue
        unknown = entry.get("unknown")
        out.append((path, entry.get("current"),
                    unknown if isinstance(unknown, list) else []))
    return out


def _render(source, spec, summary, violations, unknown_options,
            review: Path, have_review: bool, unknown_count: int,
            freshly_written: bool) -> List[str]:
    lines = [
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
        lines += ["", "### Policy violations", ""]
        for name, value, acceptable in violations:
            line = "- **%s**: `%s`" % (name, value)
            if acceptable:
                line += " (acceptable: %s)" % ", ".join(
                    "`%s`" % v for v in acceptable)
            lines.append(line)

    if unknown_options:
        lines += ["", "### Unknown options", ""]
        for path, current, unknown in unknown_options:
            value = current or "(no current value)"
            if unknown:
                lines.append("- **%s**: `%s` (values not covered: %s)"
                             % (path, value,
                                ", ".join("`%s`" % v for v in unknown)))
            else:
                lines.append("- **%s**: `%s`" % (path, value))

    if unknown_count:
        lines += ["", "### Review the unknown options", ""]
        if have_review:
            lines.append(
                "A review file already exists at `%s`; `fwsetup check` "
                "refuses to overwrite it.  Review it, merge it into the "
                "policy, then delete it and re-run `fwaudit report` so a "
                "fresh one is generated." % review)
        else:
            written = " (freshly written by this run)" if freshly_written else ""
            lines.append("The options to decide are listed in `%s`%s."
                         % (review, written))
        update = _update_commands(review, spec)
        lines += ["", "```"]
        lines += ["fwsetup policy review --review %s" % review] + update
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
