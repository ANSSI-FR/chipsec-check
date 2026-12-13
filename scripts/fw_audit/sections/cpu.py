"""cpu — virtualization, IOMMU and CPU mitigations.

Three checks over the collected hardware dumps:

- **Virtualization** — the ``Virtualization`` line of ``hardware/lscpu.json``
  (else ``.txt``), e.g. ``AMD-V`` or ``VT-x``.  fwupd HSI does not report
  virtualization in this version, so the CPU feature line is the source; a
  bare-metal CPU lists its type, and absence means the check cannot be made
  (WARN) rather than claiming support.
- **IOMMU** — the ``org.fwupd.hsi.Iommu`` attribute of the fwupd HSI dump
  (``bios/fwupd-hsi.json``, else the ``.txt``) must read ``enabled``.  As
  information, the devices from ``hardware/lspci-vmm.txt`` (``lspci -vmm``,
  the machine-readable per-device properties) are shown grouped by their
  ``IOMMUGroup:`` property, devices without one grouped as ``*no group*``.
- **CPU mitigations** — the ``Vulnerability *`` rows of the same lscpu dump
  (the kernel's report from ``/sys/devices/system/cpu/vulnerabilities/``,
  identical to the ``vulnerabilities`` section of ``/proc/cpuinfo``).  Each
  must be ``Not affected`` or a real ``Mitigation``; a ``Vulnerable``,
  ``Unknown`` or ``Mitigation not supported`` status is flagged.

Status: SUCCESS when everything passes; WARN when an input (the HSI dump,
lscpu, lspci-vmm) is missing so a check cannot be made; FAIL when
IOMMU is disabled or any vulnerability lacks a mitigation.
"""

from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

#: ANSI SGR sequences fwupd sprinkles over its text output.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

#: The fwupd HSI attribute id for IOMMU (must read ``enabled``).
_HSI_IOMMU = "org.fwupd.hsi.Iommu"


@register(title="CPU",
          description="virtualization, IOMMU and CPU mitigations")
def cpu(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    _virtualization(report, lines, statuses)
    _iommu(report, lines, statuses)
    _mitigations(report, lines, statuses)

    if FAIL in statuses:
        status = FAIL
    elif WARN in statuses:
        status = WARN
    else:
        status = SUCCESS
    return status, lines


# -- virtualization -----------------------------------------------------------

def _virtualization(report: Report, lines: List[str],
                    statuses: List[str]) -> None:
    lines.append("### Virtualization")
    lines.append("")
    value = _lscpu_field(report, "Virtualization")
    if value is None:
        lines.append("no `Virtualization` entry in `hardware/lscpu.json`/"
                     "`.txt` (fwupd HSI does not report virtualization in "
                     "this version); CPU virtualization support cannot be "
                     "checked.")
        lines.append("")
        add_references(lines, report, ("hardware", "lscpu.json"),
                       ("hardware", "lscpu.txt"),
                       ("logs", "steps", "collect-hardware.log"))
        statuses.append(WARN)
        return
    lines.append("CPU virtualization (`hardware/lscpu.*`): **%s** — "
                 "hardware virtualization is available." % value)
    lines.append("")
    add_references(lines, report, ("hardware", "lscpu.json"),
                   ("hardware", "lscpu.txt"),
                   ("logs", "steps", "collect-hardware.log"))


def _lscpu_field(report: Report, field: str) -> Optional[str]:
    """The value of one lscpu ``field`` from the JSON or text dump."""
    raw = report.read("hardware", "lscpu.json")
    if raw is not None:
        try:
            obj = json.loads(raw)
        except ValueError:
            pass
        else:
            sections = obj.get("lscpu") if isinstance(obj, dict) else None
            if isinstance(sections, list):
                for sec in sections:
                    if isinstance(sec, dict) and \
                            (sec.get("field") or "").rstrip(":") == field:
                        value = sec.get("data")
                        if isinstance(value, str) and value.strip():
                            return value.strip()
    raw = report.read("hardware", "lscpu.txt")
    if raw is not None:
        for line in raw.splitlines():
            name, _, value = line.partition(":")
            if name.strip() == field:
                value = value.strip()
                if value:
                    return value
    return None


# -- IOMMU ---------------------------------------------------------------------

def _iommu(report: Report, lines: List[str], statuses: List[str]) -> None:
    lines.append("### IOMMU")
    lines.append("")
    ok, label = _iommu_result(report)
    if ok is None:
        lines.append("no `bios/fwupd-hsi.json` nor `.txt` (the "
                     "`collect-fwupd` step): the IOMMU state cannot be "
                     "checked.")
        statuses.append(WARN)
    elif ok:
        lines.append("%s — IOMMU is **enabled**." % label)
    else:
        lines.append("%s — expected `enabled`; IOMMU is **disabled**."
                     % label)
        statuses.append(FAIL)
    lines.append("")
    _iommu_groups(report, lines, statuses)
    lines.append("")
    add_references(lines, report, ("bios", "fwupd-hsi.json"),
                   ("bios", "fwupd-hsi.txt"), ("hardware", "lspci-vmm.txt"),
                   ("logs", "steps", "collect-fwupd.log"),
                   ("logs", "steps", "collect-hardware.log"))


def _iommu_result(report: Report) -> Tuple[Optional[bool], str]:
    """``(passes?, source label)`` for the HSI IOMMU result."""
    raw = report.read("bios", "fwupd-hsi.json")
    if raw is not None:
        try:
            obj = json.loads(raw)
        except ValueError:
            pass
        else:
            attrs = obj.get("SecurityAttributes") if isinstance(obj, dict) else None
            if isinstance(attrs, list):
                for attr in attrs:
                    if isinstance(attr, dict) and \
                            attr.get("AppstreamId") == _HSI_IOMMU:
                        value = (attr.get("HsiResult") or "").strip().lower()
                        return (value == "enabled",
                                "`IOMMU` (%s): `%s`"
                                % (_HSI_IOMMU, value or "(no value)"))
    raw = report.read("bios", "fwupd-hsi.txt")
    if raw is not None:
        for line in raw.splitlines():
            if "IOMMU:" not in line:
                continue
            _, _, value = line.partition(":")
            value = _ANSI_RE.sub("", value).strip()
            return (value.lower() == "enabled",
                    "`IOMMU` (fwupd-hsi.txt): `%s`" % value)
    return None, "no HSI IOMMU result"


def _iommu_groups(report: Report, lines: List[str],
                  statuses: List[str]) -> None:
    """The devices of ``lspci -vmm`` grouped by their ``IOMMUGroup`` value.

    ``lspci -vmm`` prints one device as a block of ``Key: value`` lines,
    blocks separated by a blank line.  Devices without an ``IOMMUGroup:``
    property (e.g. the root complex and the IOMMU itself) go under
    ``*no group*``, listed last.
    """
    raw = report.read("hardware", "lspci-vmm.txt")
    if raw is None:
        lines.append("no `hardware/lspci-vmm.txt` (the `collect-hardware` "
                     "step's `lspci -vmm`): the IOMMU grouping cannot be "
                     "shown.")
        statuses.append(WARN)
        return

    devices = (_parse_vmm_block(block) for block in raw.split("\n\n"))
    properties = [props for props in devices if "Slot" in props]

    by_group: Dict[str, List[str]] = {}
    for props in properties:
        cls = props.get("Class", "").strip()
        rest = " ".join(p for p in (props.get("Vendor", "").strip(),
                                    props.get("Device", "").strip()) if p)
        tail = ("%s: %s" % (cls, rest)).strip(": ")
        desc = "`%s` %s" % (props["Slot"], tail) if tail \
            else "`%s`" % props["Slot"]
        group = props.get("IOMMUGroup") or "*no group*"
        by_group.setdefault(group, []).append(desc)

    def group_number(name: str) -> int:
        try:
            return int(name)
        except ValueError:
            return -1

    ordered = [item for item in sorted(by_group.items(),
                                       key=lambda i: group_number(i[0]))
               if item[0] != "*no group*"]
    no_group = by_group.pop("*no group*", None)
    if no_group is not None:
        ordered.append(("*no group*", no_group))

    lines.append("Devices by kernel IOMMU group (`hardware/lspci-vmm.txt`):")
    lines.append("")
    lines.append("| IOMMU group | devices |")
    lines.append("|---|---|")
    for group, devices_in_group in ordered:
        lines.append("| %s | %s |"
                     % (group, "<br>".join(devices_in_group)))


def _parse_vmm_block(block: str) -> Dict[str, str]:
    """One ``lspci -vmm`` device block as ``{property: value}``."""
    props: Dict[str, str] = {}
    for line in block.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            props[key.strip()] = value.strip()
    return props


# -- mitigations ---------------------------------------------------------------

def _mitigations(report: Report, lines: List[str],
                 statuses: List[str]) -> None:
    lines.append("### CPU mitigations")
    lines.append("")
    entries = _vulnerabilities(report)
    if not entries:
        lines.append("no `Vulnerability *` rows in `hardware/lscpu.json`/"
                     "`.txt` (the kernel's vulnerability report); CPU "
                     "mitigations cannot be checked.")
        lines.append("")
        add_references(lines, report, ("hardware", "lscpu.json"),
                       ("hardware", "lscpu.txt"),
                       ("logs", "steps", "collect-hardware.log"))
        statuses.append(WARN)
        return
    lines.append("| vulnerability | status |")
    lines.append("|---|---|")
    for name, status in entries:
        lines.append("| %s | %s |"
                     % (name, status.replace("|", "\\|")))
    lines.append("")
    missing = [(name, status) for name, status in entries
               if _unmitigated(status)]
    if missing:
        lines.append("**%d vulnerability%s not mitigated:**"
                     % (len(missing), "" if len(missing) == 1 else "ies"))
        lines.append("")
        for name, status in missing:
            lines.append("- **%s**: `%s`" % (name, status))
        statuses.append(FAIL)
    else:
        lines.append("All known vulnerabilities are mitigated.")
    lines.append("")
    add_references(lines, report, ("hardware", "lscpu.json"),
                   ("hardware", "lscpu.txt"),
                   ("logs", "steps", "collect-hardware.log"))


def _vulnerabilities(report: Report) -> List[Tuple[str, str]]:
    """``(name, status)`` for every kernel vulnerability lscpu reports."""
    raw = report.read("hardware", "lscpu.json")
    if raw is not None:
        try:
            obj = json.loads(raw)
        except ValueError:
            pass
        else:
            sections = obj.get("lscpu") if isinstance(obj, dict) else None
            if isinstance(sections, list):
                out: List[Tuple[str, str]] = []
                for sec in sections:
                    if not isinstance(sec, dict):
                        continue
                    field = sec.get("field") or ""
                    if field.startswith("Vulnerability "):
                        out.append((field[len("Vulnerability "):].rstrip(":"),
                                    (sec.get("data") or "").strip()))
                return out
    raw = report.read("hardware", "lscpu.txt")
    if raw is not None:
        out = []
        for line in raw.splitlines():
            name, _, value = line.partition(":")
            name = name.strip()
            if name.startswith("Vulnerability"):
                out.append((name[len("Vulnerability"):].strip(),
                            value.strip()))
        return out
    return []


def _unmitigated(status: str) -> bool:
    """True when a status is *not* a working mitigation.

    ``Not affected`` and ``Mitigation; …`` are fine.  ``Mitigation not
    supported``, ``Vulnerable`` and ``Unknown`` mean the mitigation is
    missing, so they are flagged.
    """
    value = status.strip().lower()
    if value == "not affected":
        return False
    if value.startswith("mitigation") and "not supported" not in value:
        return False
    return True
