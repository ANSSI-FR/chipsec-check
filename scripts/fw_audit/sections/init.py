"""init — report header: the analyzed machine's identity.

First report section (``first=True``, like the audit's init step): presents
the machine the audit ran on, straight from ``state/manifest.json`` (the
DMI fields, CPU family, and the audit's created/updated stamps), so the
report is self-contained even when read out of tree.
"""

from __future__ import annotations

from typing import Tuple

from ..report import INFO, Report, SectionBody, add_references, register


def _field(dmi: dict, name: str, default: str = "unknown") -> str:
    value = (dmi.get(name) or "").strip()
    return value or default


@register(description="machine identity and audit context", title="Audited machine",
          first=True)
def init(report: Report) -> Tuple[str, SectionBody]:
    dmi = report.manifest.get("dmi") or {}
    cpu = report.manifest.get("cpu") or {}
    cpu_label = cpu.get("vendor") or cpu.get("vendor_id") or "unknown"
    lines = [
        "**%s %s**" % (_field(dmi, "manufacturer"),
                       _field(dmi, "product_name")),
        "",
        "| identity | value |",
        "|---|---|",
        "| System version | %s |" % _field(dmi, "system_version"),
        "| BIOS version | %s |" % _field(dmi, "bios_version"),
        "| System UUID | %s |" % _field(dmi, "system_uuid"),
        "| CPU | %s |" % cpu_label,
        "| Audit created | %s |" % (report.manifest.get("created") or "?"),
        "| Audit updated | %s |" % (report.manifest.get("updated") or "?"),
        "| fwaudit (audit run) | %s |"
        % (report.manifest.get("fwaudit") or "?"),
        "| Audit directory | `%s` |" % report.host_dir,
    ]
    add_references(lines, report, ("state", "manifest.json"),
                   ("logs", "steps", "init.log"))
    return INFO, lines
