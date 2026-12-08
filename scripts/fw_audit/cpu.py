"""CPU family from /proc/cpuinfo (AMD or Intel), for the chipsec steps.

``/proc/cpuinfo`` reports ``vendor_id: GenuineIntel`` or
``vendor_id: AuthenticAMD`` on the first processor block; chipsec needs the
family to select the right platform code, so the init step records it in
``state/manifest.json`` (``cpu.vendor``) alongside the DMI identity.
Unknown vendor IDs are recorded verbatim with ``vendor`` left null rather
than guessed.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

#: Override for the cpuinfo file (tests); ``read_cpu_vendor(cpuinfo=...)``
#: wins over this env var, which wins over the default path.
FWAUDIT_CPUINFO = "FWAUDIT_CPUINFO"
DEFAULT_CPUINFO = "/proc/cpuinfo"

#: ``vendor_id`` -> normalized family name.
VENDOR_IDS = {
    "GenuineIntel": "Intel",
    "AuthenticAMD": "AMD",
}


class CpuError(Exception):
    """cpuinfo is missing, unreadable, or has no vendor_id."""


def read_cpu_vendor(cpuinfo: Optional[str] = None) -> dict:
    """Return ``{"vendor_id": …, "vendor": …}`` for the first processor.

    ``vendor`` is the normalized family ("Intel" / "AMD", or null for an
    unknown/other vendor id, which is preserved verbatim in ``vendor_id``).
    Raises ``CpuError`` when the file is unreadable or has no vendor_id.
    """
    path = Path(cpuinfo or os.environ.get(FWAUDIT_CPUINFO) or DEFAULT_CPUINFO)
    try:
        text = path.read_text(errors="replace")
    except OSError as exc:
        raise CpuError("%s: %s" % (path, exc))
    for line in text.splitlines():
        if line.lower().startswith("vendor_id"):
            vendor_id = line.partition(":")[2].strip()
            return {"vendor_id": vendor_id, "vendor": VENDOR_IDS.get(vendor_id)}
    raise CpuError("no \"vendor_id\" line in %s" % path)
