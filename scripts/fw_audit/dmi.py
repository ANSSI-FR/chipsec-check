"""Machine identity from the kernel DMI tree, and filesystem-safe slugs.

The identity is read from ``/sys/class/dmi/id/*`` (``sys_vendor``,
``product_name``, ``product_version``, ``bios_version``, ``product_uuid``) —
the kernel's decode of the SMBIOS tables, i.e. the same values
``dmidecode --string`` reports for the matching fields.  ``system-uuid``
(``product_uuid``) is the unit disambiguator: two machines of the same model
land in the same directory but are told apart by their firmware UUID.  There
is deliberately **no fallback**: if the sysfs tree is absent or a required
field is missing, ``read_dmi`` raises.

The host directory is derived from ``sys_vendor``/``product_name``/
``product_version`` — mirroring the historical ``dump_system``/``dump_bios``
scripts, which use the **system version**, not the bios version.  Mind the
mapping: ``product_version`` (DMI type 1 "Version"), not ``product_family``
(a distinct field, often empty or coarser, occasionally identical-looking).
``bios_version`` and ``system_uuid`` are recorded in the manifest but are not
part of the path.

The audit *data* that ``collect-dmi`` stores is still produced by dmidecode
(``--dump-bin`` and the full text dump): only the identity is read from
``/sys/class/dmi/id``, root-only ``product_uuid`` included — so fwaudit still
needs root.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

#: Override for the DMI sysfs tree (tests); ``read_dmi(sysfs_root=...)``
#: wins over this env var, which wins over the default path.
FWAUDIT_DMI_SYSFS = "FWAUDIT_DMI_SYSFS"
DEFAULT_SYSFS = "/sys/class/dmi/id"

#: sysfs filename for each identity field (kernel DMI tree).
DMI_FIELDS = {
    "manufacturer": "sys_vendor",
    "product_name": "product_name",
    "system_version": "product_version",
    "bios_version": "bios_version",
    "system_uuid": "product_uuid",
}

#: Fields that must be present for the machine identity to be usable.
REQUIRED_FIELDS = ("manufacturer", "product_name", "system_uuid")


class DmiError(Exception):
    """The DMI identity is missing, unreadable, or unusable."""


def slug(value: str) -> str:
    """Make a firmware string usable as a single path component.

    Matches the historical behavior of dump_system/dump_bios (``tr " " _``):
    runs of whitespace become one ``_``.  Path separators and backslashes are
    folded to ``_`` as well so the result always stays a safe single component.
    """
    value = (value or "").strip()
    value = re.sub(r"[\s/\\]+", "_", value)
    return value.strip("_")


@dataclass(frozen=True)
class DmiInfo:
    manufacturer: str
    product_name: str
    system_version: str
    bios_version: str
    system_uuid: str

    @property
    def vendor_dir(self) -> str:
        """First path segment, e.g. ``LENOVO``."""
        return slug(self.manufacturer)

    @property
    def model_dir(self) -> str:
        """Second path segment, e.g. ``20UGS45F00_ThinkPad_X13_Gen_1``.

        ``<product-name>_<system-version>`` exactly as in dump_system/dump_bios.
        """
        name = slug(self.product_name)
        version = slug(self.system_version)
        return "%s_%s" % (name, version) if version else name

    def to_dict(self) -> dict:
        return asdict(self)


def read_dmi(sysfs_root: Optional[str] = None) -> DmiInfo:
    """Read the identity fields from the kernel DMI tree.

    ``sysfs_root`` overrides the ``$FWAUDIT_DMI_SYSFS`` env var and the
    default ``/sys/class/dmi/id`` (used by tests).  ``system_uuid`` is
    normalized to lowercase so manifest comparisons are robust to firmware
    case changes.  Raises ``DmiError`` without any fallback when required
    fields are missing or unreadable.
    """
    root = Path(sysfs_root or os.environ.get(FWAUDIT_DMI_SYSFS) or DEFAULT_SYSFS)
    if not root.is_dir():
        raise DmiError(
            "DMI sysfs tree %s not available; is this an x86/EFI system "
            "with CONFIG_DMIID?" % root
        )
    values = {}
    for field, filename in DMI_FIELDS.items():
        values[field] = _read(root / filename)
    values["system_uuid"] = values["system_uuid"].lower()
    missing = [f for f in REQUIRED_FIELDS if not values[f]]
    if missing:
        raise DmiError(
            "DMI identity missing required field(s) %s from %s"
            % (", ".join(sorted(missing)), root)
        )
    return DmiInfo(**values)


def _read(path: Path) -> str:
    try:
        return path.read_text().strip()
    except FileNotFoundError:
        return ""  # optional fields may simply be absent
    except PermissionError as exc:
        raise DmiError(
            "%s: permission denied; product_uuid is root-only (mode 0400), "
            "run fwaudit as root" % path
        ) from exc
