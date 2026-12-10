"""Shared plumbing for the factory-keys collect/restore pair.

The Secure Boot databases this pair snapshots and restores, in **restore
order** (bottom-up): ``dbx``, ``db``, ``KEK``, ``PK``.  Each write is signed
by the key sitting above it in the hierarchy — on this audit all four are
signed by the pivot-enrolled custom pair, which serves as both the KEK and
the PK (so the KEK restore is PK-signed and the PK restore is self-signed).

``collect-factory-keys`` dumps their raw payloads to
``bios/factory_keys/<key>.esl`` (alongside the mokutil ``*.txt`` dumps of
``_secure_boot_keys``); ``restore-factory-keys`` replaces them after the
custom-keys pivot, signed with the same pair the dbx benchmark uses.

``$FWAUDIT_EFIVARS`` overrides the efivarfs tree (tests).  A missing
variable reads as empty, so an unset database records an empty file — and
restoring an empty value over an equally-missing variable is skipped,
mirroring the dbx-fill empty/empty fix.
"""

from __future__ import annotations

import os
from pathlib import Path

from uefi_vars import efivarfs

DEFAULT_EFIVARS = "/sys/firmware/efi/efivars"
FWAUDIT_EFIVARS = "FWAUDIT_EFIVARS"

#: ``(file stem, UEFI variable name, vendor GUID)``; the file stem is the
#: lowercase variable name, restoring order is bottom-up (dbx, db, KEK, PK).
KEYS = (
    ("dbx", "dbx", efivarfs.G_SB),      # EFI_IMAGE_SECURITY_DATABASE_GUID
    ("db", "db", efivarfs.G_SB),
    ("kek", "KEK", efivarfs.G_GLOBAL),  # EFI_GLOBAL_VARIABLE_GUID
    ("pk", "PK", efivarfs.G_GLOBAL),
)


def efivars() -> Path:
    """The efivarfs root (``$FWAUDIT_EFIVARS``, else the real mount)."""
    return Path(os.environ.get(FWAUDIT_EFIVARS) or DEFAULT_EFIVARS)


def var_path(name: str, guid: str) -> Path:
    """Path of ``name`` inside the efivarfs root (efivarfs filesystem naming)."""
    return efivars() / ("%s-%s" % (name, guid))
