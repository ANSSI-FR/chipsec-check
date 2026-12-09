"""Direct access to UEFI variables through efivarfs (/sys/firmware/efi/efivars).

Shared plumbing for scripts that inspect or modify UEFI variables on a live,
EFI-booted system (e.g. ``dbx-fill`` and any future Secure Boot key / db tool).
"""

import os
import struct
import subprocess
import sys
from pathlib import Path

EFIVARS = Path('/sys/firmware/efi/efivars')
G_GLOBAL = '8be4df61-93ca-11d2-aa0d-00e098032b8c'  # EFI_GLOBAL_VARIABLE
G_SB = 'd719b2cb-3d3a-4596-a3bc-dad00e67656f'      # EFI_IMAGE_SECURITY_DATABASE_GUID

# Default attributes for authenticated variables: NV | BS | RT |
# TIME_BASED_AUTHENTICATED_WRITE_ACCESS. EFI_VARIABLE_APPEND_WRITE (0x40) is
# OR-ed in on demand.
ATTR = 0x27
APPEND = 0x40


def variable(name: str, guid: str) -> Path:
    """Path of a variable's efivarfs file (`/sys/.../efivars/<name>-<guid>`)."""
    return EFIVARS / f'{name}-{guid}'


def require_live_system() -> None:
    """Exit(1) unless run as root on an EFI-booted system with efivarfs mounted."""
    if os.geteuid():
        sys.exit('root required')
    if not EFIVARS.is_dir():
        sys.exit('not EFI-booted / efivarfs unavailable')


def setup_mode() -> bool:
    """True when the firmware runs in Secure Boot setup mode."""
    return read_var(variable('SetupMode', G_GLOBAL)) == b'\x01'


def read_var(path: Path) -> bytes:
    """Read a variable's value, stripped of its 4-byte attributes header.

    A missing variable reads as empty, matching efivarfs/firmware semantics
    (a not-yet-set dbx, for instance).
    """
    try:
        return path.read_bytes()[4:]
    except FileNotFoundError:
        return b''


def write_var(path: Path, data: bytes, *, append: bool = False, attrs: int = ATTR) -> None:
    """Write ``data`` -- a ready-to-store variable payload, e.g. an
    ``EFI_VARIABLE_AUTHENTICATION_2`` blob -- to efivarfs.

    efivarfs rejects short writes, so the whole buffer must be written with a
    single ``write()`` syscall; the immutable lock is lifted first if present.
    A write whose payload is empty (just the attributes header) *deletes* the
    variable -- how an originally-absent variable is restored -- so the
    trailing re-lock is skipped when the path no longer exists.
    """
    if path.exists():
        subprocess.run(['chattr', '-i', str(path)], check=True)
    buf = struct.pack('<I', attrs | (APPEND if append else 0)) + data
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        if os.write(fd, buf) != len(buf):
            raise OSError('short write')
    finally:
        os.close(fd)
        if path.exists():
            subprocess.run(['chattr', '+i', str(path)], check=True)
