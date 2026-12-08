"""collect-efivars — raw mirror of the runtime EFI variables into ``bios/efivars``.

Copies every runtime UEFI variable from the ``efivarfs`` pseudo-filesystem
(``/sys/firmware/efi/efivars``) into ``bios/efivars/``, preserving the
``<Name>-<GUID>`` file names and the raw byte layout of each file: the
4-byte little-endian EFI variable attributes followed by the variable
payload (what ``cp -r`` intends, but intact).

``cp`` must not be used for this: efivarfs files are not seekable —
``lseek`` returns ``ESPIPE`` ("Illegal seek") — and GNU ``cp`` insists on
lseek()ing the source to size the copy, then writes an *empty* file for
every variable where that fails (PK, KEK, db, dbx, MokListRT, …) instead
of streaming.  Reading each file sequentially (``shutil.copyfile``, the
same pattern as the TPM event log copy in ``collect_tpm``) avoids lseek
altogether and lands the full bytes.

The copy is deliberately byte-verbatim for forensics; interpreting the
variables (the secure-boot halves, etc.) belongs to dedicated steps —
mokutil/fwupd already parse the PK/KEK/db/dbx/Mok* side.

``$FWAUDIT_EFIVARS`` overrides the efivarfs path (tests).  A missing
efivarfs (not UEFI-booted, or the filesystem not mounted) **fails** the
step rather than silently producing nothing; so do unreadable entries.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from ..registry import register
from ..state import AuditError, State

STEP = "collect-efivars"

#: Runtime UEFI variables pseudo-filesystem (read-only input).
DEFAULT_EFIVARS = "/sys/firmware/efi/efivars"
FWAUDIT_EFIVARS = "FWAUDIT_EFIVARS"


@register(description="mirror the runtime EFI variables (efivarfs) into bios/efivars")
def collect_efivars(state: State) -> int:
    src = Path(os.environ.get(FWAUDIT_EFIVARS) or DEFAULT_EFIVARS)
    if not src.is_dir():
        raise AuditError("%s is not an efivarfs mount; is this machine "
                         "UEFI-booted with efivarfs enabled?" % src)
    dest = state.bios_dir / "efivars"
    dest.mkdir(parents=True, exist_ok=True)

    copied = failed = 0
    for entry in sorted(src.iterdir()):
        if not entry.is_file():
            continue
        try:
            shutil.copyfile(entry, dest / entry.name)
            copied += 1
        except OSError as exc:
            failed += 1
            state.append_log(STEP, "# %s: %s\n" % (entry.name, exc))
    state.append_log(STEP, "# copied %d variable(s) from %s\n" % (copied, src))
    if failed:
        state.note("[fwaudit] %s: %d of %d variable(s) could not be read"
                   % (STEP, failed, copied + failed))
        return 1
    return 0
