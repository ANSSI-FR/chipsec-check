"""restore-shim — put the original shim back as ``EFI/BOOT/BOOTX64.EFI``.

The pivot moved the shim aside (``EFI/BOOT/BOOTX64.EFI.back``) and
installed systemd-boot as ``BOOTX64.EFI`` so the custom keys could be
enrolled from its menu.  Once that (and the post-switch checks) is done,
this step restores the original boot path: the ``.back`` must exist — it
is the only copy of the shim — and is moved back over the systemd-boot
binary, so the machine boots exactly as it did before the switch.

Part of the default audit chain (after ``check-dbx-max-size``, before
``restore-factory-keys``): the benchmark needs the custom keys, but the
shim can go back any time after the pivot's systemd-boot install — and it
must be back *before* the keys are restored, so the machine keeps a
bootable path throughout.  A missing
``.back`` **fails** the step — there is nothing to restore (did
``finish-custom-keys-switch`` run?).

``$FWAUDIT_ESP`` overrides the ESP mount point (tests).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

from ..registry import register
from ..state import State

STEP = "restore-shim"

#: The ESP mount point (same convention as finish-custom-keys-switch).
DEFAULT_ESP = "/efi"
FWAUDIT_ESP = "FWAUDIT_ESP"

#: Loader files under the ESP.
BOOTX64 = "EFI/BOOT/BOOTX64.EFI"
SHIM_BACKUP = "EFI/BOOT/BOOTX64.EFI.back"


def _fail(state: State, lines: Sequence[str]) -> int:
    """Print (and log) a step-failing explanation; return 1."""
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "".join("[fwaudit] %s: %s\n" % (STEP, ln)
                                   for ln in lines))
    return 1


@register(description="restore the shim from BOOTX64.EFI.back (undo the switch)")
def restore_shim(state: State) -> int:
    esp = Path(os.environ.get(FWAUDIT_ESP) or DEFAULT_ESP)
    backup = esp / SHIM_BACKUP
    target = esp / BOOTX64
    if not backup.is_file():
        return _fail(state, [
            "no shim backup at %s — nothing to restore." % backup,
            "The switch never got as far as installing systemd-boot (did",
            "'prepare-custom-keys-switch' + 'finish-custom-keys-switch' run and",
            "create the backup?), or the shim was already restored.",
        ])
    if state.run_cmd(STEP, ["mv", str(backup), str(target)]) != 0:
        return _fail(state, ["cannot move %s back over %s." % (backup, target)])
    state.note("[fwaudit] %s: shim restored: %s -> %s" % (STEP, backup, target))
    return 0
