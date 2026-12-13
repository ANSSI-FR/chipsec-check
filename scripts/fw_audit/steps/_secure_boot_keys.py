"""Shared logic for the secure-boot-keys collection steps.

Dumps the UEFI Secure Boot key databases the machine currently boots with
into a destination directory: one ``mokutil -l --<key>`` listing per key
(pk/kek/db/dbx/mok/mokx) plus the ``mokutil -l -a --short`` summary, which
cross-references each key with its human-readable certificate name.

``collect-factory-keys`` saves them under ``bios/factory_keys/``;
``collect-custom-keys`` re-runs the identical collection *after* enrolling
custom keys, saving to ``bios/custom_keys/`` so the factory-vs-custom
comparison is mechanical.  The factory step additionally snapshots the
raw database payloads (``bios/factory_keys/*.esl``) for the
``restore-factory-keys`` step; the shared mokutil dump is what diffing
needs.  Keeping the per-key dump here (not in the step
modules) is what lets both share it, mirroring ``_system_logs.py`` for the
before/after log snapshots.

mokutil replaces kernel-variable enumeration: `efi-readvar` only listed
variables the kernel happens to expose (silent when a database is unset —
and `command not found` in the image's toolset), missing the shim MokList
store entirely.  `mokutil` reads the UEFI variables (PK/KEK/db/dbx) *and*
the EFI MOK store (MOK/MOKX) in one tool, so the picture is complete even
on Mok-booted machines.
"""

from __future__ import annotations

from pathlib import Path

from ..state import State
from ..versions import log_version

#: The Secure Boot key databases, as mokutil spells them (file = <key>.txt).
KEYS = ("pk", "kek", "db", "dbx", "mok", "mokx")


def collect_keys(state: State, step: str, dest_dir: Path) -> int:
    """Dump every key list plus the summary into ``dest_dir``.

    Collected files: ``<dest_dir>/{pk,kek,db,dbx,mok,mokx}.txt`` from
    ``mokutil -l --<KEY>`` and ``<dest_dir>/summary.txt`` from
    ``mokutil -l -a --short``.  Returns the combined exit code.
    """
    log_version(state, "mokutil")
    rc = 0
    for key in KEYS:
        rc |= state.run_cmd(step, ["mokutil", "-l", "--" + key],
                            to_file=dest_dir / (key + ".txt"))
    rc |= state.run_cmd(step, ["mokutil", "-l", "-a", "--short"],
                        to_file=dest_dir / "summary.txt")
    return rc
