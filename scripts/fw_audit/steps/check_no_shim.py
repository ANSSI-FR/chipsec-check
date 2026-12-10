"""check-no-shim — verify the machine boots without the shim; record bootctl.

The final proof of the MOK→custom-keys pivot: after the custom keys were
enrolled from systemd-boot's menu, the machine must keep booting with the
shim gone.  Only the shim populates the MOK store, so ``mokutil -l`` is
expected to list nothing — any listed certificate means a shim booted
again (a stale ``BOOTX64.EFI``, the ESP fallback, …), and the step then
**fails** showing the offending listing.

`bootctl status` is recorded unconditionally (``bios/bootctl.txt``): it is
the authoritative boot-manager record — which loader was used, the
systemd-boot version and path, the Secure Boot status — and stays useful
evidence even when the MOK check fails.  A bootctl that produces no
artifact (tool missing) fails the step; a nonzero exit that still produced
the record is noted, not fatal.

Like the pivot steps it verifies, this step is part of the **default
audit** chain: it runs after ``finish-custom-keys-switch``, its enrollment
reboot, and ``check-secure-boot`` — so by the time bootctl status is
recorded the pivot is fully ready (Secure Boot enforcing, keys enrolled)
— and it fails on any shim-booted machine.

``collect-custom-keys`` (its sibling) archives the newly enrolled key
databases under ``bios/custom_keys/`` for the factory-vs-custom diff.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Tuple

from ..registry import register
from ..state import State
from ..versions import log_version

STEP = "check-no-shim"


def _mokutil_list(state: State) -> Tuple[int, str]:
    """``mokutil -l``: (exit code, captured output).

    The transcript is always in the step log (``run_cmd``); the captured
    file is just for the emptiness check and diagnostics inside this step.
    """
    fd, name = tempfile.mkstemp(prefix="fwaudit-mok-list-", text=True)
    os.close(fd)
    try:
        rc = state.run_cmd(STEP, ["mokutil", "-l"], to_file=Path(name))
        text = Path(name).read_text(errors="replace")
        return rc, text
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass


def _fail(state: State, lines) -> int:
    """Print (and log) a step-failing explanation; return 1."""
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "".join("[fwaudit] %s: %s\n" % (STEP, ln)
                                   for ln in lines))
    return 1


@register(description="verify the machine boots without the shim; record bootctl")
def check_no_shim(state: State) -> int:
    log_version(state, "mokutil")
    log_version(state, "bootctl")

    # bootctl status first: the boot-manager record is the most useful bit of
    # evidence if the pivot turns out not to have taken.
    record = state.bios_dir / "bootctl.txt"
    code = state.run_cmd(STEP, ["bootctl", "status"], to_file=record)
    if not record.exists():
        return _fail(state, [
            "bootctl did not produce %s (rc=%d): is systemd-boot installed on "
            "this machine?" % (record, code),
        ])
    header = "# bootctl status\n"
    record.write_text(header + record.read_text(errors="replace"))
    if code:
        state.note("[fwaudit] %s: bootctl status exited %d (status still "
                   "recorded in %s)" % (STEP, code, record))

    # The shim is the only component that can populate the MOK store: an
    # empty `mokutil -l` means no shim was involved in this boot.
    rc, listing = _mokutil_list(state)
    if rc != 0:
        return _fail(state, ["mokutil -l failed (rc=%d); cannot verify the "
                             "boot path." % rc])
    if listing.strip():
        lines = listing.strip().splitlines()
        return _fail(state, [
            "the MOK list is not empty — a shim booted again (%d line(s)):" %
            len(lines),
        ] + ["    %s" % ln[:120] for ln in lines[:8]] + [
            "The shim survived the switch (stale BOOTX64.EFI, the ESP load "
            "falling back to it, …).  Check %s and re-enroll (or re-run "
            "'fwaudit run finish-custom-keys-switch')." % record,
        ])

    state.note("[fwaudit] %s: booting without the shim: the MOK list is "
               "empty (recorded %s)" % (STEP, record))
    return 0
