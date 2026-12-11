"""prepare-custom-keys-switch — request the shim to erase the MOK keys.

The pivot from the shim's MOK-based keys to custom UEFI keys starts by
emptying the MOK store — and only the running shim can do that: ``mokutil
--reset --root-pw`` queues a MOK-reset request that the shim's MokManager
honours at the *next* boot, before the OS starts.  (``--root-pw`` hashes
root's password from ``/etc/shadow``, which is the password MokManager asks
for when confirming the erasure — there is no interactive prompt to answer
here.)

This step makes the request and arms the next boot (firmware setup +
one-second boot menu), then prints the operator-facing sequence for the
reboot that follows.  Once back in the OS — with the MOK list reduced to
the shim's built-in certificate — ``finish-custom-keys-switch`` verifies
Setup Mode and the empty MOK, installs systemd-boot in the shim's place,
and guides the enrollment of the custom keys.

The step mutates the boot configuration and interrupts the audit with a
reboot, so it is a **reboot point** of the default audit — a plain
``fwaudit run`` stops after it and resumes with ``fwaudit next`` after the
firmware steps.  ``rollback-custom-keys-switch`` (manual) undoes the queued
reset before the reboot, if needed.
"""

from __future__ import annotations

from ..registry import register
from ..state import State

STEP = "prepare-custom-keys-switch"

#: The operator-facing sequence for the reboot (first command copy-pastable).
GUIDE = """\
Only the shim can erase the MOK list; the reset you just queued with
mokutil --reset --root-pw is picked up at the next boot, before the OS
starts.  The next boot is already configured — the firmware setup request
(bootctl reboot-to-firmware) with the boot menu shown for one second
(bootctl set-timeout-oneshot 1) — so rebooting is all you need to do:

  [1] reboot:
        systemctl reboot

  [2] when the shim's MokManager proposes erasing the enrolled MOK keys,
      accept it, entering the password:
        root

  [3] boot back into the OS WITHOUT enrolling any key: the MOK list is now
      down to the shim's built-in certificate.  Continue the switch with:
        fwaudit next
"""


@register(description="queue the shim's MOK erasure (mokutil --reset) and reboot",
          reboot_after=True)
def prepare_custom_keys_switch(state: State) -> int:
    rc = state.run_cmd(STEP, ["mokutil", "--reset", "--root-pw"])
    if rc != 0:
        state.note("[fwaudit] %s: mokutil --reset failed (rc=%d); the shim "
                   "will not erase the MOK list. Fix and re-run 'fwaudit "
                   "next'." % (STEP, rc))
        return rc
    # Arm the next boot so the operator only has to reboot: enter the
    # firmware setup (MokManager proposes the MOK erasure) with the boot
    # menu shown for one second.
    for cmd in (["bootctl", "set-timeout-oneshot", "1"],
                ["bootctl", "reboot-to-firmware", "true"]):
        rc = state.run_cmd(STEP, cmd)
        if rc != 0:
            state.note("[fwaudit] %s: %s failed (rc=%d); fix and re-run "
                       "'fwaudit next'." % (STEP, " ".join(cmd), rc))
            return rc
    for ln in GUIDE.splitlines():
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    return 0
