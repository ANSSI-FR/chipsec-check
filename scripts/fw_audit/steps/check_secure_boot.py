"""check-secure-boot — verify Secure Boot is enabled under the custom keys.

After the enrollment reboot guided by ``finish-custom-keys-switch``, the
firmware must be out of Setup Mode and enforcing Secure Boot with the
custom keys.  This step reads the two UEFI *global* state variables:

- ``SecureBoot`` — ``1`` while Secure Boot is enforcing;
- ``SetupMode``  — ``1`` while the platform still accepts key changes,
  i.e. the custom keys were **not** enrolled (yet).

Both are read from efivarfs (``$FWAUDIT_EFIVARS`` overrides, tests), and
their values land in the step log.  This is a pure verification step: it
writes **no** artifact to the audit tree — the key databases themselves
are archived by the surrounding ``collect-*`` steps.

Failure modes — each fails the step with copy-pastable instructions and
touches nothing:

- **firmware still in Setup Mode**: the enrollment at systemd-boot's menu
  was skipped or did not take; the operator is told to reboot into the
  menu and enroll the custom keys, then ``fwaudit next``;
- **Secure Boot reported disabled outside Setup Mode**: Secure Boot itself
  is turned off in the firmware; enable it from the firmware setup.

Part of the **default audit** chain, running first after
``finish-custom-keys-switch`` (and its enrollment reboot): only a machine
that demonstrably boots with Secure Boot enforced under the custom keys
proceeds to ``check-no-shim``, so the bootctl status that step records is
taken against a fully ready pivot.  ``collect-custom-keys`` (the sibling)
then archives the key databases this step confirms are live.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

from ..registry import register
from ..state import State

STEP = "check-secure-boot"

#: efivarfs source tree (same convention as finish-custom-keys-switch and
#: collect-efivars; tests point it at a fake mirror).
DEFAULT_EFIVARS = "/sys/firmware/efi/efivars"
FWAUDIT_EFIVARS = "FWAUDIT_EFIVARS"

#: EFI_GLOBAL_VARIABLE (8be4df61-…) houses both SecureBoot and SetupMode.
G_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
SECURE_BOOT = "SecureBoot-%s" % G_GLOBAL
SETUP_MODE = "SetupMode-%s" % G_GLOBAL

#: The operator-facing sequence when the keys were not enrolled.
ENROLL_GUIDE = """\
The firmware is still in Setup Mode: the custom keys were not enrolled at
systemd-boot's menu (or the enrollment did not stick).  Enroll them:

  [1] reboot -- a NORMAL boot, not back into the firmware setup:
        systemctl reboot

  [2] at systemd-boot's menu, enroll the custom UEFI keys, then continue:
        fwaudit next
"""


def _read(efivars: Path, name: str) -> bytes:
    """A variable's payload, stripped of the 4-byte attributes header."""
    try:
        return (efivars / name).read_bytes()[4:]
    except OSError:
        return b""


def _fail(state: State, lines: Sequence[str]) -> int:
    """Print (and log) a step-failing explanation; return 1."""
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "".join("[fwaudit] %s: %s\n" % (STEP, ln)
                                   for ln in lines))
    return 1


@register(description="verify Secure Boot is enabled (SecureBoot/SetupMode)")
def check_secure_boot(state: State) -> int:
    efivars = Path(os.environ.get(FWAUDIT_EFIVARS) or DEFAULT_EFIVARS)
    secure = _read(efivars, SECURE_BOOT)
    setup = _read(efivars, SETUP_MODE)

    state.append_log(STEP, "# SecureBoot=%r SetupMode=%r\n" % (secure, setup))

    if secure == b"\x01" and setup != b"\x01":
        state.note("[fwaudit] %s: Secure Boot is enabled (SecureBoot=%r, "
                   "SetupMode=%r)" % (STEP, secure, setup))
        return 0
    if setup == b"\x01":
        return _fail(state, ["Secure Boot is not enforced yet."]
                     + ENROLL_GUIDE.splitlines())
    return _fail(state, [
        "Secure Boot is reported disabled (SecureBoot=%r, SetupMode=%r): the "
        "firmware has Secure Boot turned off." % (secure, setup),
        "Reboot into the firmware setup (systemctl reboot --firmware-setup),",
        "enable Secure Boot, then boot back and re-run 'fwaudit next'.",
    ])
