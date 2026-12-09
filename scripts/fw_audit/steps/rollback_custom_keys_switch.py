"""rollback-custom-keys-switch — cancel a pending MOK reset without rebooting.

The counter-step to ``prepare-custom-keys-switch``: as long as the machine
has **not** rebooted, the MOK erasure that step queued
(``mokutil --reset --root-pw``) exists only as a *pending request* — the
``MokAuth-605dab50-e046-4300-abb6-3dd810dd8b23`` EFI variable mokutil wrote
(the authorization for the next MokManager session).  This step verifies
that pending state and revokes it (``mokutil --revoke-import``), so the MOK
list is left untouched and no MokManager session happens at the next boot.

If the variable is already absent there is nothing pending — a silent no-op
(exit 0), which also makes the step a convenient "confirm the switch is not
armed" check.

Manual step: it is only meaningful between prepare and its reboot, so a
plain ``fwaudit run`` never runs it — invoke it explicitly with
``fwaudit run rollback-custom-keys-switch``.

``$FWAUDIT_EFIVARS`` overrides the efivarfs tree (tests).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

from ..registry import register
from ..state import State

STEP = "rollback-custom-keys-switch"

#: efivarfs source (same convention as collect-efivars; tests).
DEFAULT_EFIVARS = "/sys/firmware/efi/efivars"
FWAUDIT_EFIVARS = "FWAUDIT_EFIVARS"

#: The variable mokutil writes when a password-protected MOK change
#: (import, reset, …) is pending: its presence is "a switch is armed".
MOKAUTH = "MokAuth-605dab50-e046-4300-abb6-3dd810dd8b23"


def _fail(state: State, lines: Sequence[str]) -> int:
    """Print (and log) a step-failing explanation; return 1."""
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "".join("[fwaudit] %s: %s\n" % (STEP, ln)
                                   for ln in lines))
    return 1


@register(description="cancel a pending MOK reset (mokutil --revoke-import)",
          manual=True)
def rollback_custom_keys_switch(state: State) -> int:
    efivars = Path(os.environ.get(FWAUDIT_EFIVARS) or DEFAULT_EFIVARS)
    mokauth = efivars / MOKAUTH
    if not mokauth.exists():
        state.note("[fwaudit] %s: no pending MOK reset (%s absent) — nothing "
                   "to revoke" % (STEP, mokauth))
        return 0
    rc = state.run_cmd(STEP, ["mokutil", "--revoke-import"])
    if rc != 0:
        _fail(state, ["mokutil --revoke-import failed (rc=%d): the pending "
                      "MOK reset was not revoked." % rc])
        return rc
    if mokauth.exists():
        return _fail(state, [
            "%s is still present after the revoke — the pending MOK reset "
            "survives." % mokauth,
            "Only a successful revoke removes it (efivarfs variables cannot "
            "be deleted by hand); re-run 'fwaudit run "
            "rollback-custom-keys-switch' once mokutil --revoke-import "
            "succeeds.",
        ])
    state.note("[fwaudit] %s: pending MOK reset revoked (%s removed)"
               % (STEP, mokauth))
    return 0
