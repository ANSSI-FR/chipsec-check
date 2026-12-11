"""finish-custom-keys-switch — verify the shim/MOK are gone, install systemd-boot.

Second half of the MOK→custom-keys pivot, run *after* the reboot guided by
``prepare-custom-keys-switch``.  Nothing is touched until the machine is
proven to be where that step left it:

- the firmware is in **Setup Mode** (the global ``SetupMode`` run-time EFI
  variable reads 1), and
- the MOK store is down to the shim's built-in certificate
  (``mokutil -l --short`` lists nothing but ``fedoraca``).

Only then does it install systemd-boot where the shim stood:
``EFI/BOOT/BOOTX64.EFI`` is first backed up to ``BOOTX64.EFI.back`` — the
only remaining copy of the shim, so an existing ``.back`` **aborts** the
step rather than overwrite it — and ``EFI/systemd/systemd-bootx64.efi`` is
copied in its place, so the custom keys can be enrolled from systemd-boot's
menu.  The step then arms the *next* boot — a normal reboot (never
``--firmware-setup``) with the boot menu shown for one second
(``bootctl set-timeout-oneshot 1``) and the ``secure-boot-keys-auto``
entry forced for that single boot (``bootctl set-oneshot``), which
performs the key enrollment automatically.

Each validation archives its evidence (the ``mokutil -l --short`` output
goes to ``bios/mok-short.txt``).  Like its prepare counterpart this step is
a **reboot point** of the default audit: ``fwaudit run`` stops after it and
resumes with ``fwaudit next`` after the keys were enrolled.

``$FWAUDIT_ESP`` overrides the ESP mount point (``/efi``, as used by
``/efi/HpSetup.txt``); ``$FWAUDIT_EFIVARS`` the efivarfs tree (tests).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

from ..registry import register
from ..state import State

STEP = "finish-custom-keys-switch"

#: The ESP mount point the firmware loads from (also where HpSetup.txt lives).
DEFAULT_ESP = "/efi"
FWAUDIT_ESP = "FWAUDIT_ESP"

#: efivarfs source tree (same convention as collect-efivars; tests point it
#: at a fake mirror).
DEFAULT_EFIVARS = "/sys/firmware/efi/efivars"
FWAUDIT_EFIVARS = "FWAUDIT_EFIVARS"

#: The global ``SetupMode`` run-time variable, as an efivarfs filename.
SETUP_MODE_VARIABLE = "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c"

#: Loader files under the ESP.
BOOTX64 = "EFI/BOOT/BOOTX64.EFI"
SHIM_BACKUP = "EFI/BOOT/BOOTX64.EFI.back"
SYSTEMD_BOOT = "EFI/systemd/systemd-bootx64.efi"

#: The certificate the shim ships built-in; the only thing left in the MOK
#: store once the enrolled keys have been erased.
SHIM_CERT = "fedoraca"

#: The operator-facing sequence for the enrollment reboot.
GUIDE = """\
The firmware is in Setup Mode and the MOK store is down to the shim's
built-in certificate.  systemd-boot is installed and the next boot is
configured to run the secure-boot-keys-auto entry once
(bootctl set-oneshot, boot menu shown for one second), which enrolls the
custom UEFI keys automatically.  All you need to do is reboot:

  [1] reboot -- a NORMAL boot, not back into the firmware setup:
        systemctl reboot

  [2] once back in the OS, finish the switch with:
        fwaudit next
"""


def _setup_mode(efivars: Path) -> bool:
    """True when the firmware reports Setup Mode (variable present and set).

    efivarfs layout: 4-byte little-endian variable attributes, then the
    payload; the SetupMode payload is a single byte.
    """
    try:
        payload = (efivars / SETUP_MODE_VARIABLE).read_bytes()
    except OSError:
        return False
    return len(payload) > 4 and payload[4] != 0


def _fail(state: State, lines: Sequence[str]) -> int:
    """Print (and log) a step-failing explanation; return 1."""
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "".join("[fwaudit] %s: %s\n" % (STEP, ln)
                                   for ln in lines))
    return 1


@register(description="verify Setup Mode + cleared MOK, install systemd-boot; reboot to enroll",
          reboot_after=True)
def finish_custom_keys_switch(state: State) -> int:
    efivars = Path(os.environ.get(FWAUDIT_EFIVARS) or DEFAULT_EFIVARS)
    if not _setup_mode(efivars):
        return _fail(state, [
            "the firmware is not in Setup Mode (%s does not report it)." % efivars,
            "The MOK erasure and Setup Mode must be approved from the firmware",
            "first; reboot into the firmware setup (systemctl reboot --firmware-setup),",
            "accept the shim's MOK-erasure proposal (password: root) and boot back",
            "without enrolling any key, then re-run 'fwaudit next'.",
        ])

    # The MOK list after the erase: only the shim's built-in certificate may
    # remain (evidence is archived as bios/mok-short.txt either way).
    mok = state.bios_dir / "mok-short.txt"
    rc = state.run_cmd(STEP, ["mokutil", "-l", "--short"], to_file=mok)
    if rc != 0:
        return _fail(state, ["mokutil -l --short failed (rc=%d): cannot verify the "
                             "MOK store." % rc])
    lines = [ln for ln in mok.read_text(errors="replace").splitlines()
             if ln.strip()]
    foreign = [ln for ln in lines if SHIM_CERT not in ln]
    if not any(SHIM_CERT in ln for ln in lines):
        return _fail(state, [
            "the MOK store shows no %s certificate — did the erase go through?" % SHIM_CERT,
            "Reboot into the firmware setup (systemctl reboot --firmware-setup),",
            "accept the shim's MOK-erasure proposal (password: root), boot back",
            "without enrolling any key, then re-run 'fwaudit next'.",
        ])
    if foreign:
        return _fail(state, [
            "the MOK store still holds %d certificate(s) besides the shim's "
            "built-in %s:" % (len(foreign), SHIM_CERT),
        ] + ["    %s" % ln for ln in foreign] + [
            "Reboot into the firmware setup (systemctl reboot --firmware-setup),",
            "accept the shim's MOK-erasure proposal (password: root), boot back",
            "without enrolling any key, then re-run 'fwaudit next'.",
        ])

    # Install systemd-boot in the shim's place (the .back is the only copy).
    esp = Path(os.environ.get(FWAUDIT_ESP) or DEFAULT_ESP)
    shim = esp / BOOTX64
    backup = esp / SHIM_BACKUP
    systemd_boot = esp / SYSTEMD_BOOT
    if backup.exists():
        return _fail(state, [
            "%s already exists — it is the only copy of the shim left." % backup,
            "Nothing is overwritten.  Keep it somewhere safe (e.g. move it into",
            "the audit tree), then re-run 'fwaudit next':",
            "    mv %s %s" % (backup, state.bios_dir / "BOOTX64.EFI.back"),
        ])
    missing = [p for p in (shim, systemd_boot) if not p.is_file()]
    if missing:
        return _fail(state, [
            "expected loader file(s) missing under %s:" % esp,
        ] + ["    %s" % p for p in missing] + [
            "Is the ESP mounted at %s?" % esp,
        ])
    if state.run_cmd(STEP, ["cp", str(shim), str(backup)]) != 0:
        return _fail(state, ["cannot back up the shim to %s." % backup])
    if state.run_cmd(STEP, ["cp", str(systemd_boot), str(shim)]) != 0:
        return _fail(state, ["cannot install systemd-boot over %s (the shim "
                             "backup is at %s)." % (shim, backup)])

    state.note("[fwaudit] %s: shim backed up to %s; systemd-boot installed as %s"
               % (STEP, backup, shim))
    # Arm the enrollment boot: one-second menu, and systemd-boot's
    # secure-boot-keys-auto entry forces itself for the next boot only.
    for cmd in (["bootctl", "set-timeout-oneshot", "1"],
                ["bootctl", "set-oneshot", "secure-boot-keys-auto"]):
        rc = state.run_cmd(STEP, cmd)
        if rc != 0:
            state.note("[fwaudit] %s: %s failed (rc=%d); fix and re-run "
                       "'fwaudit next'." % (STEP, " ".join(cmd), rc))
            return rc
    for ln in GUIDE.splitlines():
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    return 0
