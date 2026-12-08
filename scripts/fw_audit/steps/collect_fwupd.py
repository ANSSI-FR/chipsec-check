"""collect-fwupd — fwupd's view of the firmware into ``bios/``.

Runs the fwupd subcommands from dump_system — ``get-devices`` (installed
firmware devices), ``security`` (HSI score) and ``get-bios-settings``
(BIOS setup attributes) — each with its ``--json`` variant for
machine-readable analysis.
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ..versions import log_version

STEP = "collect-fwupd"


@register(description="dump fwupd devices / HSI / bios-settings")
def collect_fwupd(state: State) -> int:
    log_version(state, "fwupdmgr")
    bios = state.bios_dir
    rc = state.run_cmd(STEP, ["fwupdmgr", "get-devices"],
                       to_file=bios / "fwupd-devices.txt")
    rc |= state.run_cmd(STEP, ["fwupdmgr", "get-devices", "--json"],
                        to_file=bios / "fwupd-devices.json")
    rc |= state.run_cmd(STEP, ["fwupdmgr", "security"],
                        to_file=bios / "fwupd-hsi.txt")
    rc |= state.run_cmd(STEP, ["fwupdmgr", "security", "--json"],
                        to_file=bios / "fwupd-hsi.json")
    rc |= state.run_cmd(STEP, ["fwupdmgr", "get-bios-settings"],
                        to_file=bios / "firmware-attributes.txt")
    rc |= state.run_cmd(STEP, ["fwupdmgr", "get-bios-settings", "--json"],
                        to_file=bios / "firmware-attributes.json")
    return rc
