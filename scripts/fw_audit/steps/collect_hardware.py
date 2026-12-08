"""collect-hardware — reference snapshot of the OS-visible hardware.

Runs the device/CPU enumeration commands from dump_system (lshw, lsusb,
lspci, lspci -vvvnn, lscpu) into ``hardware/``.  These are *reference* dumps
for human/analysis use, not test inputs; where the tools expose one, a
machine-readable variant is stored next to the text dump (``lshw -json``,
``lscpu -J``, ``lspci -vmm``, ``lsusb -tv``).  The ``-vvvnn`` register dump
gets its own ``lspci-verbose.txt`` so the short ``lspci.txt`` listing stays
readable (dump_system concatenated the two).
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ..versions import log_version

STEP = "collect-hardware"


@register(description="dump the hardware reference (lshw/lspci/lsusb/lscpu)")
def collect_hardware(state: State) -> int:
    for binary in ("lshw", "lsusb", "lspci", "lscpu"):
        # lshw only understands single-dash -version; --version prints help.
        param = "-version" if binary == "lshw" else "--version"
        log_version(state, binary, param)
    hw = state.hardware_dir
    rc = state.run_cmd(STEP, ["lshw"], to_file=hw / "lshw.txt")
    rc |= state.run_cmd(STEP, ["lshw", "-json"], to_file=hw / "lshw.json")
    rc |= state.run_cmd(STEP, ["lsusb"], to_file=hw / "lsusb.txt")
    rc |= state.run_cmd(STEP, ["lsusb", "-tv"], to_file=hw / "lsusb-tv.txt")
    rc |= state.run_cmd(STEP, ["lspci"], to_file=hw / "lspci.txt")
    rc |= state.run_cmd(STEP, ["lspci", "-vvvnn"], to_file=hw / "lspci-verbose.txt")
    rc |= state.run_cmd(STEP, ["lspci", "-vmm"], to_file=hw / "lspci-vmm.txt")
    rc |= state.run_cmd(STEP, ["lscpu"], to_file=hw / "lscpu.txt")
    rc |= state.run_cmd(STEP, ["lscpu", "-J"], to_file=hw / "lscpu.json")
    return rc
