"""dump-firmware — dump the SPI flash firmware image(s)

Copies the raw flash the current firmware lives in. The CPU family — recorded
at init in ``cpu.vendor`` (see ``fw_audit/cpu.py``) — picks the path, because
Intel and AMD expose their flash differently:

``Intel``::

    chipsec_util -v spi dump <bios>/spibios_chipsec_v<ver>.bin

``AMD``::

    chipsec_util mem read 0xFF000000   0xFFFFFF   <bios>/spibios_16MB_v<ver>.bin
    chipsec_util mem read 0xFD00000000 0x3FFFFFF  <bios>/spibios_64MB_v<ver>.bin

The two ``mem read`` regions are the physical-memory windows where AMD
maps the SPI flash: the top of the 4 GB space (16 MB) and the 40-bit
MMIO hole (64 MB).

These are *binary* dumps: the tool writes the file itself, so the commands
run without ``to_file`` (that would clobber the image with the tool's text
output).  A dump command that exits non-zero — or returns 0 without
producing a non-empty file — fails the step, like any missed collection
artifact in fwaudit.  An unknown CPU vendor fails with a message rather
than guessing a path.

``$FWAUDIT_CPUINFO`` (see ``fw_audit/cpu.py``) selects the family in tests.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

from ..cpu import read_cpu_vendor
from ..dmi import slug
from ..registry import register
from ..state import AuditError, State
from ..versions import log_version

STEP = "dump-firmware"


def firmware_dumps(vendor: str, biosver: str,
                   dest: Path) -> List[Tuple[List[str], Path]]:
    """The dump commands (+ expected output path) for a CPU ``vendor``.
    """
    if vendor == "Intel":
        path = dest / ("spibios_chipsec_v%s.bin" % biosver)
        return [(["chipsec_util", "-v", "spi", "dump", str(path)], path)]
    if vendor == "AMD":
        plan = []
        for name, addr, size in (
            ("16MB", "0xFF000000", "0xFFFFFF"),
            ("64MB", "0xFD00000000", "0x3FFFFFF"),
        ):
            path = dest / ("spibios_%s_v%s.bin" % (name, biosver))
            plan.append((["chipsec_util", "mem", "read", addr, size,
                          str(path)], path))
        return plan
    raise ValueError("no dump path for unknown CPU vendor %r" % vendor)


@register(description="dump the SPI flash firmware image")
def dump_firmware(state: State) -> int:
    cpu = read_cpu_vendor()
    vendor = cpu["vendor"]
    if vendor not in ("Intel", "AMD"):
        raise AuditError(
            "cannot choose a firmware dump path: unknown CPU vendor %r "
            "(dump-firmware supports Intel 'spi dump' and AMD 'mem read')"
            % cpu["vendor_id"])
    log_version(state, "chipsec_util", "-h")

    biosver = slug(state.get_dmi().bios_version)
    rc = 0
    produced = []
    for argv, path in firmware_dumps(vendor, biosver, state.bios_dir):
        code = state.run_cmd(STEP, argv)
        if code:
            state.note("[fwaudit] %s: %s failed (rc=%d)"
                       % (STEP, argv[0], code))
            rc |= code
        if path.is_file() and path.stat().st_size > 0:
            produced.append((path.name, path.stat().st_size))
        elif code == 0:
            # the command "succeeded" but no dump exists -> a failed artifact
            state.note("[fwaudit] %s: %s produced no dump; treating as failure"
                       % (STEP, argv[0]))
            rc |= 1
        else:
            state.note("[fwaudit] %s: %s: no %s after rc=%d"
                       % (STEP, argv[0], path.name, code))
    for name, size in produced:
        state.append_log(STEP, "# dumped %s (%d bytes)\n" % (name, size))
    return rc
