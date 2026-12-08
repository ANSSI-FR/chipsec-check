"""collect-dmi — dump the dmidecode tables.

Follow-up to the ``init`` step (which creates the tree): store the raw
dmidecode data as ``hardware/dmidecode.{bin,txt}`` (``dmidecode --dump-bin``
and the full text dump).
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ..versions import log_version


@register(description="dump the raw dmidecode tables")
def collect_dmi(state: State) -> int:
    log_version(state, "dmidecode")
    rc = state.run_cmd(
        "collect-dmi",
        ["dmidecode", "--dump-bin",
         str(state.hardware_dir / "dmidecode.bin")],
    )
    rc |= state.run_cmd("collect-dmi", ["dmidecode"],
                        to_file=state.hardware_dir / "dmidecode.txt")
    return rc
