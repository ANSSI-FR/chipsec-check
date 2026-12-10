"""collect-fwts — the Firmware Test Suite (fwts) results into ``bios/``.

Runs fwts exactly as dump_system did (gated there behind FAST_MODE):

    fwts --batch --utils -f -r "${bios}/fwts.txt"

the non-interactive batch tests plus the utilities (dumps of ACPI tables,
CMOS, the E820 memory map, firmware ROM data, …).  fwts appends a ``.log``
to the ``-r`` target when it does not end in a recognised suffix, so the
results land in ``bios/fwts.txt.log`` (or ``bios/fwts.txt`` if the option
syntax changes) — the ``-r`` argument names the base either way.

**Manual, opt-in step.**  fwts runs 150+ batch tests and is slow (it was
behind ``FAST_MODE`` in dump_system), so it is not part of the default
chain: the operator runs it explicitly with ``fwaudit run collect-fwts``
(no ``--force`` needed), and it sits *just before the custom-keys pivot* —
the last pre-pivot fingerprint, taken while the machine still runs the
factory Secure Boot keys.

Like chipsec, fwts's exit code is **data, not a step failure**: it exits
non-zero whenever any test failed or warned — which is a finding, recorded
in ``bios/fwts.txt.log`` for the firmware analysis.  The step returns 0 as
long as fwts produced its results file; only a missing ``fwts`` binary
fails the step (rc 127).
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ..versions import log_version

STEP = "collect-fwts"

#: The -r results target; fwts appends ``.log`` unless the name already
#: carries a recognised suffix (dump_system used exactly this value).
RESULTS = "fwts.txt"


@register(description="run the Firmware Test Suite (bios/fwts.txt.log)",
          manual=True)
def collect_fwts(state: State) -> int:
    log_version(state, "fwts")
    bios = state.bios_dir
    rc = state.run_cmd(STEP, ["fwts", "--batch", "--utils", "-f",
                              "-r", str(bios / RESULTS)])
    # fwts writes the results next to the -r target, appending .log except
    # when the name already carries a recognised suffix: accept either
    results = bios / (RESULTS + ".log")
    if not results.is_file():
        results = bios / RESULTS
    if rc == 127 and not results.is_file():
        return 127                              # binary missing (packaging bug)
    if not results.is_file():
        state.append_log(STEP,
                         "# fwts ran (exit %d) but wrote no %s / %s\n"
                         % (rc, bios / RESULTS, results.name))
        state.note("[fwaudit] %s: FAILED: fwts wrote no results file "
                   "(exit %d)" % (STEP, rc))
        return 1
    state.append_log(STEP,
                     "# fwts exit %d — per-test failures are recorded in"
                     " %s, not a collection failure\n"
                     % (rc, results.name))
    state.note("[fwaudit] %s: %s (fwts exit %d)"
               % (STEP, results.name, rc))
    return 0
