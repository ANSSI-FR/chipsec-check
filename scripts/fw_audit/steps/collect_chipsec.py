"""collect-chipsec — run the CHIPSEC platform hardening tests into ``bios/``.

Runs ``chipsec_main`` (the CHIPSEC platform security assessment), as
dump_system did, capturing the human-readable console transcript into
``bios/chipsec.txt`` and the structured per-module results into
``bios/chipsec.json`` (``-j``).  The tool's version snapshot lands in
``logs/versions/chipsec_main.txt``.

Flags differ from dump_system on purpose: the historical per-version
markdown report (``chipsec_v…``) is replaced by the ``.json`` results +
``.txt`` transcript, and the transcript name follows the other collected
files (``*.txt``).  chipsec runs as root and loads its own kernel module,
exactly as in dump_system.

**chipsec's exit code is data, not a step failure.**  chipsec almost
always exits non-zero: the code is a bitfield (bit 3 FAIL, bit 4 ERROR,
bit 5 EXCEPTION, …), and "Platform is not supported" (AMD, or a not-yet-
supported recent Intel) shows up as a flood of NotApplicable/Error even
though the *collection* succeeded.  So the step returns 0 whenever the
artifacts were produced, appending chipsec's code to the step log for the
future analysis.  Only a missing ``chipsec_main`` binary fails the step
(rc 127) — that is a mkosi image packaging bug.
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ..versions import log_version

STEP = "collect-chipsec"

#: chipsec has no ``--version``; ``-h`` prints the banner with the version.
VERSION_PARAM = "-h"


@register(description="run the CHIPSEC platform security tests (bios/chipsec.txt/.json)")
def collect_chipsec(state: State) -> int:
    log_version(state, "chipsec_main", VERSION_PARAM)
    bios = state.bios_dir
    rc = state.run_cmd(STEP, ["chipsec_main", "-v",
                              "-j", str(bios / "chipsec.json")],
                       to_file=bios / "chipsec.txt")
    state.append_log(STEP,
                     "# chipsec_main exited %d; the exit code is result data,"
                     " analysed by a later step (bios/chipsec.txt/.json)\n"
                     % rc)
    return 0 if rc != 127 else 127
