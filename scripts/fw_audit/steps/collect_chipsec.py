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

**Unsupported platforms are warned about here.**  The transcript
(``bios/chipsec.txt``) is parsed for chipsec's
``Platform is not supported (Unknown Platform: …)`` error: when it is
present, the step prints a warning — the module results on such a machine
are untrustworthy, which the operator should know before reading them —
but still returns 0 (the *collection* succeeded; the interpretation is
still for the analysis layer to weigh).
"""

from __future__ import annotations

from pathlib import Path

from ..registry import register
from ..state import State
from ..versions import log_version

STEP = "collect-chipsec"

#: chipsec has no ``--version``; ``-h`` prints the banner with the version.
VERSION_PARAM = "-h"

#: Substring chipsec prints when it cannot match the platform (unknown CPU
#: vendor/device/cpuid): module results on such systems are not to be
#: trusted, so the step surfaces it as a warning.
PLATFORM_UNSUPPORTED = "Platform is not supported"


def _warn_unsupported(state: State, transcript: Path) -> None:
    """Warn (note + step log) when chipsec flags the platform unsupported.

    Parses the saved transcript for chipsec's
    ``Platform is not supported (…Unknown Platform…)`` error.  Best-effort:
    an unreadable transcript is common when the binary was missing (127) and
    is silently ignored here.
    """
    try:
        text = transcript.read_text(errors="replace")
    except OSError:
        return
    for line in text.splitlines():
        if PLATFORM_UNSUPPORTED in line:
            state.note("[fwaudit] %s: WARNING: %s"
                       % (STEP, line.strip()))
            state.append_log(STEP, "# platform unsupported: %s\n"
                             % line.strip())


@register(description="run the CHIPSEC platform security tests (bios/chipsec.txt/.json)")
def collect_chipsec(state: State) -> int:
    log_version(state, "chipsec_main", VERSION_PARAM)
    bios = state.bios_dir
    rc = state.run_cmd(STEP, ["chipsec_main", "-v",
                              "-j", str(bios / "chipsec.json")],
                       to_file=bios / "chipsec.txt")
    _warn_unsupported(state, bios / "chipsec.txt")
    state.append_log(STEP,
                     "# chipsec_main exited %d; the exit code is result data,"
                     " analysed by a later step (bios/chipsec.txt/.json)\n"
                     % rc)
    return 0 if rc != 127 else 127
