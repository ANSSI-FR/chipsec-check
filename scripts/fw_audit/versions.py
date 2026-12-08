"""Version snapshots of the collection tools (``logs/versions/<binary>.txt``).

Every fwaudit step records which build of each external tool it ran, so the
provenance of any collected file is on hand without re-running the tool:
``log_version`` probes ``binary --version`` (or another flag) and stores the
output under ``logs/versions/<binary>.txt``.

Best-effort by design: a version probe that fails (flag not supported on an
unusual build, missing binary) only skips that snapshot — the step's own
collection commands are what hard-fail on a missing tool.
"""

from __future__ import annotations

import subprocess

from .state import State


def log_version(state: State, binary: str, param: str = "--version") -> int:
    """Run ``binary param`` and store its output in ``logs/versions/<binary>.txt``.

    The file keeps the command line for context.  Returns the command's exit
    code (127 when the binary is missing); steps call it for its side effect
    and ignore the return value.
    """
    path = state.logs_dir / "versions" / ("%s.txt" % binary)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run([binary, param], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              errors="replace")
    except FileNotFoundError:
        path.write_text("$ %s %s\ncommand not found\n" % (binary, param))
        return 127
    path.write_text("$ %s %s\n%s\n" % (binary, param, proc.stdout.rstrip("\n")))
    return proc.returncode
