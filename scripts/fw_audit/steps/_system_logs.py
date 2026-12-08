"""Shared logic for the collect-system-logs-before / -after steps.

Both steps snapshot the kernel ring buffer (``dmesg``) and the systemd
journal of the *current* boot (``journalctl -b 0``) into ``logs/``, before
and after the audit pokes at the firmware.  Between the two steps an audit
may span any number of reboots (persistent journal), so ``-after`` also dumps
the whole journal since the audit started (``journalctl --since``, bounded by
the timestamp ``-before`` recorded in ``state/system-logs.json``): every boot
of the window ends up in ``logs/journal-audit.txt``.  With a volatile journal
the before/after snapshots still bracket the audit even though the
intermediate boots are lost.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

from ..state import State
from ..versions import log_version

#: state file recording when the audit started (local job of -before).
MARKER = "system-logs.json"


def collect_boot_snapshot(state: State, step: str, phase: str) -> int:
    """Dump ``dmesg`` and the current boot's journal for ``phase``.

    Collected files: ``logs/dmesg-<phase>.txt`` and ``logs/journal-<phase>.txt``
    (``phase`` is ``"before"`` or ``"after"``).  Returns the combined exit code.
    """
    if phase == "before":
        log_version(state, "dmesg")
        log_version(state, "journalctl")
    rc = state.run_cmd(step, ["dmesg"],
                       to_file=state.logs_dir / ("dmesg-%s.txt" % phase))
    rc |= state.run_cmd(step, ["journalctl", "-b", "0"],
                        to_file=state.logs_dir / ("journal-%s.txt" % phase))
    return rc


def record_start(state: State) -> None:
    """Record the audit start so ``collect-system-logs-after`` can bound the
    journal window covering every reboot of the audit."""
    marker = {"before": _now()}
    path = state.state_dir / MARKER
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(marker, indent=2) + "\n")


def audit_start(state: State) -> Optional[str]:
    """The recorded start timestamp, or ``None`` when unknown (no -before)."""
    try:
        data = json.loads((state.state_dir / MARKER).read_text())
    except (OSError, ValueError):
        return None
    return data.get("before") or None


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
