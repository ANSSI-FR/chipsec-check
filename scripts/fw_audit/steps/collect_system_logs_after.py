"""collect-system-logs-after — snapshot the system state at audit end.

The last step of an audit: capture the kernel ring buffer and the current
boot's journal again (``logs/dmesg-after.txt``, ``logs/journal-after.txt``),
then dump the whole audit window — every boot since the ``-before`` step
(``journalctl --since``, ``logs/journal-audit.txt``) — plus the
``journalctl --list-boots`` index (``logs/journal-boots.txt``).

The window needs journald persistent storage (the default for disk
installs); with a volatile journal the dmesg/journal before+after snapshots
still bracket the audit even though the intermediate boots are lost.
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ._system_logs import audit_start, collect_boot_snapshot


@register(description="capture dmesg + journal, incl. every boot of the audit")
def collect_system_logs_after(state: State) -> int:
    rc = collect_boot_snapshot(state, "collect-system-logs-after", "after")
    rc |= state.run_cmd("collect-system-logs-after", ["journalctl", "--list-boots"],
                        to_file=state.logs_dir / "journal-boots.txt")
    since = audit_start(state)
    if since is not None:
        rc |= state.run_cmd("collect-system-logs-after",
                            ["journalctl", "--since", since],
                            to_file=state.logs_dir / "journal-audit.txt")
    return rc
