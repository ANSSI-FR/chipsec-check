"""collect-system-logs-before — snapshot the system state at audit start.

Runs right after ``init``: capture the kernel ring buffer and the current
boot's journal (``logs/dmesg-before.txt``, ``logs/journal-before.txt``), and
record the audit-start timestamp in ``state/system-logs.json`` — the
``collect-system-logs-after`` step reads it to bound the journal window that
covers every reboot of the audit.
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ._system_logs import collect_boot_snapshot, record_start


@register(description="capture dmesg + current-boot journal (audit start)")
def collect_system_logs_before(state: State) -> int:
    rc = collect_boot_snapshot(state, "collect-system-logs-before", "before")
    if rc == 0:
        record_start(state)  # read by collect-system-logs-after
    return rc
