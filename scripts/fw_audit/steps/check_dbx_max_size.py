"""check-dbx-max-size — how big a dbx update can this firmware take?

Benchmarks the dbx (Secure Boot revocation list) write path by cycling
dbx-fill ``apply <N>`` → ``verify`` → ``restore`` for N in (3, 7, 15, 31,
63, 127) KiB of dummy SHA-256 entries, and records one outcome line per N
in ``bios/dbx-fill.txt``:

    <N> <success|fail apply|fail verify>

``dbx-fill apply <N>`` appends the dummies and also prints a best-effort
verification (SUCCESS/FAILURE), but its *exit code* only reflects the
**write**: it is non-zero when the authenticated write itself failed
(missing/invalid KEK, a ``sign-efi-sig-list`` failure, an efivarfs write
error) — never when the dummies do not match.  Whether the firmware kept
the appended entries is the separate ``dbx-fill verify``'s job (exit 0/1),
and that is what decides ``fail verify``.  An apply/verify failure is
**recorded, not fatal**: the point of the file is to find the largest N this
firmware accepts, so the iteration still ends in a ``restore``.  A **failed
restore is a step failure**: the dbx is left in a state that can no longer be
trusted and the loop cannot continue — the result file stops at the last clean
N and the step exits with the restore's exit code.  After a rejected apply the
firmware dbx is untouched, so ``restore`` is a no-op (it only writes when the
dbx differs from the recorded original): an empty signed dbx write aimed at a
*missing* variable returns EFI_DEVICE_ERROR/EIO on OVMF.

The step sleeps one second after each ``restore`` before the next ``apply``:
two authenticated writes landing on the same efivarfs timestamp tick carry
identical timestamps and the second is rejected as a replay.  (Tests zero
the wait via ``$FWAUDIT_DBX_SETTLE``.)

dbx-fill signs the writes with the KEK pair ``/efi/mkosi.key``/``.crt``
(exported as ``$KEY``/``$CRT`` for the step's subprocesses; override for
tests/odd setups with ``$FWAUDIT_DBX_KEY``/``$FWAUDIT_DBX_CRT``).  These
are the custom keys the custom-keys pivot enrolled, which is why this step
sits **after** the pivot in the chain.  In firmware Setup Mode the writes
are unsigned and no keys are consulted.
"""

from __future__ import annotations

import os
import time

from ..registry import register
from ..state import State

STEP = "check-dbx-max-size"

#: The benchmarked sizes, in KiB of dummy ESL payload: one below each
#: power of two (3, 7, 15, 31, 63, 127).  The ESL signature-list header
#: counts against each N, so a round number would be an unrealistic upper
#: bound on the payload.
SIZES = (3, 7, 15, 31, 63, 127)

#: Settle time (s) between a ``restore`` and the following ``apply``, so two
#: authenticated writes never share an efivarfs timestamp tick (equal
#: timestamps are rejected as a replay).  Tests set $FWAUDIT_DBX_SETTLE=0.
FWAUDIT_DBX_SETTLE = "FWAUDIT_DBX_SETTLE"

#: The signing key pair the audit boots with (KEK; PK pair also valid).
DEFAULT_KEY = "/efi/mkosi.key"
DEFAULT_CRT = "/efi/mkosi.crt"
FWAUDIT_DBX_KEY = "FWAUDIT_DBX_KEY"
FWAUDIT_DBX_CRT = "FWAUDIT_DBX_CRT"


def _restore_env(name: str, old) -> None:
    if old is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = old


@register(description="benchmark the dbx update path (dbx-fill apply/verify/restore)")
def check_dbx_max_size(state: State) -> int:
    result = state.bios_dir / "dbx-fill.txt"
    result.write_text("")   # fresh per run; one line is appended per N

    old_key, old_crt = os.environ.get("KEY"), os.environ.get("CRT")
    os.environ["KEY"] = os.environ.get(FWAUDIT_DBX_KEY) or DEFAULT_KEY
    os.environ["CRT"] = os.environ.get(FWAUDIT_DBX_CRT) or DEFAULT_CRT
    try:
        for n in SIZES:
            status = "success"
            if state.run_cmd(STEP, ["dbx-fill", "apply", str(n)]) != 0:
                status = "fail apply"
            elif state.run_cmd(STEP, ["dbx-fill", "verify"]) != 0:
                status = "fail verify"
            state.note("[fwaudit] %s: dbx N=%d KiB: %s" % (STEP, n, status))
            rc = state.run_cmd(STEP, ["dbx-fill", "restore"])
            if rc != 0:
                state.note("[fwaudit] %s: dbx restore FAILED (rc=%d) after "
                           "N=%d — the dbx is left modified, so the benchmark "
                           "stops here; fix and re-run 'fwaudit next'"
                           % (STEP, rc, n))
                return rc
            # settle: a fast restore→apply pair would sign two writes with
            # the same timestamp, which the firmware rejects as a replay
            time.sleep(float(os.environ.get(FWAUDIT_DBX_SETTLE, "1")))
            # a line only ever records a fully clean cycle (restore included)
            with result.open("a") as fh:
                fh.write("%d %s\n" % (n, status))
    finally:
        _restore_env("KEY", old_key)
        _restore_env("CRT", old_crt)
    return 0
