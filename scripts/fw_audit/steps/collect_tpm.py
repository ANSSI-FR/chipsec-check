"""collect-tpm — TPM firmware event log and PCR state.

The raw binary boot event log the firmware measured at boot
(``/sys/kernel/security/tpm0/binary_bios_measurements``) is copied to
``bios/tpm_eventlog.bin``, parsed for humans (``tpm2_eventlog``) into
``bios/tpm_eventlog.txt``, and the current PCR values (``tpm2_pcrread``)
recorded in ``bios/tpm_pcr.txt``.

The historical dump_system also stored ``tpm2_getcap``-dumped TPM
properties in ``tpm2.txt``; that static capability listing was never acted
upon and is deliberately *not* collected here — the TPM identity and
firmware version are already structured in ``bios/fwupd-devices.json``.

``$FWAUDIT_TPM_EVENTLOG`` overrides the kernel event-log path (tests; the
default is root-only, like the rest of fwaudit).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from ..registry import register
from ..state import AuditError, State
from ..versions import log_version

STEP = "collect-tpm"

#: Kernel event log securityfs exposes; root-only on a TPM system.
DEFAULT_EVENTLOG = "/sys/kernel/security/tpm0/binary_bios_measurements"
ENV_EVENTLOG = "FWAUDIT_TPM_EVENTLOG"


@register(description="collect the TPM event log and current PCR values")
def collect_tpm(state: State) -> int:
    log_version(state, "tpm2_eventlog")
    log_version(state, "tpm2_pcrread")
    bios = state.bios_dir
    eventlog = Path(os.environ.get(ENV_EVENTLOG) or DEFAULT_EVENTLOG)
    if not eventlog.is_file():
        raise AuditError(
            "TPM event log %s not available; is this a TPM system?"
            % eventlog)
    binlog = bios / "tpm_eventlog.bin"
    shutil.copyfile(eventlog, binlog)
    state.append_log(STEP, "# raw event log copied from %s\n" % eventlog)
    rc = state.run_cmd(STEP, ["tpm2_eventlog", "--eventlog-version=2",
                              str(binlog)],
                       to_file=bios / "tpm_eventlog.txt")
    rc |= state.run_cmd(STEP, ["tpm2_pcrread"], to_file=bios / "tpm_pcr.txt")
    return rc
