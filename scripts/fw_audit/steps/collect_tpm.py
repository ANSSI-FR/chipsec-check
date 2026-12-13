"""collect-tpm — the TPM measurement chain: IMA log, systemd logs, identity.

The step archives the kernel IMA (Integrity Measurement Architecture)
runtime evidence and systemd's view of the TPM under ``bios/``:

- ``bios/ima_eventlog.bin`` / ``bios/ima_eventlog.txt`` — verbatim copies of
  ``/sys/kernel/security/ima/binary_runtime_measurements`` and its
  ``ascii_runtime_measurements`` twin (root-only on a TPM system),
- ``bios/tpm2-measure.log`` — verbatim copy of systemd's per-boot
  measurements (``/run/log/systemd/tpm2-measure.log``; tmpfs, so it covers
  the current boot only),
- ``bios/recompute_ima.txt`` — ``evmctl ima_measurement`` *replaying* the
  IMA event log into the PCRs (this is the successor of the removed
  ``recompute-pcr`` step: the event-log replay vs. the live TPM),
- ``bios/systemd-pcrlock.{txt,json}`` — ``systemd-pcrlock log --full``, the
  replay of the TPM2 boot event log into the current PCR state (systemd's
  own ``tpm2_eventlog`` equivalent), plus
- ``bios/tpm2-unified-cel-log.json`` — ``systemd-pcrlock cel --json=pretty``,
  the TPM2 CEL (concrete event log) as structured JSON,
- ``bios/tpm-identity.{txt,json}`` — ``systemd-analyze identify-tpm2``
  (family, revision, manufacturer, firmware version, …).

The ``.json`` captures keep stdout only (``split_stderr``): the tools print
diagnostics on stderr — ``systemd-pcrlock``'s unmatched-record lines, for
instance — which would corrupt a structured file; those lines land in
``logs/steps/collect-tpm.log`` and never in the JSON.  The text transcripts
keep both streams, as before — ``evmctl``'s replay verdict is itself
stderr.

The *source* files are required: a missing log means no IMA/systemd
measurement went on, which is itself a hardware/system finding, so the step
fails on it (like the old ``$sysfs`` TPM event log check).  The collection
*commands* are best-effort, following the "collection succeeded whenever the
artifacts exist" rule: ``evmctl`` and ``systemd-pcrlock`` exit codes are
recorded in the step log but a non-zero exit (e.g. a PCR replay mismatch) is
data, not a step failure — exactly as ``recompute-pcr`` never failed on a
mismatch.  The one exception is a missing **collection** binary
``evmctl``/``systemd-pcrlock`` (exit 127), which is a mkosi image packaging
bug and fails the step.  ``identify-tpm2`` is
best-effort on top of that: the subcommand only exists on systemd ≥ 256, so
those two probes never fail the step even on a systemd that lacks it (in
that case the files simply record the unsupported-verb error, or are absent
when ``systemd-analyze`` itself is missing).

TPM *identity* therefore comes from ``systemd-analyze identify-tpm2``; the
old ``tpm2-info.txt`` (``tpm2_getcap``-derived, with the discrete-vs-firmware
nature heuristic) is deliberately not collected — it was redundant with the
``Manufacturer``/``Vendor TPM Type`` fields here and with
``bios/fwupd-devices.json``, and the separate ``recompute-pcr`` step went
away with it.

``$FWAUDIT_IMA_EVENTLOG``, ``$FWAUDIT_IMA_ASCII`` and
``$FWAUDIT_TPM2_MEASURE_LOG`` override the kernel/systemd sources (tests,
mirroring the old ``$FWAUDIT_TPM_EVENTLOG``); ``systemd-pcrlock`` lives
under ``/usr/lib/systemd`` (not on ``PATH``), so ``$FWAUDIT_PCRLOCK``
overrides its path (tests use a fake on ``PATH``).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from ..registry import register
from ..state import AuditError, State
from ..versions import log_version

STEP = "collect-tpm"

#: Kernel IMA runtime measurement logs (root-only when IMA is enabled).
DEFAULT_IMA_EVENTLOG = "/sys/kernel/security/ima/binary_runtime_measurements"
DEFAULT_IMA_ASCII = "/sys/kernel/security/ima/ascii_runtime_measurements"
FWAUDIT_IMA_EVENTLOG = "FWAUDIT_IMA_EVENTLOG"
FWAUDIT_IMA_ASCII = "FWAUDIT_IMA_ASCII"

#: systemd's own measurement log for the current boot (tmpfs).
DEFAULT_TPM2_MEASURE_LOG = "/run/log/systemd/tpm2-measure.log"
FWAUDIT_TPM2_MEASURE_LOG = "FWAUDIT_TPM2_MEASURE_LOG"

#: systemd-pcrlock is an internal systemd utility under /usr/lib/systemd,
#: not on PATH; the env override lets tests point at a fake.
DEFAULT_PCRLOCK = "/usr/lib/systemd/systemd-pcrlock"
FWAUDIT_PCRLOCK = "FWAUDIT_PCRLOCK"


def _pcrlock_argv() -> list:
    """``$FWAUDIT_PCRLOCK`` > the systemd install path > ``systemd-pcrlock``
    on PATH (tests).

    The full path is kept on real systems: it is fixed by the systemd
    version and immune to PATH differences.
    """
    override = os.environ.get(FWAUDIT_PCRLOCK)
    if override:
        return [override]
    if os.path.exists(DEFAULT_PCRLOCK):
        return [DEFAULT_PCRLOCK]
    return ["systemd-pcrlock"]


#: (label, default path, env override, target name) quads; every source is
#: required.  The target keeps the collected ``basename`` in ``bios/``.
_SOURCES = (
    ("IMA binary event log", DEFAULT_IMA_EVENTLOG, FWAUDIT_IMA_EVENTLOG,
     "ima_eventlog.bin"),
    ("IMA ascii event log", DEFAULT_IMA_ASCII, FWAUDIT_IMA_ASCII,
     "ima_eventlog.txt"),
    ("systemd TPM2 measure log", DEFAULT_TPM2_MEASURE_LOG,
     FWAUDIT_TPM2_MEASURE_LOG, "tpm2-measure.log"),
)


def _copy_sources(state: State) -> None:
    """Archive the required measurement sources into ``bios/``.

    A missing source is a hard failure: it means the machine never produced
    the measurement chain this step is supposed to attest.
    """
    bios = state.bios_dir
    for label, default, envname, target in _SOURCES:
        source = Path(os.environ.get(envname) or default)
        if not source.is_file():
            raise AuditError(
                "TPM measurement source %s (%s) not available; is this an "
                "IMA-equipped, systemd-measured system? Set %s to re-point "
                "it, or skip the collect-tpm step."
                % (label, source, envname))
        shutil.copyfile(source, bios / target)
        state.append_log(STEP, "# %s copied from %s\n" % (label, source))


@register(description="archive the TPM measurement chain "
                      "(IMA logs, systemd-pcrlock, identify-tpm2)")
def collect_tpm(state: State) -> int:
    log_version(state, "evmctl")
    log_version(state, "systemd-analyze")
    _copy_sources(state)
    bios = state.bios_dir
    pcrlock = _pcrlock_argv()

    # evmctl and systemd-pcrlock: a *missing binary* fails the step
    # (packaging bug); a non-zero exit is a measurement finding, recorded in
    # the step log but not a collection failure.
    missing = 0

    def _cmd(argv, to_file, split_stderr=False) -> None:
        nonlocal missing
        code = state.run_cmd(STEP, argv, to_file=to_file,
                             split_stderr=split_stderr)
        if code == 127:
            missing |= code

    _cmd(["evmctl", "ima_measurement", str(bios / "ima_eventlog.bin")],
         to_file=bios / "recompute_ima.txt")
    _cmd(pcrlock + ["log", "--full"],
         to_file=bios / "systemd-pcrlock.txt")
    _cmd(pcrlock + ["log", "--full", "--json=pretty"],
         to_file=bios / "systemd-pcrlock.json", split_stderr=True)
    _cmd(pcrlock + ["cel", "--json=pretty"],
         to_file=bios / "tpm2-unified-cel-log.json", split_stderr=True)

    # systemd-analyze identify-tpm2 is best-effort: not every systemd has
    # the subcommand (systemd ≥ 256), and the identity is supplementary.
    state.run_cmd(STEP, ["systemd-analyze", "identify-tpm2"],
                  to_file=bios / "tpm-identity.txt")
    state.run_cmd(STEP, ["systemd-analyze", "identify-tpm2", "--json=pretty"],
                  to_file=bios / "tpm-identity.json", split_stderr=True)
    return missing
