"""collect-tpm — TPM firmware event log, PCR state and identity.

The raw binary boot event log the firmware measured at boot
(``/sys/kernel/security/tpm0/binary_bios_measurements``) is copied to
``bios/tpm_eventlog.bin``, parsed for humans (``tpm2_eventlog``) into
``bios/tpm_eventlog.txt``, and the current PCR values (``tpm2_pcrread``)
recorded in ``bios/tpm_pcr.txt``.

TPM *identity* is extracted from ``tpm2_getcap properties-fixed`` into
``bios/tpm2-info.txt``: the ``TPM2_PT_MANUFACTURER`` four-character TCG
CAP_VID determines whether this is a discrete chip or a firmware TPM
(Intel PTT/CSME, Microsoft Pluton, AMD fTPM) — a labelled heuristic, the
TCG TPM Vendor ID Registry is the reference.  lshw does not enumerate the
TPM and SMBIOS Type 43 is often absent or byte-swapped, so reading the TPM
itself is the only reliable source.  The full ``tpm2_getcap`` output stays
in ``logs/steps/collect-tpm.log``; the historical dump_system ``tpm2.txt``
blob of the *entire* property listing is deliberately not retained as an
artifact.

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
FWAUDIT_TPM_EVENTLOG = "FWAUDIT_TPM_EVENTLOG"

#: TCG CAP_VID (TPM2_PT_MANUFACTURER) -> (vendor, nature heuristic).
#: The nature column separates discrete chips from firmware TPMs: Intel
#: reports INTC (PTT inside CSME), Microsoft reports MSFT (Pluton), AMD
#: reports AMD (PSP fTPM — Ryzen 6000+/7000 with Pluton report MSFT).
#: Registry reference: TCG TPM Vendor ID Registry, "TPM Capabilities
#: Vendor ID" (CAP_VID).
TPM_VENDORS = {
    "IFX": ("Infineon", "discrete TPM"),
    "NTC": ("Nuvoton", "discrete TPM"),
    "STM": ("STMicroelectronics", "discrete TPM"),
    "WEC": ("Winbond", "discrete TPM"),
    "TXN": ("Texas Instruments", "discrete TPM"),
    "ATML": ("Atmel", "discrete TPM"),
    "INTC": ("Intel", "firmware TPM (Intel PTT / CSME)"),
    "MSFT": ("Microsoft", "firmware TPM (Pluton)"),
    "AMD": ("AMD", "firmware TPM (AMD fTPM / PSP)"),
    "QCOM": ("Qualcomm", "firmware TPM (likely)"),
}


def tpm_nature(cap_vid: str) -> str:
    """Human-readable nature of the TPM, from its four-char CAP_VID."""
    if not cap_vid:
        return "unknown"
    entry = TPM_VENDORS.get(cap_vid)
    if entry is None:
        return "unknown (vendor %r)" % cap_vid
    name, nature = entry
    return "%s — %s" % (name, nature)


def _parse_properties(text: str) -> dict:
    """Parse ``tpm2_getcap properties-fixed`` into {key: {raw, value}}."""
    props = {}
    key = None
    for line in text.splitlines():
        if line and line[0] not in "\t ":
            key = line.partition(":")[0].strip()
            props.setdefault(key, {})
        elif key and line.strip().startswith(("raw:", "value:")):
            name, _, value = line.strip().partition(":")
            props[key][name] = value.strip().strip('"')
    return props


@register(description="collect the TPM event log, PCR values and identity")
def collect_tpm(state: State) -> int:
    log_version(state, "tpm2_eventlog")
    log_version(state, "tpm2_pcrread")
    log_version(state, "tpm2_getcap")
    bios = state.bios_dir
    eventlog = Path(os.environ.get(FWAUDIT_TPM_EVENTLOG) or DEFAULT_EVENTLOG)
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
    tmp = state.state_dir / "tpm2-properties.tmp"
    rc_getcap = state.run_cmd(STEP, ["tpm2_getcap", "properties-fixed"],
                              to_file=tmp)
    rc |= rc_getcap
    if rc_getcap == 0:
        _write_tpm_info(state, tmp)
    else:
        tmp.unlink(missing_ok=True)
    return rc


def _write_tpm_info(state: State, props_tmp: Path) -> None:
    """Extract identity fields from the getcap dump into bios/tpm2-info.txt."""
    try:
        props = _parse_properties(props_tmp.read_text(errors="replace"))
    finally:
        props_tmp.unlink(missing_ok=True)

    def value(name: str) -> str:
        return props.get(name, {}).get("value", "")

    manufacturer = value("TPM2_PT_MANUFACTURER").strip()
    vendor_string = "".join(value(k) for k in (
        "TPM2_PT_VENDOR_STRING_1", "TPM2_PT_VENDOR_STRING_2",
        "TPM2_PT_VENDOR_STRING_3", "TPM2_PT_VENDOR_STRING_4"))
    fw_version = "%s %s" % (
        props.get("TPM_PT_FIRMWARE_VERSION_1", {}).get("raw", "?"),
        props.get("TPM_PT_FIRMWARE_VERSION_2", {}).get("raw", "?"))
    lines = [
        "# selected TPM properties (from tpm2_getcap properties-fixed; the",
        "# full output is in logs/steps/collect-tpm.log)",
        'TPM2_PT_FAMILY_INDICATOR: %s' % (value("TPM2_PT_FAMILY_INDICATOR")
                                          or "(unknown)"),
        "TPM2_PT_MANUFACTURER: %s" % (manufacturer or "(unknown)"),
        "TPM2_PT_VENDOR_STRING: %s" % (vendor_string or "(none)"),
        "TPM_PT_FIRMWARE_VERSION: %s" % fw_version,
        "",
        "# TPM nature, heuristic from the TCG CAP_VID (see fw_audit/steps/",
        "# collect_tpm.py and the TCG TPM Vendor ID Registry):",
        "nature: %s" % tpm_nature(manufacturer),
    ]
    (state.bios_dir / "tpm2-info.txt").write_text("\n".join(lines) + "\n")
