"""tpm — TPM 2.0 identity and the PCR logs measured against the live TPM.

Two subsections under one section heading:

- **TPM properties** — the TPM the firmware hands over, from
  ``bios/tpm-identity.json`` (``systemd-analyze identify-tpm2``).  The
  family indicator must read ``2.0`` and the ``manufacturer`` (the TCG
  CAP_VID) must name a *discrete* TPM chip; the discrete vendors (Infineon,
  Nuvoton, ST, Winbond, TI, Atmel) versus the firmware TPMs (Intel PTT
  inside CSME, Microsoft Pluton, AMD fTPM in the PSP) come from the TCG TPM
  Vendor ID Registry.  A firmware TPM is software running inside a larger
  compute element, not a standalone security chip.
- **PCR logs** — the replay of the collected measurement logs against the
  live TPM.  ``bios/recompute_ima.txt`` is ``evmctl ima_measurement``
  replaying the IMA event log into PCR 10 (the IMA register); every other
  PCR is attested by ``bios/systemd-pcrlock.json``
  (``systemd-pcrlock log --full --json=pretty``): ``hashMatchesEventLog``
  must hold for all of them.  PCR 10 is the *runtime* IMA register
  systemd-pcrlock does not predict, so its verdict there is not counted.

Status: SUCCESS when a discrete TPM 2.0 is present and every PCR log
replays cleanly; WARN when an input is missing/unreadable or the TPM
nature cannot be established; FAIL when the TPM is not a discrete 2.0 or
any PCR replay mismatches.
"""

from __future__ import annotations

import json
from typing import List, Optional, Tuple

from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

#: TCG CAP_VID (TPM2_PT_MANUFACTURER) -> (vendor, nature).  The nature
#: separates discrete chips from firmware TPMs: Intel reports INTC (PTT
#: inside CSME), Microsoft MSFT (Pluton), AMD AMD (PSP fTPM; Ryzen 6000+ /
#: 7000 with Pluton report MSFT).  Registry reference: TCG TPM Vendor ID
#: Registry, "TPM Capabilities Vendor ID" (CAP_VID).
TPM_VENDORS = {
    "IFX": ("Infineon", "discrete"),
    "NTC": ("Nuvoton", "discrete"),
    "STM": ("STMicroelectronics", "discrete"),
    "WEC": ("Winbond", "discrete"),
    "TXN": ("Texas Instruments", "discrete"),
    "ATML": ("Atmel", "discrete"),
    "INTC": ("Intel", "firmware"),
    "MSFT": ("Microsoft", "firmware"),
    "AMD": ("AMD", "firmware"),
    "QCOM": ("Qualcomm", "firmware"),
}

#: Human-readable nature phrase, keyed by the kind TPM_VENDORS carries.
_NATURE = {
    "discrete": "discrete TPM",
    "firmware": "firmware TPM",
    "unknown": "unknown",
}

#: The family the pass state requires.
TPM2 = "2.0"

#: The summary lines evmctl ima_measurement prints when the IMA event log
#: replays into a TPM bank matching the live PCR (either is success), and
#: the failure twin.
_IMA_MATCHED = ("Matched per TPM bank calculated digest(s).",
                "Matched SHA1 padded TPM digest(s).")
_IMA_FAILED = "Failed to match"


@register(title="TPM",
          description="TPM 2.0 identity and the PCR logs measured against it")
def tpm(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    _properties(lines, statuses, report)
    _pcr_logs(lines, statuses, report)

    status = (FAIL if FAIL in statuses
              else WARN if WARN in statuses else SUCCESS)
    return status, lines


# -- TPM properties -----------------------------------------------------------

def _properties(lines: List[str], statuses: List[str],
                report: Report) -> None:
    lines.append("### TPM properties")
    lines.append("")
    raw = report.read("bios", "tpm-identity.json")
    if raw is None:
        lines.append("No `bios/tpm-identity.json` (the "
                     "`systemd-analyze identify-tpm2` dump): the TPM's "
                     "version, vendor and nature cannot be assessed.")
        lines.append("")
        statuses.append(WARN)
        add_references(lines, report, ("logs", "steps", "collect-tpm.log"))
        return
    try:
        info = json.loads(raw)
    except ValueError as exc:
        lines.append("`bios/tpm-identity.json` is not valid JSON (%s): the "
                     "TPM's properties cannot be assessed." % exc)
        lines.append("")
        statuses.append(WARN)
        add_references(lines, report,
                       ("bios", "tpm-identity.json"),
                       ("logs", "steps", "collect-tpm.log"))
        return

    family = info.get("family_indicator")
    cap_vid = info.get("manufacturer") or ""
    vendor, nature = TPM_VENDORS.get(cap_vid, (None, "unknown"))

    lines.append("- TPM version (family indicator): **%s**"
                 % (family or "absent"))
    lines.append("- Manufacturer (`%s`): **%s**"
                 % (cap_vid or "?", vendor or "unknown"))
    vendor_string = info.get("vendor_string")
    if vendor_string:
        lines.append("- Vendor string: `%s`" % vendor_string)
    if info.get("firmware_version"):
        lines.append("- Firmware version: `%s`" % info["firmware_version"])
    lines.append("- Nature: **%s**" % _NATURE.get(nature, nature))
    lines.append("")

    if family != TPM2:
        lines.append("The TPM family indicator is **%s** — not a TPM 2.0."
                     % (family or "absent"))
        lines.append("")
        statuses.append(FAIL)
    elif nature == "firmware":
        lines.append("The TPM is a **firmware TPM** (%s) — software inside "
                     "the CPU chipset/SoC, not a standalone discrete TPM "
                     "chip." % vendor)
        lines.append("")
        statuses.append(FAIL)
    elif nature == "unknown":
        lines.append("Manufacturer `%s` is not a known TCG CAP_VID: the "
                     "TPM could be either a discrete or a firmware TPM."
                     % cap_vid)
        lines.append("")
        statuses.append(WARN)
    else:
        lines.append("The TPM is a **discrete TPM 2.0** (%s)." % vendor)
        lines.append("")
    add_references(lines, report,
                   ("bios", "tpm-identity.json"),
                   ("logs", "steps", "collect-tpm.log"))


# -- PCR logs -----------------------------------------------------------------

def _pcr_logs(lines: List[str], statuses: List[str],
              report: Report) -> None:
    lines.append("### PCR logs")
    lines.append("")

    lines.append("**IMA measurement (PCR 10)** — the `evmctl "
                 "ima_measurement` replay of the IMA event log into the "
                 "TPM's PCRs (`bios/recompute_ima.txt`):")
    lines.append("")
    recompute = report.read("bios", "recompute_ima.txt")
    if recompute is None:
        lines.append("no `bios/recompute_ima.txt`: the IMA measurement "
                     "(PCR 10) cannot be verified.")
        lines.append("")
        statuses.append(WARN)
    elif _IMA_FAILED in recompute:
        lines.append("**the replay failed to match the live TPM** "
                     "(`Failed to match per TPM bank or SHA1 padded TPM "
                     "digest(s).`).")
        lines.append("")
        statuses.append(FAIL)
    elif any(m in recompute for m in _IMA_MATCHED):
        matched = next(m for m in _IMA_MATCHED if m in recompute)
        lines.append("the IMA event log replays into **PCR 10** matching "
                     "the live TPM (`%s`)." % matched)
        lines.append("")
    else:
        lines.append("`bios/recompute_ima.txt` carries no replay verdict "
                     "(`Matched per TPM bank calculated digest(s).` / "
                     "`Failed to match …`): the IMA measurement (PCR 10) "
                     "cannot be verified.")
        lines.append("")
        statuses.append(WARN)

    lines.append("**Other PCRs** — `bios/systemd-pcrlock.json` "
                 "(`systemd-pcrlock log --full --json=pretty`, the replay "
                 "of the TPM2 boot event log into every PCR; PCR 10 is the "
                 "runtime IMA register this replay does not predict):")
    lines.append("")
    pcrs, err = _pcrlock_pcrs(report)
    if pcrs is None:
        lines.append("`bios/systemd-pcrlock.json` is not valid JSON (%s): "
                     "the PCR replay cannot be checked." % err
                     if err else
                     "no `bios/systemd-pcrlock.json`: the PCR replay cannot "
                     "be checked.")
        lines.append("")
        statuses.append(WARN)
    else:
        checked = [p for p in pcrs if p.get("pcr") != 10]
        mismatched = [p for p in checked
                      if not p.get("hashMatchesEventLog")]
        if not checked:
            lines.append("`bios/systemd-pcrlock.json` carries no PCR "
                         "results beyond PCR 10: the replay cannot be "
                         "checked.")
            lines.append("")
            statuses.append(WARN)
        elif mismatched:
            noun = "PCR" if len(mismatched) == 1 else "PCRs"
            verb = "does" if len(mismatched) == 1 else "do"
            lines.append("**%d %s %s not match** the event-log replay:"
                         % (len(mismatched), noun, verb))
            lines.append("")
            for p in mismatched:
                name = p.get("pcrname")
                suffix = " (`%s`)" % name if name else ""
                lines.append("- `PCR %d`%s: `hashMatchesEventLog` **false**"
                             % (p.get("pcr"), suffix))
            lines.append("")
            statuses.append(FAIL)
        else:
            lines.append("The replay matches every PCR but 10: "
                         "`hashMatchesEventLog` true for all **%d** checked "
                         "PCR%s."
                         % (len(checked), "" if len(checked) == 1 else "s"))
            lines.append("")
    add_references(lines, report,
                   ("bios", "recompute_ima.txt"),
                   ("bios", "systemd-pcrlock.json"),
                   ("logs", "steps", "collect-tpm.log"))


def _pcrlock_pcrs(report: Report) -> Tuple[Optional[List], Optional[str]]:
    """The ``pcrs`` array of ``bios/systemd-pcrlock.json``.

    Returns ``(None, reason)`` when the file is absent (reason ``None`` to
    distinguish) or the JSON does not parse.  The step writes clean JSON
    now (stderr goes to the step log, not the file); the first ``{`` is
    still located rather than assuming line 1, so an older merged
    capture (diagnostic lines in front of the JSON) still parses.
    """
    raw = report.read("bios", "systemd-pcrlock.json")
    if raw is None:
        return None, None
    try:
        obj = json.loads(raw[raw.index("{"):])
    except ValueError as exc:
        return None, str(exc)
    return obj.get("pcrs") or [], None
