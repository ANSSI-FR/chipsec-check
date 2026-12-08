"""recompute-pcr — diff the event-log-replayed PCRs against the live TPM.

``tpm2_eventlog`` appends a ``pcrs:`` section to ``bios/tpm_eventlog.txt``
with the PCR values recomputed by replaying the *boot* event log.  This
step compares them with the live values `tpm2_pcrread` recorded in
``bios/tpm_pcr.txt`` and writes one line per PCR — ``empty``, ``match`` or
``mismatch`` — to ``bios/tpm_recompute.txt``.

It never fails on a mismatch: PCRs extended outside the boot event log
(notably the systemd *userspace* event log) legitimately differ.  ``empty``
means *both* sides agree nothing was measured — a reset PCR in the live TPM
(all-zero values, and the all-ones state some firmwares use for reserved
PCRs such as 17–22) with no replay from the event log; if the event log
replayed a value into a PCR that sits reset in the TPM, that is a
``mismatch``.  Banks present in only one of the two files are handled:
missing recomputed values simply compare as ``mismatch`` (when the live PCR
is non-empty), and banks the live TPM does not allocate are reported in the
header.
"""

from __future__ import annotations

import re
from typing import Dict, Optional

from ..registry import register
from ..state import AuditError, State

STEP = "recompute-pcr"

#: ``  sha1:`` (bank header), both in tpm_pcr.txt and in the pcrs: section.
BANK_RE = re.compile(r"^\s*([a-z0-9_]+):\s*$")
#: ``    0  : 0x8faded0a…`` (PCR line, index may be right-aligned).
PCR_RE = re.compile(r"^\s*(\d+)\s*:\s*0x([0-9a-fA-F]+)$")


def parse_pcr_file(text: str) -> Dict[str, Dict[int, str]]:
    """``tpm2_pcrread`` output (tpm_pcr.txt) → {bank: {index: digest}}."""
    banks: Dict[str, Dict[int, str]] = {}
    bank: Optional[str] = None
    for line in text.splitlines():
        m = BANK_RE.match(line)
        if m:
            bank = m.group(1)
            banks.setdefault(bank, {})
            continue
        m = PCR_RE.match(line)
        if m and bank is not None:
            banks[bank][int(m.group(1))] = m.group(2).lower()
    return banks


def parse_eventlog_pcrs(text: str) -> Dict[str, Dict[int, str]]:
    """The ``pcrs:`` section ``tpm2_eventlog`` appends to the event log."""
    banks: Dict[str, Dict[int, str]] = {}
    bank: Optional[str] = None
    in_pcrs = False
    for line in text.splitlines():
        if line.strip() == "pcrs:":
            in_pcrs = True
            banks = {}   # keep only the last pcrs section, if several
            bank = None
            continue
        if not in_pcrs:
            continue
        m = BANK_RE.match(line)
        if m:
            bank = m.group(1)
            banks.setdefault(bank, {})
            continue
        m = PCR_RE.match(line)
        if m and bank is not None:
            banks[bank][int(m.group(1))] = m.group(2).lower()
    return banks


def is_empty(digest: str) -> bool:
    """All-zero digest, or the all-ones reset state some firmwares use.

    An empty string (missing data) is not "empty": only concrete digests
    in a reset state qualify.
    """
    return bool(digest) and ((not digest.strip("0")) or (not digest.strip("f")))


def pcr_status(value: str, recomputed_here: Optional[str]) -> str:
    """`empty` | `match` | `mismatch` between a live PCR and the replay.

    A PCR the event log replayed into a *value* but that sits reset
    (all-zero/all-ones) in the live TPM is a mismatch — the boot log and
    the TPM disagree — never `empty`, even though the live side looks
    empty.  `empty` only means *both* sides agree nothing was measured
    (no replay and a reset PCR).  A non-empty live PCR with no replay is
    a mismatch: it was extended outside the boot event log (e.g. the
    systemd userspace log).
    """
    if recomputed_here is not None and recomputed_here != value:
        return "mismatch"    # disagreement either direction
    if is_empty(value):
        return "empty"       # both sides agree nothing was measured
    if recomputed_here is None:
        return "mismatch (empty in log)"    # extended outside the boot event log
    return "match"


@register(description="diff the eventlog-replayed PCRs against the live TPM")
def recompute_pcr(state: State) -> int:
    pcr_path = state.bios_dir / "tpm_pcr.txt"
    evlog_path = state.bios_dir / "tpm_eventlog.txt"
    for path in (pcr_path, evlog_path):
        if not path.exists():
            raise AuditError("missing %s: run the collect-tpm step first"
                             % path)
    actual = parse_pcr_file(pcr_path.read_text(errors="replace"))
    recomputed = parse_eventlog_pcrs(evlog_path.read_text(errors="replace"))

    lines = [
        "# bios/tpm_recompute.txt — PCR comparison (recompute-pcr step)",
        "# actual    : tpm2_pcrread (%s)" % pcr_path.name,
        "# recomputed: tpm2_eventlog replay of the boot event log",
        "#             (%s, pcrs: section)" % evlog_path.name,
        "# status per PCR: empty | match | mismatch",
        "# mismatch is expected on PCRs extended outside the boot event log",
        "# (systemd measures into the userspace event log, which tpm2_eventlog",
        "# ignores [1]); empty covers the reset states (all-zero and all-ones).",
        "# ",
        "# [1] https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/",
    ]
    extras = sorted(set(recomputed) - set(actual))
    if extras:
        lines.append("# event-log bank(s) the live TPM does not allocate: %s"
                     % ", ".join(extras))
    for bank, pcrs in actual.items():
        lines.append(bank + ":")
        for index in sorted(pcrs):
            status = pcr_status(pcrs[index], recomputed.get(bank, {}).get(index))
            lines.append("%4d %s" % (index, status))

    (state.bios_dir / "tpm_recompute.txt").write_text("\n".join(lines) + "\n")
    return 0
