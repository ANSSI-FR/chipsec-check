"""collect-hp-attributes — the HP BIOS-settings report into ``bios/``.

HP machines export their *currently applied* BIOS settings as
``/efi/HpSetup.txt`` on the ESP.  This step archives it verbatim as
``bios/HpSetup.txt`` — but only when the file exists *and* its
``Product Name`` entry matches the machine's DMI product name.  The
report is per-machine: archiving another unit's file under this host (a
stale copy left over from a previous audit, or an ESP holding someone
else's report) would poison the audit.

A file that lists a different product — or that has no usable
``Product Name`` entry — **fails the step** with the DMI product name,
the parsed product name, and copy-pastable ``rm``/``mv`` remediation
commands (a leftover is removed; a relevant report that merely lacks the
entry is archived manually by the operator).  A machine with no report
at all (not an HP, or the ESP unmounted at ``/efi``) is a silent no-op.

The firmware writes the file UTF-16-encoded with a byte order mark, with
CRLF or bare LF line endings, and puts the tab-indented value on the
line right after the option name — or after a blank line.  BOM-less
UTF-16 and plain UTF-8 (with or without a UTF-8 BOM) also occur in the
wild.  A small decode helper tolerates all of these, then the
``Product Name`` lookup is delegated to ``uefi_policy``'s
``HPSetupTxtParser`` — the single reference for HpSetup.txt syntax,
shared with the fwsetup tool.

``$FWAUDIT_HPSETUP`` overrides the report path (tests).
"""

from __future__ import annotations

import codecs
import os
import shutil
from pathlib import Path
from typing import Optional

from ..registry import register
from ..state import State

from uefi_policy.parsers.hpsetup_txt import HPSetupTxtParser

STEP = "collect-hp-attributes"

#: HP's BIOS-settings report on the EFI system partition (read-only input).
DEFAULT_SETTINGS = "/efi/HpSetup.txt"
FWAUDIT_HPSETUP = "FWAUDIT_HPSETUP"


def _decode(source: bytes) -> str:
    """Decode a HpSetup.txt dump to text, tolerating BOMs and encodings.

    UTF-16 with a byte order mark is the firmware's native format; the
    BOM may be missing (NUL-stuffed UTF-16LE), and HP tooling on other
    platforms writes plain UTF-8, occasionally with a UTF-8 BOM.
    """
    if source.startswith((b"\xff\xfe", b"\xfe\xff")):
        return source.decode("utf-16")             # codec strips the BOM
    if source.startswith(codecs.BOM_UTF8):
        return source[len(codecs.BOM_UTF8):].decode("utf-8")
    if b"\x00" in source:
        return source.decode("utf-16le")           # BOM-less UTF-16LE
    try:
        return source.decode("utf-8")
    except UnicodeDecodeError:
        return source.decode("latin-1")


def read_product_name(source: bytes) -> Optional[str]:
    """The machine name the report claims to describe, or ``None``.

    ``HPSetupTxtParser`` already tolerates blank lines between an option
    name and its tab-indented value (an empty "second line") and both
    CRLF and LF line endings.
    """
    for option in HPSetupTxtParser().parse(_decode(source)):
        if option.name == "Product Name":
            value = (option.current_value or "").strip()
            return value or None
    return None


@register(description="archive the HP BIOS-settings report (bios/HpSetup.txt)")
def collect_hp_attributes(state: State) -> int:
    settings = Path(os.environ.get(FWAUDIT_HPSETUP) or DEFAULT_SETTINGS)
    if not settings.is_file():
        return 0                        # not an HP machine (or no ESP report)
    product = state.get_dmi().product_name
    reported = read_product_name(settings.read_bytes())
    if reported == product:
        shutil.copy2(settings, state.bios_dir / "HpSetup.txt")
        state.append_log(STEP, "# archived %s -> %s\n"
                         % (settings, state.bios_dir / "HpSetup.txt"))
        return 0
    return _fail(state, settings, product, reported)


def _fail(state: State, settings: Path, product: str,
          reported: Optional[str]) -> int:
    """Fail the step: the report does not describe this machine.

    Shows the DMI product name, the parsed product name (or a note that
    none was found) and the two remediation paths with copy-pastable
    commands — ``rm`` for a leftover from a previous audit, ``mv`` for a
    relevant report that is only missing its ``Product Name`` entry.
    """
    reported_line = reported if reported else "no Product Name entry found"
    manual = (state.bios_dir / "HpSetup.txt").resolve()
    lines = [
        "%s does not list this machine" % settings,
        "  DMI product name   : %s" % product,
        "  HpSetup.txt reports: %s" % reported_line,
        "Resolve, then re-run 'fwaudit next':",
        "  - if it is a leftover from a previous audit, remove it:",
        "      rm %s" % settings,
        "  - if it is this machine's report but its Product Name could not be",
        "    confirmed (e.g. the entry is missing), archive it yourself:",
        "      mv %s %s" % (settings, manual),
    ]
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "\n".join("[fwaudit] %s: %s" % (STEP, ln)
                                     for ln in lines) + "\n")
    return 1
