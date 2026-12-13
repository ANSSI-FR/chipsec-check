"""secure-boot — the enrolled Secure Boot keys and their enforcement state.

Displays the key databases the audit booted with
(``bios/factory_keys/summary.txt``: the PK, KEK and db certificates; the
dbx as an entry count only, never its content) and the custom keys enrolled
by the custom-keys pivot (``bios/custom_keys/summary.txt``, same layout).
The factory configuration subsection also lists the bootloaders the OEM
left registered in the EFI variables (``bios/bootctl.txt``'s ``Boot Loaders
Listed in EFI Variables:`` section — Title and file(s) each).
Three checks drive the status, each *FAIL*ing when it does not hold:

- **Secure Boot on by default** — the ``org.fwupd.hsi.Uefi.SecureBoot``
  attribute of the fwupd HSI dump (``bios/fwupd-hsi.json``, else its
  ``.txt`` equivalent) must read ``enabled``.
- **The custom-keys switch took** — ``bios/custom_keys/summary.txt`` must
  list an enrolled PK, and ``bios/bootctl.txt`` (recorded by
  ``check-no-shim`` after the pivot) must report ``Secure Boot: enabled
  (user)``: out of Setup Mode and enforcing the *custom* keys.
- **dbx capacity** — ``bios/dbx-fill.txt`` records the largest granularity
  of the sizes the firmware accepted (3/7/15/31/63/127 KiB); the largest
  accepted must be at least the fwaudit policy's mandatory ``dbx_min_size``.

Status: SUCCESS when every check passes; WARN when a required input (a key
summary, the HSI dump, ``bootctl``, ``dbx-fill`` or the policy) is missing
so a check cannot be made; FAIL when a check fails.
"""

from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Tuple

from ..policy import dbx_min_size, load_policy
from ..report import (FAIL, SUCCESS, WARN, Report, SectionBody,
                      add_references, register)

#: The fwupd HSI attribute id for Secure Boot (must read ``enabled``).
_HSI_SECURE_BOOT = "org.fwupd.hsi.Uefi.SecureBoot"

#: The ``bootctl status`` section listing the boot entries registered in the
#: EFI variables (the bootloaders the OEM left in the firmware).
_EFI_VARIABLES_HEADER = "Boot Loaders Listed in EFI Variables:"

#: Box-drawing characters bootctl prefixes a boot entry's File path with
#: (``└─``, ``├─``, ``│``, …); never part of the path itself.
_BOX_DRAWING = "\u2500\u2502\u250c\u2510\u2514\u2518\u251c\u2524"

#: ANSI SGR sequences fwupd sprinkles over its text output.
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

#: The databases whose certificates are shown (the MOK/MOKX stores and the
#: raw dbx entries are deliberately not).
_DB_KEY_SECTIONS = ("PK", "KEK", "db")


@register(title="Secure Boot",
          description="enrolled keys, Secure Boot state and dbx capacity")
def secure_boot(report: Report) -> Tuple[str, SectionBody]:
    lines: List[str] = []
    statuses: List[str] = []

    _factory_keys(report, lines, statuses)
    _factory_configuration(report, lines, statuses)
    _custom_keys(report, lines, statuses)
    _dbx(report, lines, statuses)

    if FAIL in statuses:
        status = FAIL
    elif WARN in statuses:
        status = WARN
    else:
        status = SUCCESS
    return status, lines


def _parse_summary(text: str) -> Dict[str, List[str]]:
    """A mokutil ``-l -a --short`` summary as ``{section: [entries, …]}``.

    ``[PK]``-style lines open a section; following lines are its entries.
    Leading noise (e.g. mokutil's ``Corrupted signature list``) before the
    first ``[…]`` line is skipped.
    """
    sections: Dict[str, List[str]] = {}
    current: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
            continue
        if current is None:
            continue
        sections[current].append(line)
    return sections


def _cert_name(entry: str) -> str:
    """The certificate name behind mokutil's ``<hex> <name>`` entry."""
    _, _, name = entry.partition(" ")
    return name.strip() or entry.strip()


def _key_bullets(sec: Dict[str, List[str]], lines: List[str]) -> None:
    """The PK/KEK/db certificate bullets and the dbx count for a summary."""
    for key in _DB_KEY_SECTIONS:
        names = [n for n in (_cert_name(e) for e in sec.get(key, [])) if n]
        if names:
            lines.append("- **%s**: %s"
                         % (key, ", ".join("`%s`" % n for n in names)))
        else:
            lines.append("- **%s**: *(none)*" % key)
    count = len(sec.get("dbx", []))
    lines.append("- **dbx**: %d entr%s" % (count, "y" if count == 1 else "ies"))


def _factory_keys(report: Report, lines: List[str],
                  statuses: List[str]) -> None:
    lines.append("### Factory keys")
    lines.append("")
    text = report.read("bios", "factory_keys", "summary.txt")
    if text is None:
        lines.append("no `bios/factory_keys/summary.txt` (the "
                     "`collect-factory-keys` step); the default-boot keys "
                     "cannot be shown.")
        lines.append("")
        add_references(lines, report, ("bios", "factory_keys", "summary.txt"),
                       ("logs", "steps", "collect-factory-keys.log"))
        statuses.append(WARN)
        return
    _key_bullets(_parse_summary(text), lines)
    lines.append("")
    add_references(lines, report, ("bios", "factory_keys", "summary.txt"),
                   ("logs", "steps", "collect-factory-keys.log"))


def _factory_configuration(report: Report, lines: List[str],
                           statuses: List[str]) -> None:
    lines.append("### Factory configuration")
    lines.append("")
    ok, label = _hsi_secure_boot(report)
    if ok is None:
        lines.append("no `bios/fwupd-hsi.json` nor `.txt` (the "
                     "`collect-fwupd` step): the default Secure Boot state "
                     "cannot be checked.")
        statuses.append(WARN)
    elif ok:
        lines.append("%s — Secure Boot is enforced by default." % label)
    else:
        lines.append("%s — expected `enabled`; Secure Boot was **not** "
                     "enforced at boot." % label)
        statuses.append(FAIL)
    lines.append("")
    bootctl = report.read("bios", "bootctl.txt")
    entries = _efi_boot_entries(bootctl) if bootctl is not None else []
    if entries:
        lines.append("OEM bootloaders in the EFI variables "
                     "(`bios/bootctl.txt`):")
        lines.append("")
        for title, files in entries:
            listing = ", ".join("`%s`" % f for f in files) if files \
                else "*(no file recorded)*"
            lines.append("- **%s**: %s" % (title, listing))
        lines.append("")
    elif bootctl is not None:
        lines.append("`bios/bootctl.txt` lists **no boot entry** in the EFI "
                     "variables.")
        lines.append("")
    add_references(lines, report, ("bios", "fwupd-hsi.json"),
                   ("bios", "fwupd-hsi.txt"), ("bios", "bootctl.txt"),
                   ("logs", "steps", "collect-fwupd.log"),
                   ("logs", "steps", "check-no-shim.log"))


def _efi_boot_entries(text: str) -> List[Tuple[str, List[str]]]:
    """``(title, files)`` per boot entry of ``bootctl status``'s
    'Boot Loaders Listed in EFI Variables:' section.

    One entry per ``Title:`` record, each with a ``File:`` line holding the
    bootloader path; the box-drawing prefix bootctl prints (``└─``, ``├─``,
    …; see ``_BOX_DRAWING``) is stripped.  A record can list several files.
    The section ends at the next unindented line (the following
    ``Boot Loader Entry Locations:``).
    """
    rest = text.split(_EFI_VARIABLES_HEADER, 1)
    if len(rest) < 2:
        return []
    entries: List[Tuple[str, List[str]]] = []
    title: Optional[str] = None
    files: List[str] = []
    for raw in rest[1].splitlines():
        if raw and not raw[:1].isspace():
            break                    # next top-level section
        line = raw.strip()
        if not line:
            continue
        if line.startswith("Title:"):
            if title is not None:
                entries.append((title, files))
            title, files = line.partition(":")[2].strip(), []
        elif line.startswith("File:") and title is not None:
            files.append(line.partition(":")[2].strip().lstrip(_BOX_DRAWING))
    if title is not None:
        entries.append((title, files))
    return entries


def _hsi_secure_boot(report: Report) -> Tuple[Optional[bool], str]:
    """``(passes?, source label)`` for the HSI Secure Boot result."""
    raw = report.read("bios", "fwupd-hsi.json")
    if raw is not None:
        try:
            obj = json.loads(raw)
        except ValueError:
            pass
        else:
            attrs = obj.get("SecurityAttributes") if isinstance(obj, dict) else None
            if isinstance(attrs, list):
                for attr in attrs:
                    if isinstance(attr, dict) and \
                            attr.get("AppstreamId") == _HSI_SECURE_BOOT:
                        value = (attr.get("HsiResult") or "").strip().lower()
                        return (value == "enabled",
                                "`UEFI secure boot` (%s): `%s`"
                                % (_HSI_SECURE_BOOT, value or "(no value)"))
    text = report.read("bios", "fwupd-hsi.txt")
    if text is not None:
        for line in text.splitlines():
            if "UEFI secure boot:" not in line:
                continue
            _, _, value = line.partition(":")
            value = _ANSI_RE.sub("", value).strip()
            return (value.lower() == "enabled",
                    "`UEFI secure boot` (fwupd-hsi.txt): `%s`" % value)
    return None, "no HSI Secure Boot result"


def _custom_keys(report: Report, lines: List[str],
                 statuses: List[str]) -> None:
    lines.append("### Custom keys")
    lines.append("")
    text = report.read("bios", "custom_keys", "summary.txt")
    if text is None:
        lines.append("no `bios/custom_keys/summary.txt` (the "
                     "`collect-custom-keys` step): the custom-keys switch "
                     "cannot be shown or verified.")
        lines.append("")
        add_references(lines, report, ("bios", "custom_keys", "summary.txt"),
                       ("bios", "bootctl.txt"),
                       ("logs", "steps", "collect-custom-keys.log"),
                       ("logs", "steps", "check-no-shim.log"))
        statuses.append(WARN)
        return
    sec = _parse_summary(text)
    _key_bullets(sec, lines)
    lines.append("")
    if not sec.get("PK"):
        lines.append("The custom-keys summary lists **no PK** — the custom "
                     "keys were never enrolled.")
        statuses.append(FAIL)
    bootctl = report.read("bios", "bootctl.txt")
    if bootctl is None:
        lines.append("no `bios/bootctl.txt` (the `check-no-shim` step): the "
                     "boot state under the custom keys cannot be verified.")
        lines.append("")
        add_references(lines, report, ("bios", "custom_keys", "summary.txt"),
                       ("bios", "bootctl.txt"),
                       ("logs", "steps", "collect-custom-keys.log"),
                       ("logs", "steps", "check-no-shim.log"))
        statuses.append(WARN)
        return
    line = _secure_boot_line(bootctl)
    if line is None:
        lines.append("`bootctl status` output shows no `Secure Boot:` line "
                     "to verify the custom-key boot.")
        statuses.append(FAIL)
    elif line.lower().startswith("secure boot: enabled (user)"):
        lines.append("`bootctl status` reports **`%s`** — the machine boots "
                     "in user mode enforcing the custom keys." % line)
    else:
        lines.append("`bootctl status` reports **`%s`** — expected "
                     "`Secure Boot: enabled (user)`." % line)
        statuses.append(FAIL)
    lines.append("")
    add_references(lines, report, ("bios", "custom_keys", "summary.txt"),
                   ("bios", "bootctl.txt"),
                   ("logs", "steps", "collect-custom-keys.log"),
                   ("logs", "steps", "check-no-shim.log"))


def _secure_boot_line(text: str) -> Optional[str]:
    """The ``Secure Boot: …`` line of a ``bootctl status`` output."""
    for line in text.splitlines():
        if line.strip().lower().startswith("secure boot:"):
            return line.strip()
    return None


def _dbx(report: Report, lines: List[str], statuses: List[str]) -> None:
    lines.append("### dbx capacity")
    lines.append("")
    fill = report.read("bios", "dbx-fill.txt")
    if fill is None:
        lines.append("no `bios/dbx-fill.txt` (the `check-dbx-max-size` "
                     "step): the dbx write capacity was not measured.")
        lines.append("")
        add_references(lines, report, ("bios", "dbx-fill.txt"),
                       report.policy,
                       ("logs", "steps", "check-dbx-max-size.log"))
        statuses.append(WARN)
        return
    largest = _largest_accepted(fill)
    if largest is None:
        lines.append("`bios/dbx-fill.txt` records **no successful** dbx "
                     "write.")
        lines.append("")
        add_references(lines, report, ("bios", "dbx-fill.txt"),
                       report.policy,
                       ("logs", "steps", "check-dbx-max-size.log"))
        statuses.append(FAIL)
        return
    required = _policy_dbx_min(report, lines)
    if required is None:
        # the reason (missing/unreadable policy) was already appended
        lines.append("The dbx accepted up to **%d KiB** of new entries "
                     "during the audit." % largest)
        lines.append("")
        add_references(lines, report, ("bios", "dbx-fill.txt"),
                       report.policy,
                       ("logs", "steps", "check-dbx-max-size.log"))
        statuses.append(WARN)
        return
    if largest >= required:
        lines.append("The dbx accepted up to **%d KiB** of new entries "
                     "(policy requires at least %d KiB)."
                     % (largest, required))
    else:
        lines.append("The dbx accepted at most **%d KiB** of new entries — "
                     "below the policy-required **%d KiB**."
                     % (largest, required))
        statuses.append(FAIL)
    lines.append("")
    add_references(lines, report, ("bios", "dbx-fill.txt"), report.policy,
                   ("logs", "steps", "check-dbx-max-size.log"))


def _largest_accepted(text: str) -> Optional[int]:
    """Largest ``<N> success`` line of a ``dbx-fill.txt``, else ``None``."""
    largest: Optional[int] = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[1] != "success":
            continue
        try:
            size = int(parts[0])
        except ValueError:
            continue
        largest = size if largest is None else max(largest, size)
    return largest


def _policy_dbx_min(report: Report, lines: List[str]) -> Optional[int]:
    """The policy's required minimum dbx size, or ``None`` when it cannot be
    read (appending a note so callers can WARN — the dbx size then cannot be
    judged against a requirement)."""
    if report.policy is None:
        lines.append("no fwaudit policy (pass `--policy`): the dbx capacity "
                     "requirement cannot be checked.")
        return None
    try:
        data = load_policy(report.policy)
    except Exception as exc:
        lines.append("%s: %s" % (report.policy, exc))
        return None
    try:
        return dbx_min_size(data)
    except Exception as exc:
        lines.append("%s: %s" % (report.policy, exc))
        return None
