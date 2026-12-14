"""End-to-end and state-machine tests for fwaudit.

A fake ``dmidecode`` on PATH lets every test run without root or a real
dmidecode: ``read_dmi`` and ``State.run_cmd`` pick it up through subprocess.
"""

import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

from fw_audit import __version__ as fw_audit_version
from fw_audit import registry
from fw_audit import report as report_mod
from fw_audit.cli import main as cli_main
from fw_audit.state import State
from fw_audit.dmi import DmiInfo

FAKE_DMIDECODE = """#!/bin/sh
case "$1" in
  --dump-bin) echo "FAKE BINARY DMI" > "$2" ;;
  --version) echo "dmidecode fake 3.7" ;;
  *) echo "Fake SMBIOS text"; echo "manufacturer: LENOVO" ;;
esac
"""

FAKE_DMESG = """#!/bin/sh
case "$1" in
  --version) echo "dmesg fake 2.41" ;;
  *) echo "FAKE DMESG" ;;
esac
"""

FAKE_JOURNALCTL = """#!/bin/sh
case "$1" in
  -b) echo "FAKE JOURNAL BOOT $2" ;;
  --list-boots) echo "FAKE BOOTS LIST" ;;
  --since) echo "FAKE JOURNAL SINCE $2" ;;
  --version) echo "journalctl fake 259" ;;
  *) echo "FAKE JOURNAL" ;;
esac
"""

FAKE_LSHW = """#!/bin/sh
case "$1" in
  -json) echo '{"class":"system","id":"fake"}' ;;
  -version) echo "lshw fake B.02.20" ;;
  --version) echo "lshw HELP DUMP FALLTHROUGH (bug)" ;;
  *) echo "FAKE LSHW" ;;
esac
"""

FAKE_LSUSB = """#!/bin/sh
case "$1" in
  -tv) echo "FAKE LSUSB TV" ;;
  --version) echo "lsusb fake 019" ;;
  *) echo "FAKE LSUSB" ;;
esac
"""

FAKE_LSPCI = """#!/bin/sh
case "$1" in
  -vvvnn) echo "FAKE LSPCI VVVNN" ;;
  -vmm) echo "FAKE LSPCI VMM" ;;
  --version) echo "lspci fake 3.15" ;;
  *) echo "FAKE LSPCI" ;;
esac
"""

FAKE_LSCPU = """#!/bin/sh
case "$1" in
  -J) echo '{"lscpu":[]}' ;;
  --version) echo "lscpu fake 2.41" ;;
  *) echo "FAKE LSCPU" ;;
esac
"""

FAKE_FWUPDMGR = """#!/bin/sh
json=no
[ "$2" = "--json" ] && json=yes
case "$1" in
  get-devices)
    [ "$json" = yes ] && echo '{"Devices":[]}' || echo "FAKE FWUPD DEVICES" ;;
  security)
    [ "$json" = yes ] && echo '{"Hsi":{}}' || echo "FAKE FWUPD HSI" ;;
  get-bios-settings)
    [ "$json" = yes ] && echo '{"BiosSettings":[]}' || echo "FAKE FWUPD BIOS SETTINGS" ;;
  --version) echo "fwupdmgr fake 2.1.9" ;;
esac
"""

FAKE_EVMCTL = """#!/bin/sh
case "$1" in
  --version) echo "evmctl fake 1.4.0" ;;
  ima_measurement)
    echo "ima_measurement: replaying IMA log from: $2"
    echo "ima_pcr: 10 value 0x5566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566"
    echo "violations: 0"
    ;;
esac
"""

FAKE_SYSTEMD_PCRLOCK = """#!/bin/sh
case "$1" in
  log)
    [ "$2" = "--full" ] || exit 1
    echo "Didn't find component '950-shutdown' in event log." >&2
    if [ "$3" = "--json=pretty" ]; then
      echo "{"
      echo '  "eventlog": "replayed",'
      echo '  "pcrs": { "sha256": { "7": "0x11aa22bb" } }'
      echo "}"
    else
      echo "TPM2 boot event log: 123 events"
      echo "PCR 7 digest: 11aa22bbccddeeff00112233445566778899"
    fi
    ;;
  cel)
    [ "$2" = "--json=pretty" ] || exit 1
    echo "{"
    echo '  "cel": [ { "boot": 0, "seq": 1 } ]'
    echo "}"
    ;;
esac
"""

FAKE_SYSTEMD_ANALYZE = """#!/bin/sh
case "$1" in
  --version) echo "systemd-analyze fake 256" ;;
  identify-tpm2)
    if [ "$2" = "--json=pretty" ]; then
      echo "{"
      echo '  "family": "2.0",'
      echo '  "manufacturer": "IBM",'
      echo '  "vendor_string": "SW___TPM",'
      echo '  "firmware_version": "8228.293.1179648"'
      echo "}"
    else
      echo "Family Indicator: 2.0"
      echo "             Level: 0"
      echo "          Revision: 1.83"
      echo "      Manufacturer: IBM"
      echo "     Vendor String: SW___TPM"
      echo "   Vendor TPM Type: 0x1"
      echo "  Firmware Version: 8228.293.1179648"
    fi
    ;;
esac
"""

FAKE_MOKUTIL = """#!/bin/sh
case "$1" in
  --version) echo "mokutil fake 0.7.2" ;;
  --reset) echo "MOK reset request queued"; exit "${FAKE_MOKUTIL_RESET_RC:-0}" ;;
  --revoke-import)
    rc="${FAKE_MOKUTIL_REVOKE_RC:-0}"
    [ "$rc" = "0" ] && rm -f "${FWAUDIT_EFIVARS}/MokAuth-605dab50-e046-4300-abb6-3dd810dd8b23"
    echo "MOK import revoked"
    exit "$rc" ;;
  -l)
    case "$2" in
      -a) echo "FAKE MOKUTIL SUMMARY" ;;
      --pk) echo "FAKE MOKUTIL PK" ;;
      --kek) echo "FAKE MOKUTIL KEK" ;;
      --db) echo "FAKE MOKUTIL DB" ;;
      --dbx) echo "FAKE MOKUTIL DBX" ;;
      --mok) echo "FAKE MOKUTIL MOK" ;;
      --mokx) echo "FAKE MOKUTIL MOKX" ;;
      --short) echo "${FAKE_MOKUTIL_SHORT-fedoraca: 4f8a1b2c}" ;;
      *) echo "${FAKE_MOKUTIL_LIST}" ;;
    esac ;;
esac
"""

FAKE_BOOTCTL = """#!/bin/sh
# fake bootctl: --version probe; the custom-keys pivot's boot-arming
# subcommands (recorded so tests can assert they ran); bootctl status
# (default).  exit rc from $FAKE_BOOTCTL_RC.
case "$1" in
  --version)
    echo "systemd 256 (256)"
    exit 0 ;;
  set-timeout-oneshot|reboot-to-firmware|set-oneshot)
    echo "$1 $2" >> "${FAKE_BOOTCTL_VARSFILE:-/tmp/fwaudit-bootctl-vars}"
    echo "bootctl: $1 $2" ;;
  *)
    echo "Boot Loader: systemd-boot 256"
    echo "Firmware: UEFI 2.80 (American Megatrends)" ;;
esac
exit "${FAKE_BOOTCTL_RC:-0}"
"""

FAKE_SYSTEMCTL = """#!/bin/sh
# fake systemctl for --auto-reboot: records the invocation (so tests can
# assert the schedule happened with the right grace period) and mimics
# systemd's confirmation line; exit rc from $FAKE_SYSTEMCTL_RC.
echo "$@" >> "${FAKE_SYSTEMCTL_VARSFILE:-/tmp/fwaudit-systemctl-vars}"
case "$@" in
  "reboot --when="*)
    echo "Reboot scheduled, use 'systemctl reboot --when=cancel' to cancel."
    ;;
esac
exit "${FAKE_SYSTEMCTL_RC:-0}"
"""

FAKE_DBX_FILL = """#!/bin/sh
# fake dbx-fill for check-dbx-max-size: the step must export $KEY/$CRT
# (the /efi/mkosi.{key,crt} pair) — exit 9 otherwise.  apply records the
# size in $FAKE_DBX_SIZEFILE so verify/restore (called without an argument,
# as in the real tool) can report per-size failures.
[ -n "$KEY" ] && [ -n "$CRT" ] || exit 9
SIZEFILE="${FAKE_DBX_SIZEFILE:-/tmp/fwaudit-dbx-fill-size}"
case "$1" in
  apply)
    echo "$2" > "$SIZEFILE"
    for n in ${FAKE_DBX_APPLY_FAIL:-}; do [ "$n" = "$2" ] && exit 3; done
    echo "fake dbx-fill: applied $2 KiB"
    exit "${FAKE_DBX_APPLY_RC:-0}" ;;
  verify)
    size="$(cat "$SIZEFILE" 2>/dev/null)"
    for n in ${FAKE_DBX_VERIFY_FAIL:-}; do [ "$n" = "$size" ] && exit 4; done
    echo "fake dbx-fill: verify OK"
    exit "${FAKE_DBX_VERIFY_RC:-0}" ;;
  restore)
    size="$(cat "$SIZEFILE" 2>/dev/null)"
    for n in ${FAKE_DBX_RESTORE_FAIL:-}; do [ "$n" = "$size" ] && exit 5; done
    rm -f "$SIZEFILE"
    echo "fake dbx-fill: restore OK"
    exit "${FAKE_DBX_RESTORE_RC:-0}" ;;
  *) exit 6 ;;
esac
"""

FAKE_CHATTR = """#!/bin/sh
# fake chattr for restore-factory-keys: the real one needs root (or a
# filesystem that supports flags); the step's writes are driven by state,
# not by the immutable lock succeeding.
exit 0
"""

FAKE_SIGN_EFI_SIG_LIST = """#!/bin/sh
# fake sign-efi-sig-list: the restore step must export $KEY/$CRT (exit 9
# otherwise).  Copies the ESL input to the auth output and records the
# signed variable name ($5) — argv: -k KEY -c CRT VAR IN OUT — one per
# line in $FAKE_SIGN_VARSFILE, so tests can assert the restore ran and did
# so bottom-up.  Echoes envelope chatter like the real efitools tool, so
# tests can assert the step captures it into its log rather than the
# terminal.
[ -n "$KEY" ] && [ -n "$CRT" ] || exit 9
cp "$6" "$7"
echo "sign-efi-sig-list: signing $5 (fake envelope)"
echo "$5" >> "${FAKE_SIGN_VARSFILE:-/tmp/fwaudit-sign-vars}"
exit "${FAKE_SIGN_RC:-0}"
"""

FAKE_CHIPSEC_MAIN = """#!/bin/sh
# fake chipsec_main: -h probes the version; otherwise writes the -j <file>
# JSON, prints a transcript (plus an unsupported-platform line when
# $FAKE_CHIPSEC_UNSUPPORTED is set), and exits with $FAKE_CHIPSEC_RC (0).
if [ "$1" = "-h" ]; then
  echo "[CHIPSEC] Version  : 2.10.0"
  echo "usage: chipsec_main [options]"
  exit 0
fi
prev=""
for a in "$@"; do
  [ "$prev" = "-j" ] && out="$a"
  prev="$a"
done
[ -n "$out" ] && echo '{"chipsec.modules.common.bios_wp":{"result":"NotApplicable"}}' > "$out"
echo "[CHIPSEC] Version  : 2.10.0"
echo "[CHIPSEC] fake chipsec_main transcript"
[ -n "$FAKE_CHIPSEC_UNSUPPORTED" ] && \\
  echo "ERROR: Platform is not supported (Unknown Platform: VID = 0x8086, DID = 0xB000)"
exit "${FAKE_CHIPSEC_RC:-0}"
"""

FAKE_CHIPSEC_UTIL = """#!/bin/sh
# fake chipsec_util: -h probes the version; otherwise the last argument is
# the output file (spi dump <file> | mem read <addr> <size> <file>).
if [ "$1" = "-h" ]; then
  echo "[CHIPSEC] Version  : 2.10.0"
  exit 0
fi
out=""
for a in "$@"; do out="$a"; done
echo "FAKE CHIPSEC UTIL $*" > "$out"
exit 0
"""

FAKE_FWHUNT = """#!/bin/sh
# fake fwhunt_scan_analyzer.py: --help probe; scan-firmware prints a report
# (run_cmd writes it to the report file) and exits with $FAKE_FWHUNT_RC.
if [ "$1" = "--help" ]; then
  echo "Usage: fwhunt_scan_analyzer.py [OPTIONS] COMMAND [ARGS]..."
  exit 0
fi
last=""
for a in "$@"; do last="$a"; done
echo "Scanner result FAKE-RULE (variant: v1) No threat detected ($last)"
exit "${FAKE_FWHUNT_RC:-0}"
"""

FAKE_PANDOC = """#!/bin/sh
# fake pandoc for the report HTML render: records the invocation in
# $FAKE_PANDOC_ARGS, writes a placeholder to the -o target and exits with
# $FAKE_PANDOC_RC (0), so tests never depend on a real pandoc being
# installed.  A non-zero FAKE_PANDOC_RC simulates a pandoc failure.
if [ -n "$FAKE_PANDOC_ARGS" ]; then
  printf '%s\\n' "$@" >> "$FAKE_PANDOC_ARGS"
fi
out=""
prev=""
for a in "$@"; do
  [ "$prev" = "-o" ] && out="$a"
  prev="$a"
done
if [ -n "$out" ]; then
  printf '<html><body>fake pandoc</body></html>\\n' > "$out"
fi
exit "${FAKE_PANDOC_RC:-0}"
"""

FAKE_FWTS = """#!/bin/sh
# fake fwts for collect-fwts: --version probe; a run creates the results
# file at the -r path *with .log appended* (as real fwts does) and exits
# with $FAKE_FWTS_RC (the real tool exits non-zero on test failures, which
# is result data, not a step failure).
if [ "$1" = "--version" ]; then
  echo "fake fwts V26.07.00"
  exit 0
fi
prev=""
for a in "$@"; do
  [ "$prev" = "-r" ] && out="$a"
  prev="$a"
done
mkdir -p "$(dirname "$out")"
printf 'FAKE FWTS RESULTS (exit %s)\\n' "${FAKE_FWTS_RC:-0}" > "$out.log"
exit "${FAKE_FWTS_RC:-0}"
"""

FAKE_FWSETUP = """#!/bin/sh
# fake fwsetup for the uefi-configuration report section: canned 'check'
# output.  FAKE_FWSETUP_VIOLATIONS / FAKE_FWSETUP_UNKNOWN (space-separated
# option names) seed the report; FAKE_FWSETUP_UNKNOWN_VALUE adds uncovered
# values; FAKE_FWSETUP_OK sets the OK count.  FAKE_FWSETUP_ACCEPTABLE
# ('Name=val1,val2|Name2=…') attaches acceptable values to violation lines.
# The *_HPSETUP variants override those for a HpSetup.txt input, so the two
# analyzed sources can carry different violations/unknowns (for subset
# collapse tests).  When --review is passed and unknowns exist, a small
# review file is written there (the real tool refuses to overwrite one).
# FAKE_FWSETUP_RC forces a failing exit; FAKE_FWSETUP_ARGS appends each
# invocation's argv to a file (prefixed with '# check' per run) for
# assertions.
if [ -n "$FAKE_FWSETUP_ARGS" ]; then
  printf '# check\\n' >> "$FAKE_FWSETUP_ARGS"
  printf '%s\\n' "$@" >> "$FAKE_FWSETUP_ARGS"
fi
[ "$1" = "check" ] || { echo "fake fwsetup: expected 'check'" >&2; exit 2; }
shift
input="$1"
review=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --policy) policy="$2"; shift 2 ;;
    --review) review="$2"; shift 2 ;;
    *) shift ;;
  esac
done
case "$input" in
  *HpSetup*) is_hpsetup=1 ;;
  *) is_hpsetup=0 ;;
esac
if [ "$is_hpsetup" -eq 1 ]; then
  violations="${FAKE_FWSETUP_VIOLATIONS_HPSETUP:-${FAKE_FWSETUP_VIOLATIONS:-}}"
  unknowns="${FAKE_FWSETUP_UNKNOWN_HPSETUP:-${FAKE_FWSETUP_UNKNOWN:-}}"
else
  violations="${FAKE_FWSETUP_VIOLATIONS:-}"
  unknowns="${FAKE_FWSETUP_UNKNOWN:-}"
fi
nv=0; for o in $violations; do nv=$((nv+1)); done
nu=0; for o in $unknowns; do nu=$((nu+1)); done
nuu="${FAKE_FWSETUP_UNKNOWN_VALUE:-0}"
cat <<'EOF'
OPTION                                             CURRENT                                  STATUS
----------------------------------------------------------------------------------------------------
fake option                                 fake value                                       OK
EOF
printf 'Summary:\\n'
printf '  OK               %s\\n' "${FAKE_FWSETUP_OK:-10}"
[ "$nv" -gt 0 ] && printf '  VIOLATION        %s\\n' "$nv"
[ "$nu" -gt 0 ] && printf '  UNKNOWN_OPTION   %s\\n' "$nu"
[ "$nuu" -gt 0 ] && printf '  UNKNOWN_VALUE    %s\\n' "$nuu"
if [ "$nv" -gt 0 ]; then
  printf 'Violations:\\n'
  for o in $violations; do
    acc=
    if [ -n "$FAKE_FWSETUP_ACCEPTABLE" ]; then
      _line=$(printf '%s\\n' "$FAKE_FWSETUP_ACCEPTABLE" | tr '|' '\\n' | sed -n "s/^$o=//p")
      [ -n "$_line" ] && acc="   [acceptable: $_line]"
    fi
    printf '  %s: On%s\\n' "$o" "$acc"
  done
fi
if [ -n "$review" ] && [ "$((nu + nuu))" -gt 0 ]; then
  {
    printf '{\\n  "version": 1,\\n  "review": {\\n'
    first=1
    for o in $unknowns; do
      [ "$first" -eq 1 ] || printf ',\\n'
      first=0
      printf '    "%s": {"current": "Off", "unknown": ["On", "Off"]}' "$o"
    done
    printf '\\n  }\\n}\\n'
  } > "$review"
  echo "fake fwsetup: review ($nu entries) written to $review" >&2
else
  echo "fake fwsetup: no unknown options; no review file written" >&2
fi
exit "${FAKE_FWSETUP_RC:-0}"
"""


def run_cli(argv, root):
    """Run the CLI against ``root``; returns (rc, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli_main(argv + ["--root", str(root)])
    return rc, out.getvalue(), err.getvalue()


def _pop_env(name, old):
    if old is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = old


def _pop_section(name):
    """Drop a test-only report section from the shared registry."""
    report_mod.SECTIONS.pop(name, None)


def _rm(*paths):
    """Unlink ``paths`` if they still exist (steps may have consumed them)."""
    for p in paths:
        try:
            os.unlink(p)
        except OSError:
            pass


def hpsetup_bytes(product, *, bom=True, blank=False, crlf=True, utf16=True):
    """HpSetup.txt bytes naming ``product`` (encoding / layout variants)."""
    lines = ["Product Name"]
    if blank:
        lines.append("")                # empty second line -> value on line 3
    lines.append("\t" + product)
    text = ("\r\n" if crlf else "\n").join(lines) + ("\r\n" if crlf else "\n")
    if utf16:
        body = text.encode("utf-16le")
        return (b"\xff\xfe" + body) if bom else body
    body = text.encode("utf-8")
    return (b"\xef\xbb\xbf" + body) if bom else body


class FwauditTestCase(unittest.TestCase):
    """Fake DMI: a fake sysfs tree ($FWAUDIT_DMI_SYSFS) for the identity and
    a fake dmidecode on PATH for the collect-dmi dumps."""

    @classmethod
    def setUpClass(cls):
        # identity source: /sys/class/dmi/id substitute
        cls._dmi = tempfile.mkdtemp(prefix="fwaudit-dmi-")
        cls.addClassCleanup(shutil.rmtree, cls._dmi)
        for name, value in {
            "sys_vendor": "LENOVO",
            "product_name": "20UGS45F00",
            "product_version": "ThinkPad X13 Gen 1",
            "bios_version": "R1CET85W(1.54)",
            "product_uuid": "8aaaa84c-3295-11b2-a85c-9edb9747a380",
        }.items():
            with open(os.path.join(cls._dmi, name), "w") as fh:
                fh.write(value)
        cls._old_dmi = os.environ.get("FWAUDIT_DMI_SYSFS")
        os.environ["FWAUDIT_DMI_SYSFS"] = cls._dmi
        cls.addClassCleanup(_pop_env, "FWAUDIT_DMI_SYSFS", cls._old_dmi)

        # collect-tpm: fake IMA runtime measurements + systemd TPM2-measure
        # log (each overridable), and a fake systemd-pcrlock path (the real
        # one lives under /usr/lib/systemd, not on PATH).
        cls._ima_eventlog = tempfile.NamedTemporaryFile(
            prefix="fwaudit-ima-", suffix=".bin", delete=False)
        cls._ima_eventlog.write(b"FAKE IMA BINARY EVENTLOG\n")
        cls._ima_eventlog.close()
        cls.addClassCleanup(os.unlink, cls._ima_eventlog.name)
        cls._ima_ascii = tempfile.NamedTemporaryFile(
            prefix="fwaudit-ima-", suffix=".txt", delete=False)
        cls._ima_ascii.write(b"FAKE IMA ASCII EVENTLOG\n")
        cls._ima_ascii.close()
        cls.addClassCleanup(os.unlink, cls._ima_ascii.name)
        cls._tpm2_measure = tempfile.NamedTemporaryFile(
            prefix="fwaudit-tpm2-", suffix=".log", delete=False)
        cls._tpm2_measure.write(b"FAKE TPM2 MEASURE LOG\n")
        cls._tpm2_measure.close()
        cls.addClassCleanup(os.unlink, cls._tpm2_measure.name)
        cls._old_ima = os.environ.get("FWAUDIT_IMA_EVENTLOG")
        os.environ["FWAUDIT_IMA_EVENTLOG"] = cls._ima_eventlog.name
        cls.addClassCleanup(_pop_env, "FWAUDIT_IMA_EVENTLOG", cls._old_ima)
        cls._old_ascii = os.environ.get("FWAUDIT_IMA_ASCII")
        os.environ["FWAUDIT_IMA_ASCII"] = cls._ima_ascii.name
        cls.addClassCleanup(_pop_env, "FWAUDIT_IMA_ASCII", cls._old_ascii)
        cls._old_tm = os.environ.get("FWAUDIT_TPM2_MEASURE_LOG")
        os.environ["FWAUDIT_TPM2_MEASURE_LOG"] = cls._tpm2_measure.name
        cls.addClassCleanup(_pop_env, "FWAUDIT_TPM2_MEASURE_LOG",
                            cls._old_tm)

        # init also snapshots the CPU family from /proc/cpuinfo
        cls._cpuinfo = tempfile.NamedTemporaryFile(prefix="fwaudit-cpu-",
                                                   suffix=".info", delete=False)
        cls._cpuinfo.write(b"processor\t: 0\n"
                           b"vendor_id\t: GenuineIntel\n")
        cls._cpuinfo.close()
        cls.addClassCleanup(os.unlink, cls._cpuinfo.name)
        cls._old_cpu = os.environ.get("FWAUDIT_CPUINFO")
        os.environ["FWAUDIT_CPUINFO"] = cls._cpuinfo.name
        cls.addClassCleanup(_pop_env, "FWAUDIT_CPUINFO", cls._old_cpu)

        # collect-hp-attributes: point at a report file that does not exist,
        # so the default run on the non-HP fixture is a clean no-op.
        cls._hpsetup_dir = tempfile.mkdtemp(prefix="fwaudit-hpsetup-")
        cls.addClassCleanup(shutil.rmtree, cls._hpsetup_dir)
        cls._old_hpsetup = os.environ.get("FWAUDIT_HPSETUP")
        os.environ["FWAUDIT_HPSETUP"] = os.path.join(cls._hpsetup_dir,
                                                     "HpSetup.txt")
        cls.addClassCleanup(_pop_env, "FWAUDIT_HPSETUP", cls._old_hpsetup)

        # collect-efivars: a fake (empty) efivarfs source directory, so the
        # default run mirrors nothing; the efivars tests populate it.
        cls._efivars = tempfile.mkdtemp(prefix="fwaudit-efivars-")
        cls.addClassCleanup(shutil.rmtree, cls._efivars)
        cls._old_efivars = os.environ.get("FWAUDIT_EFIVARS")
        os.environ["FWAUDIT_EFIVARS"] = cls._efivars
        cls.addClassCleanup(_pop_env, "FWAUDIT_EFIVARS", cls._old_efivars)

        # check-dbx-max-size and restore-factory-keys sign with the custom
        # pair: real (empty) files so the steps' existence preflight passes;
        # the fakes check $KEY/$CRT are set, not the contents.
        cls._signkey = tempfile.NamedTemporaryFile(prefix="fwaudit-key-",
                                                   delete=False)
        cls._signcrt = tempfile.NamedTemporaryFile(prefix="fwaudit-crt-",
                                                   delete=False)
        cls.addClassCleanup(os.unlink, cls._signkey.name)
        cls.addClassCleanup(os.unlink, cls._signcrt.name)
        cls._old_dbx_key = os.environ.get("FWAUDIT_DBX_KEY")
        os.environ["FWAUDIT_DBX_KEY"] = cls._signkey.name
        cls.addClassCleanup(_pop_env, "FWAUDIT_DBX_KEY", cls._old_dbx_key)
        cls._old_dbx_crt = os.environ.get("FWAUDIT_DBX_CRT")
        os.environ["FWAUDIT_DBX_CRT"] = cls._signcrt.name
        cls.addClassCleanup(_pop_env, "FWAUDIT_DBX_CRT", cls._old_dbx_crt)

        # the custom-keys switch (manual steps): a fake ESP; loader files and
        # the SetupMode variable only exist when a test creates them.
        cls._esp = tempfile.mkdtemp(prefix="fwaudit-esp-")
        cls.addClassCleanup(shutil.rmtree, cls._esp)
        cls._old_esp = os.environ.get("FWAUDIT_ESP")
        os.environ["FWAUDIT_ESP"] = cls._esp
        cls.addClassCleanup(_pop_env, "FWAUDIT_ESP", cls._old_esp)

        # analyze-firmware: an (empty) FwHunt rules directory, so the default
        # run on the Intel fixture can scan the fake firmware dump.
        cls._fwhunt_rules = tempfile.mkdtemp(prefix="fwaudit-fwhunt-rules-")
        cls.addClassCleanup(shutil.rmtree, cls._fwhunt_rules)
        cls._old_fwhunt = os.environ.get("FWAUDIT_FWHUNT_RULES")
        os.environ["FWAUDIT_FWHUNT_RULES"] = cls._fwhunt_rules
        cls.addClassCleanup(_pop_env, "FWAUDIT_FWHUNT_RULES", cls._old_fwhunt)

        # collect-dmi dumps (dmidecode --dump-bin / full text)
        cls._bindir = tempfile.mkdtemp(prefix="fwaudit-bin-")
        cls.addClassCleanup(shutil.rmtree, cls._bindir)
        for name, code in (("dmidecode", FAKE_DMIDECODE),
                           ("dmesg", FAKE_DMESG),
                           ("journalctl", FAKE_JOURNALCTL),
                           ("lshw", FAKE_LSHW),
                           ("lsusb", FAKE_LSUSB),
                           ("lspci", FAKE_LSPCI),
                           ("lscpu", FAKE_LSCPU),
                           ("fwupdmgr", FAKE_FWUPDMGR),
                           ("evmctl", FAKE_EVMCTL),
                           ("systemd-pcrlock", FAKE_SYSTEMD_PCRLOCK),
                           ("systemd-analyze", FAKE_SYSTEMD_ANALYZE),
                           ("mokutil", FAKE_MOKUTIL),
                           ("bootctl", FAKE_BOOTCTL),
                           ("systemctl", FAKE_SYSTEMCTL),
                           ("dbx-fill", FAKE_DBX_FILL),
                           ("chattr", FAKE_CHATTR),
                           ("sign-efi-sig-list", FAKE_SIGN_EFI_SIG_LIST),
                           ("chipsec_main", FAKE_CHIPSEC_MAIN),
                           ("chipsec_util", FAKE_CHIPSEC_UTIL),
                           ("fwhunt_scan_analyzer.py", FAKE_FWHUNT),
                           ("fwts", FAKE_FWTS),
                           ("pandoc", FAKE_PANDOC),
                           ("fwsetup", FAKE_FWSETUP)): 
            fake = os.path.join(cls._bindir, name)
            with open(fake, "w") as fh:
                fh.write(code)
            os.chmod(fake, os.stat(fake).st_mode
                     | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        cls._old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = cls._bindir + os.pathsep + cls._old_path
        cls.addClassCleanup(os.environ.__setitem__, "PATH", cls._old_path)
        # systemd-pcrlock: point the step at the fake regardless of whether
        # /usr/lib/systemd/systemd-pcrlock exists on this host.
        cls._old_pcrlock = os.environ.get("FWAUDIT_PCRLOCK")
        os.environ["FWAUDIT_PCRLOCK"] = os.path.join(cls._bindir,
                                                     "systemd-pcrlock")
        cls.addClassCleanup(_pop_env, "FWAUDIT_PCRLOCK", cls._old_pcrlock)

    def setUp(self):
        self._root = tempfile.mkdtemp(prefix="fwaudit-root-")
        self.addCleanup(shutil.rmtree, self._root)
        # check-dbx-max-size sleeps one second after each restore to keep
        # signed writes off the same timestamp tick; tests zero the wait
        old_settle = os.environ.get("FWAUDIT_DBX_SETTLE")
        os.environ["FWAUDIT_DBX_SETTLE"] = "0"
        self.addCleanup(_pop_env, "FWAUDIT_DBX_SETTLE", old_settle)

    # -- helpers --------------------------------------------------------------

    def dmi(self):
        return DmiInfo("LENOVO", "20UGS45F00", "ThinkPad X13 Gen 1",
                       "R1CET85W(1.54)", "8aaaa84c-3295-11b2-a85c-9edb9747a380")

    def host_dir(self):
        return os.path.join(self._root, "LENOVO", "20UGS45F00_ThinkPad_X13_Gen_1")

    def manifest(self):
        path = os.path.join(self.host_dir(), "state", "manifest.json")
        if not os.path.exists(path):
            return None
        with open(path) as fh:
            return json.load(fh)

    def read_file(self, rel):
        with open(os.path.join(self.host_dir(), rel)) as fh:
            return fh.read()

    # -- custom-keys-switch fixtures -----------------------------------------

    def set_setup_mode(self, on=True):
        """Write (or clear) the firmware SetupMode variable in the efivars fixture."""
        var = os.path.join(self._efivars,
                           "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        with open(var, "wb") as fh:
            fh.write(b"\x07\x00\x00\x00" + (b"\x01" if on else b"\x00"))
        self.addCleanup(_rm, var)

    def set_secure_boot_enrolled(self):
        """Post-enrollment fake efivars: SecureBoot=1, SetupMode=0.

        What the machine reports once the custom keys are enrolled from
        systemd-boot's menu: Secure Boot enforcing, platform out of Setup
        Mode.  check-secure-boot must see this when the pivot is complete.
        """
        for name, payload in {
            "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": b"\x01",
            "SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c": b"\x00",
        }.items():
            var = os.path.join(self._efivars, name)
            with open(var, "wb") as fh:
                fh.write(b"\x07\x00\x00\x00" + payload)
            self.addCleanup(_rm, var)

    def maybe_enroll_after_pivot(self):
        """Between finish-custom-keys-switch and check-secure-boot, flip the
        fake efivars to the post-enrollment state, like the operator does at
        the systemd-boot menu during the state machine's simulated reboot."""
        if getattr(self, "_enrolled_after_pivot", False):
            return
        done = os.path.join(self.host_dir(), "state", "done")
        if (os.path.exists(os.path.join(done, "finish-custom-keys-switch"))
                and not os.path.exists(
                    os.path.join(done, "check-secure-boot"))):
            self.set_secure_boot_enrolled()
            self._enrolled_after_pivot = True

    def bootctl_vars(self):
        """Point $FAKE_BOOTCTL_VARSFILE at an isolated file and return it."""
        path = os.path.join(self._root, "bootctl-vars")
        old = os.environ.get("FAKE_BOOTCTL_VARSFILE")
        os.environ["FAKE_BOOTCTL_VARSFILE"] = path
        self.addCleanup(_pop_env, "FAKE_BOOTCTL_VARSFILE", old)
        return path

    def read_bootctl_vars(self, path):
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return fh.read().splitlines()

    def systemctl_vars(self):
        """Point $FAKE_SYSTEMCTL_VARSFILE at an isolated file and return it."""
        path = os.path.join(self._root, "systemctl-vars")
        old = os.environ.get("FAKE_SYSTEMCTL_VARSFILE")
        os.environ["FAKE_SYSTEMCTL_VARSFILE"] = path
        self.addCleanup(_pop_env, "FAKE_SYSTEMCTL_VARSFILE", old)
        return path

    def read_systemctl_vars(self, path):
        if not os.path.exists(path):
            return []
        with open(path) as fh:
            return fh.read().splitlines()

    def fake_env(self, name, value):
        """Set a FAKE_* environment variable for this test, restoring it after."""
        old = os.environ.get(name)
        os.environ[name] = value
        self.addCleanup(_pop_env, name, old)

    def fwsetup_args(self):
        """Point $FAKE_FWSETUP_ARGS at an isolated file and return it."""
        path = os.path.join(self._root, "fwsetup-args")
        old = os.environ.get("FAKE_FWSETUP_ARGS")
        os.environ["FAKE_FWSETUP_ARGS"] = path
        self.addCleanup(_pop_env, "FAKE_FWSETUP_ARGS", old)
        return path

    def read_fwsetup_args(self, path):
        if not os.path.exists(path):
            return None
        with open(path) as fh:
            return fh.read().splitlines()

    def esp(self, *rel):
        return os.path.join(self._esp, *rel)

    def loader_files(self):
        """Create a fake shim + systemd-boot under the ESP fixture."""
        shim = self.esp("EFI", "BOOT", "BOOTX64.EFI")
        systemd = self.esp("EFI", "systemd", "systemd-bootx64.efi")
        os.makedirs(os.path.dirname(shim), exist_ok=True)
        os.makedirs(os.path.dirname(systemd), exist_ok=True)
        with open(shim, "w") as fh:
            fh.write("FAKE SHIM")
        with open(systemd, "w") as fh:
            fh.write("FAKE SYSTEMD-BOOT")
        for path in (shim, systemd, shim + ".back"):
            if os.path.exists(path):
                self.addCleanup(os.unlink, path)
        return shim, systemd

    def set_mokauth(self, present=True):
        """Write (or clear) the MokAuth efivar: "a MOK switch is armed"."""
        var = os.path.join(self._efivars,
                           "MokAuth-605dab50-e046-4300-abb6-3dd810dd8b23")
        if present and not os.path.exists(var):
            with open(var, "wb") as fh:
                fh.write(b"\x07\x00\x00\x00\x01")
            self.addCleanup(_rm, var)
        elif not present and os.path.exists(var):
            os.unlink(var)

    def pivot_ready(self):
        """Arm the fake ESP/efivars so the whole pivot chain can succeed."""
        self.set_setup_mode()
        self.loader_files()

    def run_to_completion(self):
        """Run the whole audit — pivot reboots and the rest — to completion.

        A plain 'run' stops at prepare-custom-keys-switch (the first reboot
        point); resume with 'next' like an operator would until "audit
        complete".  Returns the (rc, out, err) of the last command.
        """
        self.pivot_ready()
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0, err)
        for _ in range(12):
            if "audit complete" in err:
                break
            self.maybe_enroll_after_pivot()
            rc, out, err = run_cli(["next"], self._root)
            self.assertEqual(rc, 0, err)
        return rc, out, err


class CliEndToEndTest(FwauditTestCase):
    def test_init_creates_scaffolding_and_manifest(self):
        rc, out, err = run_cli(["init"], self._root)
        self.assertEqual(rc, 0)
        host = self.host_dir()
        for rel in ("state/manifest.json", "state/current",
                    "state/done/init", "logs/steps/init.log",
                    "logs/fwaudit.log"):
            self.assertTrue(os.path.exists(os.path.join(host, rel)), rel)
        for rel in ("hardware", "bios", "logs", "logs/steps", "state/done"):
            self.assertTrue(os.path.isdir(os.path.join(host, rel)), rel)
        # init is pure scaffolding: the dumps belong to the next step
        self.assertFalse(os.path.exists(os.path.join(host, "hardware/dmidecode.bin")))
        self.assertFalse(os.path.exists(os.path.join(host, "hardware/dmidecode.txt")))
        m = self.manifest()
        self.assertEqual(m["dmi"]["manufacturer"], "LENOVO")
        self.assertEqual(m["dmi"]["bios_version"], "R1CET85W(1.54)")
        # the CPU family is recorded for the future chipsec steps
        self.assertEqual(m["cpu"], {"vendor_id": "GenuineIntel",
                                    "vendor": "Intel"})
        # system-uuid is part of the identity but NOT of the directory path
        self.assertEqual(m["dmi"]["system_uuid"],
                         "8aaaa84c-3295-11b2-a85c-9edb9747a380")
        self.assertNotIn("8aaaa84c", self.host_dir())
        # collect-system-logs-before is now the pending step (right after init)
        self.assertEqual(self.read_file("state/current").strip(),
                         "collect-system-logs-before")
        # logs/fwaudit.log is an append-only trace of the terminal output,
        # including the pre-init lines buffered before the tree existed.
        term = self.read_file("logs/fwaudit.log")
        self.assertIn("[fwaudit] init: collect machine identity", term)
        self.assertIn("[fwaudit] init: OK", term)
        # the runner writes exactly one delimiter header per run
        step_log = self.read_file("logs/steps/init.log")
        self.assertEqual(step_log.count("run init ==="), 1)
        self.assertEqual(step_log.count("exit 0 ==="), 1)

    def test_run_and_next_update_manifest_updated(self):
        # 'updated' means "last run activity", not the init time: every
        # 'next'/'run' stamps the manifest again (created stays put).
        run_cli(["init"], self._root)
        path = os.path.join(self.host_dir(), "state", "manifest.json")
        with open(path) as fh:
            base = json.load(fh)

        def freeze(updated):
            data = dict(base)
            data["updated"] = updated
            with open(path, "w") as fh:
                json.dump(data, fh)

        freeze("2000-01-01T00:00:00+00:00")
        rc, out, err = run_cli(["next"], self._root)   # collect-system-logs-before
        self.assertEqual(rc, 0, err)
        m = self.manifest()
        self.assertGreater(m["updated"], "2000-01-01T00:00:00+00:00")
        self.assertEqual(m["created"], base["created"])

        freeze("2000-01-01T00:00:00+00:00")
        rc, out, err = run_cli(["run", "collect-dmi"], self._root)
        self.assertEqual(rc, 0, err)
        m = self.manifest()
        self.assertGreater(m["updated"], "2000-01-01T00:00:00+00:00")
        self.assertEqual(m["created"], base["created"])

        # the file still parses and keeps the other identity fields
        self.assertEqual(m["dmi"]["manufacturer"], "LENOVO")

    def test_version_is_single_sourced_from_mkosi_version(self):
        # bumping the version touches only <repo>/mkosi.version; the package
        # derives __version__ from it (fw_audit/VERSION and the installed
        # metadata are the fallbacks for pip-installed copies).
        repo_version = (Path(__file__).resolve().parents[2]
                        / "mkosi.version").read_text().strip()
        self.assertEqual(fw_audit_version, repo_version)

    def test_run_collects_dmi_dumps(self):
        # the whole audit — custom-keys pivot and its two reboots included
        rc, out, err = self.run_to_completion()
        self.assertEqual(rc, 0)
        self.assertIn("audit complete", err)
        host = self.host_dir()
        self.assertIn("FAKE BINARY DMI", self.read_file("hardware/dmidecode.bin"))
        self.assertIn("SMBIOS", self.read_file("hardware/dmidecode.txt"))
        self.assertEqual(self.read_file("state/current").strip(), "done")
        self.assertTrue(os.path.exists(os.path.join(host, "state/done/init")))
        self.assertTrue(os.path.exists(os.path.join(host, "state/done/collect-dmi")))
        # each step logged exactly one delimiter pair
        for name in ("init", "collect-system-logs-before", "collect-dmi",
                     "collect-hardware", "collect-fwupd",
                     "collect-factory-keys", "collect-hp-attributes",
                     "collect-efivars", "collect-tpm",
                     "collect-chipsec",
                     "dump-firmware", "analyze-firmware",
                     "prepare-custom-keys-switch", "finish-custom-keys-switch",
                     "check-no-shim", "collect-custom-keys",
                     "check-dbx-max-size", "restore-shim",
                     "restore-factory-keys",
                     "collect-system-logs-after"):
            log = self.read_file("logs/steps/%s.log" % name)
            self.assertEqual(log.count("run %s ===" % name), 1, name)
            self.assertEqual(log.count("exit 0 ==="), 1, name)

    def test_run_collects_system_logs(self):
        rc, out, err = self.run_to_completion()
        self.assertEqual(rc, 0)
        # before/after: each snapshot's dmesg + current-boot journal
        self.assertEqual(self.read_file("logs/dmesg-before.txt"), "FAKE DMESG\n")
        self.assertEqual(self.read_file("logs/journal-before.txt"), "FAKE JOURNAL BOOT 0\n")
        self.assertEqual(self.read_file("logs/dmesg-after.txt"), "FAKE DMESG\n")
        self.assertEqual(self.read_file("logs/journal-after.txt"), "FAKE JOURNAL BOOT 0\n")
        # after: boot index + the whole audit window since the before step
        self.assertEqual(self.read_file("logs/journal-boots.txt"), "FAKE BOOTS LIST\n")
        audit = self.read_file("logs/journal-audit.txt")
        self.assertIn("FAKE JOURNAL SINCE", audit)
        marker = json.loads(self.read_file("state/system-logs.json"))
        self.assertIn(marker["before"], audit)   # window bounded by the -before step
        self.assertEqual(self.read_file("state/current").strip(), "done")

    def test_after_without_before_skips_audit_window(self):
        # --force lets the -after step run alone (no marker yet, no audit window)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "collect-system-logs-after", "--force"],
                               self._root)
        self.assertEqual(rc, 0)
        host = self.host_dir()
        self.assertTrue(os.path.exists(os.path.join(host, "logs", "journal-after.txt")))
        self.assertFalse(os.path.exists(os.path.join(host, "logs", "journal-audit.txt")))
        self.assertFalse(os.path.exists(os.path.join(host, "state", "system-logs.json")))

    def test_run_collects_hardware_reference(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        # text dumps, the hardware reference command set
        self.assertEqual(self.read_file("hardware/lshw.txt"), "FAKE LSHW\n")
        self.assertEqual(self.read_file("hardware/lsusb.txt"), "FAKE LSUSB\n")
        self.assertEqual(self.read_file("hardware/lspci.txt"), "FAKE LSPCI\n")
        # lspci -vvvnn stays in its own file, not concatenated into lspci.txt
        self.assertEqual(self.read_file("hardware/lspci-verbose.txt"),
                         "FAKE LSPCI VVVNN\n")
        self.assertEqual(self.read_file("hardware/lscpu.txt"), "FAKE LSCPU\n")
        # machine-readable variants where the tool supports them
        self.assertEqual(self.read_file("hardware/lshw.json"),
                         '{"class":"system","id":"fake"}\n')
        self.assertEqual(self.read_file("hardware/lscpu.json"), '{"lscpu":[]}\n')
        self.assertEqual(self.read_file("hardware/lspci-vmm.txt"),
                         "FAKE LSPCI VMM\n")
        self.assertEqual(self.read_file("hardware/lsusb-tv.txt"), "FAKE LSUSB TV\n")

    def test_run_collects_fwupd(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        # text dumps + --json variants, all under bios/
        self.assertEqual(self.read_file("bios/fwupd-devices.txt"),
                         "FAKE FWUPD DEVICES\n")
        self.assertEqual(self.read_file("bios/fwupd-devices.json"),
                         '{"Devices":[]}\n')
        self.assertEqual(self.read_file("bios/fwupd-hsi.txt"), "FAKE FWUPD HSI\n")
        self.assertEqual(self.read_file("bios/fwupd-hsi.json"), '{"Hsi":{}}\n')
        self.assertEqual(self.read_file("bios/firmware-attributes.txt"),
                         "FAKE FWUPD BIOS SETTINGS\n")
        self.assertEqual(self.read_file("bios/firmware-attributes.json"),
                         '{"BiosSettings":[]}\n')

    def test_run_collects_secure_boot_keys(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        # factory keys: one mokutil -l --<key> listing per key, plus the
        # -l -a --short summary (the certificate-named listing)
        for name, key in {"pk": "PK", "kek": "KEK", "db": "DB", "dbx": "DBX",
                          "mok": "MOK", "mokx": "MOKX"}.items():
            self.assertEqual(
                self.read_file("bios/factory_keys/%s.txt" % name),
                "FAKE MOKUTIL %s\n" % key, name)
        self.assertEqual(self.read_file("bios/factory_keys/summary.txt"),
                         "FAKE MOKUTIL SUMMARY\n")

    def test_run_collects_hp_attributes(self):
        # UTF-16LE report (BOM, CRLF, value right after the option name)
        path = os.path.join(self._hpsetup_dir, "HpSetup.txt")
        with open(path, "wb") as fh:
            fh.write(hpsetup_bytes("20UGS45F00"))   # the fixture's product
        self.addCleanup(os.unlink, path)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        archived = os.path.join(self.host_dir(), "bios", "HpSetup.txt")
        self.assertTrue(os.path.exists(archived))
        with open(archived, "rb") as fh:
            self.assertEqual(fh.read(), hpsetup_bytes("20UGS45F00"))

    def test_hp_report_wrong_product_fails(self):
        path = os.path.join(self._hpsetup_dir, "HpSetup.txt")
        with open(path, "wb") as fh:
            fh.write(hpsetup_bytes("20UGS45F99"))   # some other machine
        self.addCleanup(os.unlink, path)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 1)                     # the step fails, stays pending
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "HpSetup.txt")))
        # the error message carries the identity plus copy-pastable commands
        self.assertIn("does not list this machine", err)
        self.assertIn("DMI product name   : 20UGS45F00", err)
        self.assertIn("HpSetup.txt reports: 20UGS45F99", err)
        self.assertIn("rm %s" % path, err)
        self.assertIn("mv %s %s" % (path, os.path.join(
            self.host_dir(), "bios", "HpSetup.txt")), err)
        # the failed step stays pending for 'next' to retry after the fix
        self.assertEqual(self.read_file("state/current").strip(),
                         "collect-hp-attributes")

    def test_hp_report_without_product_name_fails(self):
        path = os.path.join(self._hpsetup_dir, "HpSetup.txt")
        with open(path, "wb") as fh:
            fh.write(b"Network Secure Boot\r\n\tDisabled\r\n")  # no Product Name
        self.addCleanup(os.unlink, path)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("no Product Name entry found", err)
        self.assertIn("rm %s" % path, err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "HpSetup.txt")))

    def test_run_collects_efivars(self):
        # fake variables, raw efivarfs layout (4-byte LE attributes + payload)
        boot = os.path.join(self._efivars,
                            "BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        dbx = os.path.join(self._efivars,
                           "dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f")
        with open(boot, "wb") as fh:
            fh.write(b"\x07\x00\x00\x00\x01\x00\x02\x00")
        with open(dbx, "wb") as fh:
            fh.write(b"\x07\x00\x00\x00deadbeef")
        self.addCleanup(os.unlink, boot)
        self.addCleanup(os.unlink, dbx)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        efivars = os.path.join(self.host_dir(), "bios", "efivars")
        for var, content in ((boot, b"\x07\x00\x00\x00\x01\x00\x02\x00"),
                             (dbx, b"\x07\x00\x00\x00deadbeef")):
            with open(os.path.join(efivars, os.path.basename(var)), "rb") as fh:
                self.assertEqual(fh.read(), content, var)   # byte-verbatim

    @unittest.skipIf(os.geteuid() == 0, "root can read mode-000 files")
    def test_efivars_unreadable_fails_step(self):
        pk = os.path.join(self._efivars,
                          "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        with open(pk, "wb") as fh:
            fh.write(b"\x07\x00\x00\x00pkdata")
        os.chmod(pk, 0)                         # unreadable -> step fails
        self.addCleanup(os.unlink, pk)
        run_cli(["init"], self._root)
        # isolate collect-efivars: collect-factory-keys (earlier in the chain)
        # reads the same PK and would fail the whole 'run' first
        rc, out, err = run_cli(["run", "collect-efivars", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("could not be read", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "efivars",
            "PK-8be4df61-93ca-11d2-aa0d-00e098032b8c")))

    def test_efivars_missing_fails_step(self):
        os.environ["FWAUDIT_EFIVARS"] = os.path.join(self._efivars, "absent")
        self.addCleanup(_pop_env, "FWAUDIT_EFIVARS", self._efivars)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("efivarfs", err)

    def test_run_collects_tpm(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        # raw IMA + systemd measurement sources preserved verbatim
        self.assertEqual(self.read_file("bios/ima_eventlog.bin"),
                         "FAKE IMA BINARY EVENTLOG\n")
        self.assertEqual(self.read_file("bios/ima_eventlog.txt"),
                         "FAKE IMA ASCII EVENTLOG\n")
        self.assertEqual(self.read_file("bios/tpm2-measure.log"),
                         "FAKE TPM2 MEASURE LOG\n")
        # evmctl replays the IMA log into the PCRs
        recompute = self.read_file("bios/recompute_ima.txt")
        self.assertIn("IMA log from", recompute)
        self.assertIn("violations: 0", recompute)
        # systemd-pcrlock: full log (text + JSON) and the CEL JSON
        self.assertIn("TPM2 boot event log", self.read_file("bios/systemd-pcrlock.txt"))
        self.assertEqual(json.loads(self.read_file("bios/systemd-pcrlock.json")),
                         {"eventlog": "replayed", "pcrs": {"sha256": {"7": "0x11aa22bb"}}})
        self.assertEqual(json.loads(self.read_file("bios/tpm2-unified-cel-log.json")),
                         {"cel": [{"boot": 0, "seq": 1}]})
        # the JSON captures are stdout-only: the tools' stderr diagnostics
        # (systemd-pcrlock's unmatched-record lines) stay in the step log
        # and never taint the structured files
        log = self.read_file("logs/steps/collect-tpm.log")
        self.assertIn("Didn't find component '950-shutdown'", log)
        for name in ("systemd-pcrlock.json", "tpm2-unified-cel-log.json"):
            self.assertNotIn("Didn't find component",
                             self.read_file("bios/" + name))
        # TPM identity, text + JSON (replaces the old tpm2-info.txt/nature)
        identity = self.read_file("bios/tpm-identity.txt")
        self.assertIn("Family Indicator: 2.0", identity)
        self.assertIn("Manufacturer: IBM", identity)
        self.assertEqual(json.loads(self.read_file("bios/tpm-identity.json")),
                         {"family": "2.0", "manufacturer": "IBM",
                          "vendor_string": "SW___TPM",
                          "firmware_version": "8228.293.1179648"})
        # the redundant tpm2-info (tpm2_getcap + nature) is no longer produced
        for stale in ("tpm2-info.txt", "tpm_eventlog.bin", "tpm_eventlog.txt",
                      "tpm_pcr.txt", "tpm_recompute.txt"):
            self.assertFalse(os.path.exists(
                os.path.join(self.host_dir(), "bios", stale)), stale)
        # the commands and their exit codes are in the step log
        log = self.read_file("logs/steps/collect-tpm.log")
        self.assertIn("$ evmctl ima_measurement", log)
        self.assertIn("systemd-pcrlock log --full", log)
        self.assertIn("systemd-analyze identify-tpm2", log)

    def test_run_collects_chipsec(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        # structured per-module results + human-readable transcript
        self.assertEqual(json.loads(self.read_file("bios/chipsec.json")),
                         {"chipsec.modules.common.bios_wp":
                          {"result": "NotApplicable"}})
        self.assertIn("fake chipsec_main transcript",
                      self.read_file("bios/chipsec.txt"))

    def test_chipsec_nonzero_exit_is_data_not_failure(self):
        # chipsec routinely exits non-zero (e.g. 0x10 EXCEPTION on AMD);
        # the collection itself succeeded, so the audit must not stop.
        os.environ["FAKE_CHIPSEC_RC"] = "16"
        self.addCleanup(_pop_env, "FAKE_CHIPSEC_RC", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(self.host_dir(), "bios",
                                                    "chipsec.json")))
        self.assertIn("exited 16", self.read_file("logs/steps/collect-chipsec.log"))

    def test_chipsec_unsupported_platform_warns(self):
        # "Platform is not supported" in the transcript: the step warns (the
        # results are untrustworthy) but still succeeds — data was collected.
        os.environ["FAKE_CHIPSEC_UNSUPPORTED"] = "1"
        self.addCleanup(_pop_env, "FAKE_CHIPSEC_UNSUPPORTED", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("Platform is not supported",
                      self.read_file("bios/chipsec.txt"))
        self.assertIn("WARNING: ERROR: Platform is not supported", err)
        self.assertIn("# platform unsupported: ERROR: Platform is not supported",
                      self.read_file("logs/steps/collect-chipsec.log"))

    def test_chipsec_missing_binary_hard_fails(self):
        run_cli(["init"], self._root)
        os.environ["PATH"] = self._hpsetup_dir     # no chipsec_main anywhere
        self.addCleanup(os.environ.__setitem__, "PATH",
                        self._bindir + os.pathsep + self._old_path)
        rc, out, err = run_cli(["run", "collect-chipsec", "--force"], self._root)
        self.assertEqual(rc, 127)                  # mkosi packaging bug

    # -- dump-firmware / analyze-firmware ------------------------------------

    def _amd_cpuinfo(self):
        path = tempfile.NamedTemporaryFile(prefix="fwaudit-cpu-amd-",
                                           suffix=".info", delete=False)
        path.write(b"vendor_id\t: AuthenticAMD\n")
        path.close()
        self.addCleanup(os.unlink, path.name)
        return path.name

    def test_run_dumps_firmware_intel(self):
        # the fixture's cpu.vendor is Intel (GenuineIntel): spi dump path
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        image = "bios/spibios_chipsec_vR1CET85W(1.54).bin"
        self.assertIn("FAKE CHIPSEC UTIL -v spi dump",
                      self.read_file(image))

    def test_run_dumps_firmware_amd(self):
        # AuthenticAMD: the two big physical-memory SPI flash windows only
        old_cpu = os.environ.get("FWAUDIT_CPUINFO")
        os.environ["FWAUDIT_CPUINFO"] = self._amd_cpuinfo()
        self.addCleanup(_pop_env, "FWAUDIT_CPUINFO", old_cpu)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        base = "bios/spibios_%s_vR1CET85W(1.54).bin"
        self.assertIn("FAKE CHIPSEC UTIL mem read 0xFF000000 0xFFFFFF",
                      self.read_file(base % "16MB"))
        self.assertIn("FAKE CHIPSEC UTIL mem read 0xFD00000000 0x3FFFFFF",
                      self.read_file(base % "64MB"))
        # the 1 MB low read and the MTD dump are gone from the AMD path
        for gone in ("bios/spibios_mtd_vR1CET85W(1.54).bin",
                     "bios/spibios_chipsec_mem1_vR1CET85W(1.54).bin",
                     "logs/versions/dump-mtd-ifd.py.txt"):
            self.assertFalse(os.path.exists(os.path.join(self.host_dir(), gone)),
                             gone)

    def test_dump_firmware_missing_chipsec_hard_fails(self):
        run_cli(["init"], self._root)
        os.environ["PATH"] = self._hpsetup_dir     # no chipsec_util anywhere
        self.addCleanup(os.environ.__setitem__, "PATH",
                        self._bindir + os.pathsep + self._old_path)
        rc, out, err = run_cli(["run", "dump-firmware", "--force"], self._root)
        self.assertEqual(rc, 127)                  # mkosi packaging bug

    def test_run_analyze_firmware(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        report = ("bios/fwhunt/spibios_chipsec_vR1CET85W(1.54).bin.txt")
        self.assertIn("# fwhunt_scan_analyzer.py scan-firmware -d",
                      self.read_file(report))
        self.assertIn("Scanner result FAKE-RULE", self.read_file(report))

    def test_analyze_firmware_skips_empty_dumps(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        # a stale 0-byte dump (failed AMD mem read) must not be scanned
        stale = os.path.join(self.host_dir(), "bios", "spibios_16MB_vX.bin")
        open(stale, "w").close()
        self.addCleanup(os.unlink, stale)
        rc, out, err = run_cli(["run", "analyze-firmware", "--force"],
                               self._root)
        self.assertEqual(rc, 0)
        self.assertIn("skipping empty dump", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "fwhunt", "spibios_16MB_vX.bin.txt")))

    def test_analyze_firmware_fwhunt_exit_is_data(self):
        # scan-firmware exits 1 on "no modules found" — a result, not a failure
        os.environ["FAKE_FWHUNT_RC"] = "1"
        self.addCleanup(_pop_env, "FAKE_FWHUNT_RC", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "bios", "fwhunt",
            "spibios_chipsec_vR1CET85W(1.54).bin.txt")))

    def test_analyze_firmware_snapshots_rules_provenance(self):
        # a rules file so the snapshot is non-empty; the tree hash must be
        # stable across runs so a later rules upgrade is detectable
        rule = os.path.join(self._fwhunt_rules, "microsoft.json")
        with open(rule, "w") as fh:
            fh.write("{\"rule\": true}\n")
        self.addCleanup(os.unlink, rule)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        first = self.read_file("logs/versions/fwhunt_rules.txt")
        self.assertIn("tree-sha256", first)
        tree = first.splitlines()[0].split()[3]      # after "tree-sha256"
        self.assertEqual(len(tree), 64)
        self.assertIn("microsoft.json", first)
        self.assertIn(self._fwhunt_rules, first)
        # deterministic: a second run snapshots the same tree hash
        rc, out, err = run_cli(["run", "analyze-firmware", "--force"],
                               self._root)
        self.assertEqual(rc, 0, err)
        second = self.read_file("logs/versions/fwhunt_rules.txt")
        self.assertEqual(second.splitlines()[0], first.splitlines()[0])
        # the file hash in the listing matches a fresh sha256 of the rule
        import hashlib
        digest = hashlib.sha256(open(rule, "rb").read()).hexdigest()
        self.assertIn("%s  microsoft.json" % digest, first)

    def test_analyze_firmware_without_dumps_fails(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "analyze-firmware", "--force"],
                               self._root)
        self.assertEqual(rc, 1)                    # nothing to scan
        self.assertIn("no firmware dumps", err)

    # -- collect-fwts (manual, pre-pivot) -------------------------------------

    def test_collect_fwts_is_manual_and_skipped_by_default_chain(self):
        # fwts is slow (150+ batch tests): opt-in only
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "fwts.txt.log")))
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "collect-fwts")))
        rc, out, err = run_cli(["status"], self._root)
        self.assertIn("manual:  collect-fwts", err)

    def test_collect_fwts_explicit_run(self):
        # 'fwaudit run collect-fwts' needs no --force (manual opt-in)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "collect-fwts"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "bios", "fwts.txt.log")))
        # version snapshot + the run recorded in the step log
        rc, out, err = run_cli(["status"], self._root)
        self.assertNotIn("manual:  collect-fwts", err)   # done now
        self.assertIn("fake fwts V26", self.read_file(
            "logs/versions/fwts.txt"))
        log = self.read_file("logs/steps/collect-fwts.log")
        self.assertIn("$ fwts --batch --utils -f -r", log)

    def test_collect_fwts_nonzero_exit_is_data_not_failure(self):
        # fwts exits non-zero when a test failed or warned: a finding, so the
        # audit must not stop; the results file carries the failures.
        os.environ["FAKE_FWTS_RC"] = "1"
        self.addCleanup(_pop_env, "FAKE_FWTS_RC", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "collect-fwts"], self._root)
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "bios", "fwts.txt.log")))
        self.assertIn("fwts exit 1", self.read_file(
            "logs/steps/collect-fwts.log"))

    def test_collect_fwts_missing_binary_hard_fails(self):
        run_cli(["init"], self._root)
        os.environ["PATH"] = self._hpsetup_dir     # no fwts anywhere
        self.addCleanup(os.environ.__setitem__, "PATH",
                        self._bindir + os.pathsep + self._old_path)
        rc, out, err = run_cli(["run", "collect-fwts"], self._root)
        self.assertEqual(rc, 127)                  # mkosi packaging bug

    def test_collect_tpm_without_sources_fails(self):
        run_cli(["init"], self._root)
        old = os.environ.get("FWAUDIT_IMA_EVENTLOG")
        os.environ["FWAUDIT_IMA_EVENTLOG"] = "/nonexistent/ima/eventlog"
        try:
            rc, out, err = run_cli(["run", "collect-tpm", "--force"],
                                   self._root)
        finally:
            if old is None:
                os.environ.pop("FWAUDIT_IMA_EVENTLOG", None)
            else:
                os.environ["FWAUDIT_IMA_EVENTLOG"] = old
        self.assertEqual(rc, 1)
        self.assertIn("IMA binary event log", err)
        self.assertIn("not available", err)

    def test_collect_tpm_without_identify_tpm2_is_not_fatal(self):
        # the identify-tpm2 subcommand does not exist on systemd < 256; the
        # step must still succeed and simply produce no tpm-identity.* files
        run_cli(["init"], self._root)
        noverb = tempfile.mkdtemp(prefix="fwaudit-analyze-")
        self.addCleanup(shutil.rmtree, noverb)
        stale = os.path.join(noverb, "systemd-analyze")
        with open(stale, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "case \"$1\" in\n"
                     "  --version) echo \"systemd-analyze fake 255\" ;;\n"
                     "  *) echo \"Unknown command verb identify-tpm2.\"\n"
                     "     echo \"Tip: try 'systemd-analyze help'.\"\n"
                     "     exit 1 ;;\n"
                     "esac\n")
        os.chmod(stale, 0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = noverb + os.pathsep + old_path
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        rc, out, err = run_cli(["run", "collect-tpm", "--force"], self._root)
        self.assertEqual(rc, 0, err)
        host = self.host_dir()
        # the identity files record the unsupported-verb error instead of
        # data; the rest of the collection still happened
        self.assertIn("Unknown command verb identify-tpm2",
                      self.read_file("bios/tpm-identity.txt"))
        self.assertTrue(os.path.exists(os.path.join(host, "bios",
                                                    "ima_eventlog.bin")))
        self.assertIn("Unknown command verb identify-tpm2",
                      self.read_file("logs/steps/collect-tpm.log"))

    def test_collect_tpm_missing_evmctl_fails(self):
        # a missing collection binary is a packaging bug: hard fail (rc 127)
        run_cli(["init"], self._root)
        noevm = tempfile.mkdtemp(prefix="fwaudit-noevm-")
        self.addCleanup(shutil.rmtree, noevm)
        # a PATH without evmctl (the other tools resolve via FWAUDIT_PCRLOCK
        # or this stub directory)
        stub = os.path.join(noevm, "systemd-analyze")
        with open(stub, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(stub, 0o755)
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = noevm
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        rc, out, err = run_cli(["run", "collect-tpm", "--force"], self._root)
        self.assertEqual(rc, 127, err)
        self.assertIn("command not found", self.read_file(
            "logs/steps/collect-tpm.log"))

    def test_collects_tool_versions(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        for binary, (param, version) in {
            "dmidecode": ("--version", "dmidecode fake 3.7\n"),
            "dmesg": ("--version", "dmesg fake 2.41\n"),
            "journalctl": ("--version", "journalctl fake 259\n"),
            "lshw": ("-version", "lshw fake B.02.20\n"),  # single dash!
            "lsusb": ("--version", "lsusb fake 019\n"),
            "lspci": ("--version", "lspci fake 3.15\n"),
            "lscpu": ("--version", "lscpu fake 2.41\n"),
            "fwupdmgr": ("--version", "fwupdmgr fake 2.1.9\n"),
            "evmctl": ("--version", "evmctl fake 1.4.0\n"),
            "systemd-analyze": ("--version", "systemd-analyze fake 256\n"),
            "mokutil": ("--version", "mokutil fake 0.7.2\n"),
            "chipsec_main": ("-h", "[CHIPSEC] Version  : 2.10.0\n"
                                    "usage: chipsec_main [options]\n"),
            "chipsec_util": ("-h", "[CHIPSEC] Version  : 2.10.0\n"),
            "fwhunt_scan_analyzer.py": ("--help",
                                        "Usage: fwhunt_scan_analyzer.py "
                                        "[OPTIONS] COMMAND [ARGS]...\n"),
        }.items():
            self.assertEqual(self.read_file("logs/versions/%s.txt" % binary),
                             "$ %s %s\n%s" % (binary, param, version))

    def test_fwaudit_log_is_append_only(self):
        run_cli(["init"], self._root)
        run_cli(["status"], self._root)
        run_cli(["status"], self._root)
        term = self.read_file("logs/fwaudit.log")
        self.assertIn("host:    LENOVO", term)
        self.assertEqual(term.count("init: OK"), 1)             # one init only
        self.assertEqual(term.count("host:    LENOVO"), 2)      # one per status

    def test_run_without_args_from_fresh_root(self):
        rc, out, err = self.run_to_completion()
        self.assertEqual(rc, 0)
        self.assertIn("audit complete", err)
        self.assertTrue(
            os.path.exists(os.path.join(self.host_dir(), "state", "manifest.json"))
        )

    def test_status_before_and_after_init(self):
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("not initialized", err)

        run_cli(["init"], self._root)
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("LENOVO / 20UGS45F00_ThinkPad_X13_Gen_1", err)
        self.assertIn("done:    init", err)
        self.assertIn("current: collect-system-logs-before", err)

    def test_status_lists_remaining_manual_and_skipped(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 0)
        # the chain steps still ahead, after the current one; neither the
        # done step nor the manual rollback show up here
        self.assertIn("remaining: collect-dmi, collect-hardware, "
                      "collect-fwupd, collect-factory-keys, "
                      "collect-hp-attributes, collect-efivars, collect-tpm, "
                      "collect-chipsec, dump-firmware, "
                      "analyze-firmware, prepare-custom-keys-switch, "
                      "finish-custom-keys-switch, check-secure-boot, "
                      "check-no-shim, "
                      "collect-custom-keys, check-dbx-max-size, "
                      "restore-shim, restore-factory-keys, "
                      "collect-system-logs-after", err)
        self.assertIn("manual:  collect-fwts, rollback-custom-keys-switch", err)
        # skipping a step moves it out of 'remaining' into 'skipped'
        rc, out, err = run_cli(["skip", "collect-efivars"], self._root)
        self.assertEqual(rc, 0, err)
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 0)
        self.assertNotIn(", collect-efivars,", err)
        self.assertIn("skipped: collect-efivars", err)

    def test_reinit_refused_then_forced(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["init"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("already initialized", err)
        rc, out, err = run_cli(["init", "--force"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("# re-initializing (--force)",
                      self.read_file("logs/steps/init.log"))

    def test_reinit_force_resets_progress_but_keeps_logs(self):
        run_cli(["init"], self._root)
        # advance the audit: one step done, one step skipped; collected files
        # and step logs exist before the re-init
        rc, out, err = run_cli(["run", "collect-system-logs-before"],
                               self._root)
        self.assertEqual(rc, 0, err)
        run_cli(["skip", "collect-fwupd"], self._root)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "collect-system-logs-before")))
        self.assertEqual(self.read_file("state/current").strip(),
                         "collect-dmi")
        self.assertIn("collect-fwupd", self.read_file("state/skip"))

        rc, out, err = run_cli(["init", "--force"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("audit restarted", err)
        # progress is back to a fresh audit: only init done, nothing skipped,
        # current points at the first non-init step again
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "init")))
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "collect-system-logs-before")))
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "skip")))
        self.assertEqual(self.read_file("state/current").strip(),
                         "collect-system-logs-before")
        # logs and collected files survive the reset
        self.assertIn("run collect-system-logs-before ===",
                      self.read_file("logs/steps/collect-system-logs-before.log"))

    def test_run_unknown_step(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "nope"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("unknown step", err)

    def test_machine_identity_change_detected(self):
        run_cli(["init"], self._root)
        path = os.path.join(self.host_dir(), "state", "manifest.json")
        with open(path) as fh:
            data = json.load(fh)
        data["dmi"]["manufacturer"] = "DELL"
        with open(path, "w") as fh:
            json.dump(data, fh)
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("machine identity changed", err)

    def test_another_unit_of_same_model_detected(self):
        # Paths are keyed by manufacturer/product/version; two physical units
        # of the same model share it, so only system-uuid tells them apart.
        run_cli(["init"], self._root)
        path = os.path.join(self.host_dir(), "state", "manifest.json")
        with open(path) as fh:
            data = json.load(fh)
        data["dmi"]["system_uuid"] = "99999999-1111-2222-3333-444444444444"
        with open(path, "w") as fh:
            json.dump(data, fh)
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("machine identity changed", err)

    def test_fwaudit_root_env_var(self):
        # --root must beat $FWAUDIT_ROOT
        rc, out, err = run_cli(["init"], self._root)
        self.assertEqual(rc, 0)
        other = tempfile.mkdtemp(prefix="fwaudit-root-")
        self.addCleanup(shutil.rmtree, other)
        os.environ["FWAUDIT_ROOT"] = other
        try:
            rc, out, err = run_cli(["status"], self._root)
            self.assertEqual(rc, 0)
            self.assertIn("root:    %s" % self._root, err)  # --root, not env
        finally:
            os.environ.pop("FWAUDIT_ROOT", None)

    # -- custom-keys switch (default-chain steps + the manual rollback) --------

    def test_prepare_custom_keys_switch(self):
        varsfile = self.bootctl_vars()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force"],
                               self._root)
        self.assertEqual(rc, 0)
        # the next boot is armed (firmware setup + one-second menu), so the
        # operator only reboots — no --firmware-setup needed
        self.assertNotIn("--firmware-setup", err)
        self.assertIn("systemctl reboot", err)
        self.assertIn("password", err)
        self.assertIn("reboot required", err)          # reboot_after
        self.assertEqual(self.read_bootctl_vars(varsfile),
                         ["set-timeout-oneshot 1", "reboot-to-firmware true"])
        log = self.read_file("logs/steps/prepare-custom-keys-switch.log")
        self.assertIn("mokutil --reset --root-pw", log)
        self.assertIn("bootctl set-timeout-oneshot 1", log)
        self.assertIn("bootctl reboot-to-firmware true", log)

    def test_prepare_mokutil_failure_fails(self):
        os.environ["FAKE_MOKUTIL_RESET_RC"] = "5"
        self.addCleanup(_pop_env, "FAKE_MOKUTIL_RESET_RC", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 5)
        self.assertIn("mokutil --reset failed", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "prepare-custom-keys-switch")))

    def test_prepare_bootctl_failure_fails(self):
        # the MOK reset was queued but the boot could not be armed: fail so
        # 'fwaudit next' retries (nothing is half-configured silently)
        os.environ["FAKE_BOOTCTL_RC"] = "7"
        self.addCleanup(_pop_env, "FAKE_BOOTCTL_RC", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force"],
                               self._root)
        self.assertEqual(rc, 7)
        # no per-command note anymore: the registry FAILED line points back,
        # and the step log holds the arming command and its output
        self.assertIn("FAILED (rc=7)", err)
        self.assertIn("fwaudit skip", err)
        self.assertIn("$ bootctl set-timeout-oneshot 1",
                      self.read_file("logs/steps/prepare-custom-keys-switch.log"))
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "prepare-custom-keys-switch")))

    # -- --auto-reboot ---------------------------------------------------------

    def test_auto_reboot_run_target_with_equal_value(self):
        # 'run <reboot-step> --auto-reboot=15' executes the step (marked done,
        # logged) and then schedules the reboot with a 15 s grace period
        varsfile = self.systemctl_vars()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force",
                                "--auto-reboot=15"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("rebooting automatically in 15 seconds, cancel with: "
                      "systemctl reboot --when=cancel", err)
        self.assertEqual(self.read_systemctl_vars(varsfile),
                         ["reboot --when=+15s"])
        # the step still completed properly before the reboot was scheduled
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "prepare-custom-keys-switch")))
        self.assertIn("exit 0 ===",
                      self.read_file("logs/steps/prepare-custom-keys-switch.log"))
        self.assertIn("auto-reboot: systemctl reboot --when=+15s",
                      self.read_file("logs/steps/prepare-custom-keys-switch.log"))

    def test_auto_reboot_bare_flag_defaults_to_10(self):
        varsfile = self.systemctl_vars()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force",
                                "--auto-reboot"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("rebooting automatically in 10 seconds, cancel with: "
                      "systemctl reboot --when=cancel", err)
        self.assertEqual(self.read_systemctl_vars(varsfile),
                         ["reboot --when=+10s"])

    def test_auto_reboot_next_after_reboot_step(self):
        # a plain 'run' reaches prepare (first reboot point) and stops;
        # 'next --auto-reboot' then runs the next reboot step (finish) and
        # schedules the reboot after it
        self.set_setup_mode()
        self.loader_files()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run"], self._root)
        self.assertIn("reboot required", err)
        varsfile = self.systemctl_vars()
        rc, out, err = run_cli(["next", "--auto-reboot"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("rebooting automatically in 10 seconds", err)
        self.assertEqual(self.read_systemctl_vars(varsfile),
                         ["reboot --when=+10s"])
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "finish-custom-keys-switch")))
        self.addCleanup(_rm, self.esp("EFI", "BOOT", "BOOTX64.EFI.back"))

    def test_auto_reboot_run_without_target_schedules(self):
        # the run_pending callback path: 'run --auto-reboot' runs the whole
        # chain up to the first reboot point, then schedules
        varsfile = self.systemctl_vars()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "--auto-reboot"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("reboot required", err)
        self.assertIn("rebooting automatically in 10 seconds", err)
        self.assertEqual(self.read_systemctl_vars(varsfile),
                         ["reboot --when=+10s"])
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "prepare-custom-keys-switch")))

    def test_no_auto_reboot_flag_leaves_reboot_to_operator(self):
        varsfile = self.systemctl_vars()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force"],
                               self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("reboot required", err)
        self.assertEqual(self.read_systemctl_vars(varsfile), [])

    def test_auto_reboot_systemctl_failure_is_noted_not_fatal(self):
        # the step finished; only the convenience reboot failed — say so
        # loudly (the operator must reboot manually) but keep rc 0
        os.environ["FAKE_SYSTEMCTL_RC"] = "1"
        self.addCleanup(_pop_env, "FAKE_SYSTEMCTL_RC", None)
        varsfile = self.systemctl_vars()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "prepare-custom-keys-switch", "--force",
                                "--auto-reboot"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("could not schedule the reboot (rc=1)", err)
        self.assertIn("reboot manually with 'systemctl reboot'", err)
        self.assertEqual(self.read_systemctl_vars(varsfile),
                         ["reboot --when=+10s"])
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "prepare-custom-keys-switch")))

    def test_finish_custom_keys_switch_happy(self):
        varsfile = self.bootctl_vars()
        self.set_setup_mode()
        shim, systemd = self.loader_files()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 0)
        # the shim was backed up first, then systemd-boot installed in its place
        with open(shim) as fh:
            self.assertEqual(fh.read(), "FAKE SYSTEMD-BOOT")
        with open(self.esp("EFI", "BOOT", "BOOTX64.EFI.back")) as fh:
            self.assertEqual(fh.read(), "FAKE SHIM")
        # the cleared-MOK evidence was archived
        self.assertEqual(self.read_file("bios/mok-short.txt"), "fedoraca: 4f8a1b2c\n")
        self.assertIn("systemctl reboot", err)         # the enrollment reboot
        self.assertIn("reboot required", err)          # reboot_after
        # the next boot is armed: one-second menu + the auto-enroll entry
        self.assertEqual(self.read_bootctl_vars(varsfile),
                         ["set-timeout-oneshot 1",
                          "set-oneshot secure-boot-keys-auto"])
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "finish-custom-keys-switch")))
        self.addCleanup(os.unlink, self.esp("EFI", "BOOT", "BOOTX64.EFI.back"))

    def test_finish_bootctl_arming_failure_fails(self):
        # the switch itself succeeded (systemd-boot installed) but the boot
        # arming failed: fail so the operator notices before rebooting
        os.environ["FAKE_BOOTCTL_RC"] = "7"
        self.addCleanup(_pop_env, "FAKE_BOOTCTL_RC", None)
        self.set_setup_mode()
        shim, systemd = self.loader_files()
        # the step backs the shim up before the arming failure, so clean the
        # .back now — a leaked one would trip the next test, which shares
        # this ESP fixture (a failed assertion in this test can't skip the
        # cleanup if it was registered before the assertions)
        self.addCleanup(_rm, self.esp("EFI", "BOOT", "BOOTX64.EFI.back"))
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"],
                               self._root)
        self.assertEqual(rc, 7)
        # no per-command note anymore: the registry FAILED line points back,
        # and the step log holds the arming command and its output
        self.assertIn("FAILED (rc=7)", err)
        self.assertIn("fwaudit skip", err)
        log = self.read_file("logs/steps/finish-custom-keys-switch.log")
        self.assertIn("$ bootctl set-timeout-oneshot 1", log)
        self.assertIn("bootctl: set-timeout-oneshot 1", log)   # its output
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "finish-custom-keys-switch")))

    def test_finish_requires_setup_mode(self):
        shim, systemd = self.loader_files()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("Setup Mode", err)
        with open(shim) as fh:
            self.assertEqual(fh.read(), "FAKE SHIM")   # untouched
        self.assertFalse(os.path.exists(self.esp("EFI", "BOOT", "BOOTX64.EFI.back")))

    def test_finish_rejects_nonempty_mok(self):
        self.set_setup_mode()
        shim, systemd = self.loader_files()
        os.environ["FAKE_MOKUTIL_SHORT"] = ("fedoraca: 4f8a1b2c\n"
                                            "myca: deadbeef")
        self.addCleanup(_pop_env, "FAKE_MOKUTIL_SHORT", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("myca", err)
        self.assertIn("MOK store still holds", err)
        with open(shim) as fh:
            self.assertEqual(fh.read(), "FAKE SHIM")   # untouched
        self.assertFalse(os.path.exists(self.esp("EFI", "BOOT", "BOOTX64.EFI.back")))

    def test_finish_rejects_missing_fedoraca(self):
        self.set_setup_mode()
        self.loader_files()
        os.environ["FAKE_MOKUTIL_SHORT"] = ""          # nothing at all listed
        self.addCleanup(_pop_env, "FAKE_MOKUTIL_SHORT", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("no fedoraca", err)

    def test_finish_aborts_when_backup_exists(self):
        self.set_setup_mode()
        shim, systemd = self.loader_files()
        backup = self.esp("EFI", "BOOT", "BOOTX64.EFI.back")
        with open(backup, "w") as fh:
            fh.write("KEEP")
        self.addCleanup(os.unlink, backup)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("BOOTX64.EFI.back already exists", err)
        self.assertIn("mv %s" % backup, err)           # copy-pastable remedy
        with open(shim) as fh:
            self.assertEqual(fh.read(), "FAKE SHIM")   # BOOTX64.EFI untouched too
        with open(backup) as fh:
            self.assertEqual(fh.read(), "KEEP")

    def test_finish_fails_without_loader_files(self):
        self.set_setup_mode()
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "finish-custom-keys-switch", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("BOOTX64.EFI", err)

    # -- check-secure-boot (post-pivot, pre-check-no-shim) -------------------

    def test_check_secure_boot_enabled(self):
        self.set_secure_boot_enrolled()     # SecureBoot=1, SetupMode=0
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-secure-boot", "--force"],
                               self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("Secure Boot is enabled", err)
        # a pure check: the values land in the step log, no audit artifact
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "secure-boot.txt")))
        log = self.read_file("logs/steps/check-secure-boot.log")
        self.assertIn("SecureBoot=b'\\x01' SetupMode=b'\\x00'", log)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "check-secure-boot")))

    def test_check_secure_boot_fails_in_setup_mode(self):
        # keys not yet enrolled (firmware still in Setup Mode): fail with the
        # enrollment instructions, nothing recorded as done
        self.set_setup_mode()               # SetupMode=1, no SecureBoot set
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-secure-boot", "--force"],
                               self._root)
        self.assertEqual(rc, 1)
        self.assertIn("still in Setup Mode", err)
        for needle in ("systemd-boot", "enroll", "fwaudit next"):
            self.assertIn(needle, err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "check-secure-boot")))
        # the variable state is still visible in the step log
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "secure-boot.txt")))
        self.assertIn("SetupMode=b'\\x01'",
                      self.read_file("logs/steps/check-secure-boot.log"))

    def test_check_secure_boot_fails_when_disabled(self):
        # out of Setup Mode but Secure Boot off in the firmware
        self.set_secure_boot_enrolled()
        var = os.path.join(self._efivars,
                           "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        with open(var, "wb") as fh:
            fh.write(b"\x07\x00\x00\x00\x00")   # SecureBoot=0
        self.addCleanup(_rm, var)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-secure-boot", "--force"],
                               self._root)
        self.assertEqual(rc, 1)
        self.assertIn("reported disabled", err)
        self.assertIn("enable Secure Boot", err)

    # -- check-no-shim (after check-secure-boot: bootctl on a ready pivot) ---

    def test_check_no_shim_happy(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-no-shim", "--force"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("MOK list is empty", err)
        record = self.read_file("bios/bootctl.txt")
        self.assertTrue(record.startswith("# bootctl status\n"))
        self.assertIn("systemd-boot 256", record)
        log = self.read_file("logs/steps/check-no-shim.log")
        self.assertIn("mokutil -l", log)
        self.assertIn("bootctl status", log)
        # the version probes were snapshotted
        self.assertIn("systemd 256", self.read_file("logs/versions/bootctl.txt"))

    def test_check_no_shim_fails_when_mok_nonempty(self):
        os.environ["FAKE_MOKUTIL_LIST"] = "-----BEGIN CERTIFICATE-----\nFAKE MOK"
        self.addCleanup(_pop_env, "FAKE_MOKUTIL_LIST", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-no-shim", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("a shim booted again", err)
        self.assertIn("FAKE MOK", err)
        # the bootctl record was still captured as diagnostics
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "bios", "bootctl.txt")))

    def test_check_no_shim_fails_when_bootctl_missing(self):
        run_cli(["init"], self._root)
        # a PATH without bootctl (only mokutil): bootctl status cannot run,
        # so no record is produced and the step must fail
        dirn = tempfile.mkdtemp(prefix="fwaudit-nobootctl-")
        self.addCleanup(shutil.rmtree, dirn)
        dst = os.path.join(dirn, "mokutil")
        shutil.copy2(os.path.join(self._bindir, "mokutil"), dst)
        os.chmod(dst, os.stat(dst).st_mode
                 | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = dirn
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        rc, out, err = run_cli(["run", "check-no-shim", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("bootctl did not produce", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "bios", "bootctl.txt")))

    def test_collect_custom_keys(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "collect-custom-keys", "--force"], self._root)
        self.assertEqual(rc, 0)
        for name, key in {"pk": "PK", "kek": "KEK", "db": "DB", "dbx": "DBX",
                          "mok": "MOK", "mokx": "MOKX"}.items():
            self.assertEqual(
                self.read_file("bios/custom_keys/%s.txt" % name),
                "FAKE MOKUTIL %s\n" % key, name)
        self.assertEqual(self.read_file("bios/custom_keys/summary.txt"),
                         "FAKE MOKUTIL SUMMARY\n")
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "collect-custom-keys")))

    def test_rollback_custom_keys_switch(self):
        self.set_mokauth()                      # a pending MOK reset exists
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "rollback-custom-keys-switch"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("revoked", err)
        self.assertFalse(os.path.exists(os.path.join(
            self._efivars, "MokAuth-605dab50-e046-4300-abb6-3dd810dd8b23")))
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "rollback-custom-keys-switch")))
        # it is a manual step, so it never ran in the initial plain 'run'
        log = self.read_file("logs/steps/rollback-custom-keys-switch.log")
        self.assertIn("mokutil --revoke-import", log)

    def test_rollback_custom_keys_switch_nothing_pending(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "rollback-custom-keys-switch"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("no pending MOK reset", err)

    def test_rollback_custom_keys_switch_revoke_failure(self):
        self.set_mokauth()
        os.environ["FAKE_MOKUTIL_REVOKE_RC"] = "5"
        self.addCleanup(_pop_env, "FAKE_MOKUTIL_REVOKE_RC", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "rollback-custom-keys-switch"], self._root)
        self.assertEqual(rc, 5)
        self.assertIn("was not revoked", err)
        # the pending reset is still there (the fake did not clear it: the
        # real failure path leaves the machine armed)
        self.assertTrue(os.path.exists(os.path.join(
            self._efivars, "MokAuth-605dab50-e046-4300-abb6-3dd810dd8b23")))

    def test_restore_shim(self):
        run_cli(["init"], self._root)
        # the state finish-custom-keys-switch leaves: shim moved aside as .back,
        # systemd-boot installed as BOOTX64.EFI
        shim, systemd = self.loader_files()
        backup = self.esp("EFI", "BOOT", "BOOTX64.EFI.back")
        with open(backup, "w") as fh:
            fh.write("FAKE SHIM")
        with open(shim, "w") as fh:
            fh.write("FAKE SYSTEMD-BOOT")
        self.addCleanup(_rm, backup)
        rc, out, err = run_cli(["run", "restore-shim", "--force"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("shim restored", err)
        with open(shim) as fh:
            self.assertEqual(fh.read(), "FAKE SHIM")        # shim is back
        self.assertFalse(os.path.exists(backup))            # .back consumed

    def test_restore_shim_fails_without_backup(self):
        self.loader_files()                         # no .back anywhere
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "restore-shim", "--force"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("no shim backup", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "restore-shim")))

    def test_skip_pivot_steps_completes_the_audit_in_one_run(self):
        # 'fwaudit skip' is the dynamic counterpart of manual: skip the two
        # reboot steps and restore-shim, and the whole audit completes in a
        # single run — no pivot reboots, no failures.
        self.set_secure_boot_enrolled()     # machine still boots Secure Boot
        run_cli(["init"], self._root)
        for step in ("prepare-custom-keys-switch", "finish-custom-keys-switch",
                     "restore-shim"):
            rc, out, err = run_cli(["skip", step], self._root)
            self.assertEqual(rc, 0, err)
            self.assertIn("SKIPPED", err)
        rc, out, err = run_cli(["status"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("skipped:", err)              # surfaced to the operator
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("audit complete", err)
        for step in ("prepare-custom-keys-switch", "finish-custom-keys-switch",
                     "restore-shim"):
            self.assertFalse(os.path.exists(os.path.join(
                self.host_dir(), "state", "done", step)), step)
        # the post-pivot verification still ran (it does not need the pivot)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "bios", "bootctl.txt")))
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "bios", "custom_keys", "summary.txt")))

    # -- dbx update benchmark (check-dbx-max-size) -----------------------------

    def test_run_collects_dbx_fill_benchmark(self):
        rc, out, err = self.run_to_completion()
        self.assertEqual(rc, 0)
        # one outcome line per benchmarked size, all success by default
        self.assertEqual(self.read_file("bios/dbx-fill.txt"),
                         "".join("%d success\n" % n for n in (3, 7, 15, 31,
                                                              63, 127)))
        log = self.read_file("logs/steps/check-dbx-max-size.log")
        self.assertIn("$ dbx-fill apply 127", log)   # the largest cycle ran
        self.assertIn("$ dbx-fill restore", log)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "check-dbx-max-size")))

    def test_dbx_fill_apply_failure_recorded(self):
        os.environ["FAKE_DBX_APPLY_FAIL"] = "15"
        self.addCleanup(_pop_env, "FAKE_DBX_APPLY_FAIL", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-dbx-max-size", "--force"],
                               self._root)
        self.assertEqual(rc, 0)             # apply failure is not fatal
        self.assertIn("N=15 KiB: fail apply", err)
        self.assertEqual(self.read_file("bios/dbx-fill.txt"),
                         "".join("%d %s\n" % (n, "fail apply" if n == 15
                                              else "success")
                                 for n in (3, 7, 15, 31, 63, 127)))

    def test_dbx_fill_verify_failure_recorded(self):
        os.environ["FAKE_DBX_VERIFY_FAIL"] = "31"
        self.addCleanup(_pop_env, "FAKE_DBX_VERIFY_FAIL", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-dbx-max-size", "--force"],
                               self._root)
        self.assertEqual(rc, 0)             # verify failure is not fatal
        self.assertIn("N=31 KiB: fail verify", err)
        self.assertEqual(self.read_file("bios/dbx-fill.txt"),
                         "".join("%d %s\n" % (n, "fail verify" if n == 31
                                              else "success")
                                 for n in (3, 7, 15, 31, 63, 127)))

    def test_dbx_fill_restore_failure_fails_step(self):
        os.environ["FAKE_DBX_RESTORE_FAIL"] = "63"
        self.addCleanup(_pop_env, "FAKE_DBX_RESTORE_FAIL", None)
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-dbx-max-size", "--force"],
                               self._root)
        self.assertEqual(rc, 5)             # the restore exit code
        self.assertIn("dbx restore FAILED", err)
        # the file stops at the last clean cycle: 63 has no line, 127 never ran
        self.assertEqual(self.read_file("bios/dbx-fill.txt"),
                         "".join("%d success\n" % n for n in (3, 7, 15, 31)))
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "check-dbx-max-size")))

    def test_dbx_fill_signing_keys_are_exported(self):
        # the fake dbx-fill exits 9 when $KEY/$CRT are missing, which would
        # surface as "fail apply" on every size — so a clean run also proves
        # the step exported /efi/mkosi.{key,crt}
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["run", "check-dbx-max-size", "--force"],
                               self._root)
        self.assertEqual(rc, 0)
        self.assertEqual(self.read_file("bios/dbx-fill.txt"),
                         "".join("%d success\n" % n for n in (3, 7, 15, 31,
                                                              63, 127)))


class ReportTest(FwauditTestCase):
    """fwaudit report: one-shot analysis written as fwaudit-results.md.

    Unlike steps, sections never run incrementally: the report regenerates
    the whole markdown document every time, touches nothing else (no
    state/, no done markers) and, when pandoc is on PATH and a
    fwaudit-report.yaml resolves, also writes fwaudit-results.html."""

    def _md(self):
        return self.read_file("fwaudit-results.md")

    def write_attrs(self, text='{"BiosSettings": []}'):
        """The fwupd attributes dump the uefi-configuration section analyzes."""
        path = os.path.join(self.host_dir(), "bios", "firmware-attributes.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def write_hpsetup(self, text=None):
        """The HP setup report the section prefers over the fwupd dump."""
        if text is None:
            text = ("Secure Boot\n\tDisable\n\t*Enable\n"
                    "Custom Option\n\t*Value A\n\tValue B\n")
        path = os.path.join(self.host_dir(), "bios", "HpSetup.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def fwsetup_policy(self):
        """Checkout-like policy tree: fwaudit.json -> fwsetup/default.json."""
        d = os.path.join(self._root, "policy")
        os.makedirs(os.path.join(d, "fwsetup"), exist_ok=True)
        with open(os.path.join(d, "fwaudit.json"), "w") as fh:
            json.dump({"version": 1, "fwsetup_policy": "fwsetup/",
                       "dbx_min_size": 31, "hsi_level": 3}, fh)
        with open(os.path.join(d, "fwsetup", "default.json"), "w") as fh:
            json.dump({"version": 1, "policy": {}}, fh)
        return os.path.join(d, "fwaudit.json")

    def fwsetup_update_target(self, policy):
        """The single policy file the report's instructions will target."""
        return str((Path(policy).resolve().parent / "fwsetup" / "default.json"))

    # -- secure-boot section fixtures -----------------------------------------

    FACTORY_SUMMARY = (
        "[MokListRT]\n"
        "aaaa1111 fedoraca\n"
        "[MokListXRT]\n"
        "0000000000 (sha256)\n"
        "[PK]\n"
        "0b3a43009f HP UEFI Secure Boot PK 2024\n"
        "[KEK]\n"
        "86b01c99cd HP UEFI Secure Boot KEK 2024\n"
        "459ab6fb5e Microsoft Corporation KEK 2K CA 2023\n"
        "[db]\n"
        "f6071c13ca HP UEFI Secure Boot DB 2017\n"
        "3de68e3278 HP UEFI Secure Boot DB 2024\n"
        "[dbx]\n"
        "bff9b62b68 (sha256)\n"
        "df793eb1e5 (sha256)\n")

    CUSTOM_SUMMARY = (
        "Corrupted signature list\n"     # mokutil noise before any section
        "[MokListRT]\n"
        "[MokListXRT]\n"
        "[PK]\n"
        "5a942f3f19 mkosi of kerneis\n"
        "[KEK]\n"
        "5a942f3f19 mkosi of kerneis\n"
        "[db]\n"
        "5a942f3f19 mkosi of kerneis\n"
        "[dbx]\n")

    HSI_JSON_ENABLED = ('{"SecurityAttributes": ['
                        '{"AppstreamId": "org.fwupd.hsi.Uefi.SecureBoot", '
                        '"HsiResult": "enabled"}]}')

    BOOTCTL_USER = ("# bootctl status\nSystem:\n"
                    "   Secure Boot: enabled (user)\n\n")

    DBX_FILL_DEFAULT = ("3 success\n7 success\n15 success\n31 success\n"
                        "63 fail apply\n127 fail apply\n")

    def write_summary(self, where, text):
        path = os.path.join(self.host_dir(), "bios", where, "summary.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def write_hsi_json(self, text=None):
        path = os.path.join(self.host_dir(), "bios", "fwupd-hsi.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.HSI_JSON_ENABLED)
        return path

    def write_hsi_txt(self, text=None):
        path = os.path.join(self.host_dir(), "bios", "fwupd-hsi.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None
                    else "\x1b[1mHSI:2!\x1b[0m\n"
                         "\u2714 UEFI secure boot:\x1b[32m\x1b[1mEnabled\x1b[0m\n")
        return path

    def write_bootctl(self, text=None):
        path = os.path.join(self.host_dir(), "bios", "bootctl.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.BOOTCTL_USER)
        return path

    def write_dbx_fill(self, text=None):
        path = os.path.join(self.host_dir(), "bios", "dbx-fill.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.DBX_FILL_DEFAULT)
        return path

    def secure_boot_inputs(self, dbx_fill=None, hsi=None, bootctl=None,
                           custom=None):
        """Every secure-boot input, all in a passing state."""
        self.write_summary("factory_keys", self.FACTORY_SUMMARY)
        self.write_summary("custom_keys",
                           custom if custom is not None else self.CUSTOM_SUMMARY)
        self.write_hsi_json(hsi)
        self.write_bootctl(bootctl)
        self.write_dbx_fill(dbx_fill)

    # -- cpu section fixtures ---------------------------------------------------

    LSCPU_JSON = (
        '{"lscpu": ['
        '{"field": "Virtualization:", "data": "AMD-V"},'
        '{"field": "Vulnerability Meltdown:", "data": "Not affected"},'
        '{"field": "Vulnerability Spectre v1:", "data": "Mitigation; '
        'usercopy/swapgs barriers"}]}')

    LSCPU_TXT = (
        "Virtualization:                          AMD-V\n"
        "Vulnerability Meltdown:                  Not affected\n"
        "Vulnerability Spectre v1:                Mitigation; usercopy/swapgs "
        "barriers\n")

    LSPCI_VMM = (
        "Slot:\t00:00.0\n"
        "Class:\tHost bridge\n"
        "Vendor:\tAMD\n"
        "Device:\tRoot Complex\n"
        "IOMMUGroup:\t0\n"
        "\n"
        "Slot:\t00:02.0\n"
        "Class:\tHost bridge\n"
        "Vendor:\tAMD\n"
        "Device:\tDummy\n"
        "IOMMUGroup:\t1\n"
        "\n"
        "Slot:\t00:03.1\n"
        "Class:\tPCI bridge\n"
        "Vendor:\tAMD\n"
        "Device:\tTunnel\n"
        "IOMMUGroup:\t1\n"
        "\n"
        "Slot:\t00:05.0\n"
        "Class:\tHost bridge\n"
        "Vendor:\tAMD\n"
        "Device:\tUngrouped\n"
        "\n")

    def write_lscpu(self, text=None):
        path = os.path.join(self.host_dir(), "hardware", "lscpu.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.LSCPU_JSON)
        return path

    def write_lscpu_txt(self, text=None):
        path = os.path.join(self.host_dir(), "hardware", "lscpu.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.LSCPU_TXT)
        return path

    def write_hsi_iommu(self, result="enabled"):
        path = os.path.join(self.host_dir(), "bios", "fwupd-hsi.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            json.dump({"SecurityAttributes": [
                {"AppstreamId": "org.fwupd.hsi.Iommu",
                 "HsiResult": result}]}, fh)
        return path

    def write_hsi_iommu_txt(self, result="Enabled"):
        path = os.path.join(self.host_dir(), "bios", "fwupd-hsi.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write("\x1b[1mHSI:2!\x1b[0m\n"
                     "\u2714 IOMMU:\x1b[32m\x1b[1m%s\x1b[0m\n" % result)
        return path

    def write_lspci_vmm(self, text=None):
        path = os.path.join(self.host_dir(), "hardware", "lspci-vmm.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.LSPCI_VMM)
        return path

    def cpu_inputs(self, lscpu=None, iommu="enabled", lspci=None):
        """Every cpu section input, in a passing state."""
        self.write_lscpu(lscpu)
        self.write_hsi_iommu(iommu)
        self.write_lspci_vmm(lspci)

    # -- hsi section fixtures ---------------------------------------------------

    HSI_JSON_OK = (
        '{"SecurityAttributes": ['
        '{"AppstreamId": "org.fwupd.hsi.Amd.SmmLocked", "Name": "SMM locked '
        'down", "HsiLevel": 1, "HsiResult": "locked", "HsiResultSuccess": '
        '"locked"},'
        '{"AppstreamId": "org.fwupd.hsi.Iommu", "Name": "IOMMU", '
        '"HsiLevel": 2, "HsiResult": "enabled", "HsiResultSuccess": '
        '"enabled"},'
        '{"AppstreamId": "org.fwupd.hsi.PrebootDma", "Name": "Pre-boot DMA '
        'protection", "HsiLevel": 3, "HsiResult": "enabled", '
        '"HsiResultSuccess": "enabled"},'
        '{"AppstreamId": "org.fwupd.hsi.EncryptedRam", "Name": "Encrypted '
        'RAM", "HsiLevel": 4, "HsiResult": "encrypted", "HsiResultSuccess": '
        '"encrypted"}]}')

    HSI_JSON_BELOW = (
        '{"SecurityAttributes": ['
        '{"AppstreamId": "org.fwupd.hsi.Amd.SmmLocked", "Name": "SMM locked '
        'down", "HsiLevel": 1, "HsiResult": "locked", "HsiResultSuccess": '
        '"locked"},'
        '{"AppstreamId": "org.fwupd.hsi.Iommu", "Name": "IOMMU", '
        '"HsiLevel": 2, "HsiResult": "enabled", "HsiResultSuccess": '
        '"enabled"},'
        '{"AppstreamId": "org.fwupd.hsi.Spi.ReplayProtection", "Name": "SPI '
        'replay protection", "HsiLevel": 3, "HsiResult": "not-supported", '
        '"HsiResultSuccess": "enabled", "Uri": "https://fwupd.github.io/'
        'libfwupdplugin/hsi.html#org.fwupd.hsi.Amd.SpiReplayProtection"},'
        '{"AppstreamId": "org.fwupd.hsi.EncryptedRam", "Name": "Encrypted '
        'RAM", "HsiLevel": 4, "HsiResult": "not-supported", '
        '"HsiResultSuccess": "encrypted", "Uri": "https://fwupd.github.io/'
        'libfwupdplugin/hsi.html#org.fwupd.hsi.EncryptedRam"}]}')

    def write_hsi_attrs(self, text):
        path = os.path.join(self.host_dir(), "bios", "fwupd-hsi.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def write_hsi_score_txt(self, score):
        path = os.path.join(self.host_dir(), "bios", "fwupd-hsi.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write("Host Security ID: \x1b[1mHSI:%d!\x1b[0m (v1.0)\n" % score)
        return path

    def hsi_policy(self, level):
        """An fwaudit policy with a custom ``hsi_level``."""
        d = os.path.join(self._root, "policy")
        os.makedirs(os.path.join(d, "fwsetup"), exist_ok=True)
        policy = os.path.join(d, "fwaudit.json")
        with open(policy, "w") as fh:
            json.dump({"version": 1, "fwsetup_policy": "fwsetup/",
                       "dbx_min_size": 31, "hsi_level": level}, fh)
        with open(os.path.join(d, "fwsetup", "default.json"), "w") as fh:
            json.dump({"version": 1, "policy": {}}, fh)
        return policy

    def run_report(self, policy=None, host=None):
        argv = ["report"]
        if host:
            argv.append(host)
        if policy:
            argv += ["--policy", policy]
        return run_cli(argv, self._root)

    def test_report_default_machine_writes_markdown(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "fwaudit-results.md")))
        self.assertIn("report: init: INFO", err)
        self.assertIn("report written", err)
        md = self._md()
        self.assertIn("# fwaudit report", md)
        self.assertIn("## Summary", md)
        # grouped summary, init under INFO (informational, no failure mode);
        # the section names link to their anchored sections
        self.assertIn("**INFO** (1): [Audited machine](#init)", md)
        self.assertIn("**FAIL** (0)", md)
        # each section heading carries its id as a heading attribute
        self.assertIn("## Audited machine — INFO {#init}", md)
        # the init section: "Audited machine" title, not the module name,
        # with the identity from state/manifest.json
        self.assertIn("## Audited machine — INFO", md)
        self.assertIn("**LENOVO 20UGS45F00**", md)
        self.assertIn("ThinkPad X13 Gen 1", md)     # system version
        self.assertIn("R1CET85W(1.54)", md)         # bios version
        self.assertIn("Intel", md)                  # CPU family
        self.assertIn("Audit directory", md)
        # the init section links the evidence: state/manifest.json
        self.assertIn("#### References {.unnumbered}", md)
        self.assertIn("[`manifest.json`](<state/manifest.json>)", md)
        # one-shot: no progress bookkeeping touched
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "state", "done", "report")))
        # running it again regenerates the document (no incremental state);
        # only the generated-timestamp line can differ between runs
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("**LENOVO 20UGS45F00**", self._md())

    def test_report_explicit_directory(self):
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["report", self.host_dir()], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("# fwaudit report", self._md())

    def test_report_before_init_fails(self):
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("no audit for this machine", err)

    def test_report_on_missing_directory_fails(self):
        rc, out, err = run_cli(["report", "/nonexistent/fwaudit-audit"],
                               self._root)
        self.assertEqual(rc, 1)
        self.assertIn("not an initialized fwaudit audit", err)

    def test_report_on_non_audit_directory_fails(self):
        other = tempfile.mkdtemp(prefix="fwaudit-not-an-audit-")
        self.addCleanup(shutil.rmtree, other)
        rc, out, err = run_cli(["report", other], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("state/manifest.json", err)

    def test_summary_groups_sections_by_status(self):
        # render_report is the pure core of the summary; feed it synthetic
        # results covering every status to lock the grouping order (worst
        # first) without registering extra sections.
        run_cli(["init"], self._root)
        rep = report_mod.Report(Path(self.host_dir()))
        md = report_mod.render_report(rep, [
            ("init", "SUCCESS", ["machine identity"]),
            ("check-dbx-max-size", "WARN", ["small max size"]),
            ("collect-fwts", "FAIL", ["fwts failed"]),
            ("check-iommu", "INFO", ["iommu available"]),
        ])
        self.assertIn("**FAIL** (1): [collect-fwts](#collect-fwts)", md)
        self.assertIn("**WARN** (1): [check-dbx-max-size](#check-dbx-max-size)",
                      md)
        self.assertIn("**SUCCESS** (1): [Audited machine](#init)", md)
        self.assertIn("**INFO** (1): [check-iommu](#check-iommu)", md)
        # each section heading carries its id as a heading attribute
        self.assertIn("## collect-fwts — FAIL {#collect-fwts}", md)
        self.assertIn("## Audited machine — SUCCESS {#init}", md)
        # worst-first: FAIL comes before WARN/SUCCESS/INFO
        self.assertLess(md.index("**FAIL**"), md.index("**WARN**"))
        self.assertLess(md.index("**WARN**"), md.index("**SUCCESS**"))
        self.assertLess(md.index("**SUCCESS**"), md.index("**INFO**"))

    def test_add_references_lists_existing_files(self):
        # the shared helper: a '#### References {.unnumbered}' block of
        # comma-separated relative links, blank-separated from the content
        run_cli(["init"], self._root)
        rep = report_mod.Report(Path(self.host_dir()))
        step_log = os.path.join(self.host_dir(), "logs", "steps",
                                "collect-chipsec.log")
        os.makedirs(os.path.dirname(step_log), exist_ok=True)
        with open(step_log, "w") as fh:
            fh.write("probe\n")
        lines = ["some evidence"]
        report_mod.add_references(lines, rep,
                                  ("state", "manifest.json"),
                                  ("bios", "chipsec.json"),       # absent
                                  rep.path("state", "manifest.json"),  # dupe
                                  ("logs", "steps", "collect-chipsec.log"),
                                  None)
        self.assertEqual(lines[-1], "")
        self.assertIn("#### References {.unnumbered}", lines)
        self.assertIn("", lines)
        self.assertIn("[`manifest.json`](<state/manifest.json>)",
                      "\n".join(lines))
        self.assertIn("[`collect-chipsec.log`](<logs/steps/collect-chipsec.log>)",
                      "\n".join(lines))
        # the missing file is not linked, nor the duplicate
        self.assertEqual(" ".join(lines).count("[`manifest.json`]"), 1)
        self.assertNotIn("chipsec.json", "".join(lines))
        # the block is separated from the preceding content by a blank line
        self.assertIn("some evidence\n\n#### References {.unnumbered}",
                      "\n".join(lines))
        # nothing at all (missing files / None) -> the block is skipped
        nothing = ["only content"]
        report_mod.add_references(nothing, rep, ("bios", "chipsec.json"), None)
        self.assertEqual(nothing, ["only content"])

    def test_broken_section_fails_that_section_not_the_report(self):
        # a throwing section is rendered as a FAIL block; the one-shot report
        # still completes and every other section keeps its status
        def boom(rep):
            raise RuntimeError("synthetic boom")

        report_mod.SECTIONS["boom"] = report_mod.Section(
            name="boom", func=boom, description="broken on purpose")
        self.addCleanup(_pop_section, "boom")
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 0, err)
        self.assertIn("report: boom: FAIL", err)
        md = self._md()
        self.assertIn("**FAIL** (1): [boom](#boom)", md)
        self.assertIn("**INFO** (1): [Audited machine](#init)", md)
        self.assertIn("## boom — FAIL {#boom}", md)
        self.assertIn("RuntimeError: synthetic boom", md)

    def test_section_unknown_status_fails_that_section(self):
        def weird(rep):
            return "MAYBE", ["?"]

        report_mod.SECTIONS["weird"] = report_mod.Section(
            name="weird", func=weird, description="bad status")
        self.addCleanup(_pop_section, "weird")
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## weird — FAIL", md)
        self.assertIn("unknown section status", md)

    def test_report_shows_generator_and_audit_fwaudit_versions(self):
        # the header version is the fwaudit that generated the report; the
        # init section shows the version that ran the audit (manifest) — and
        # the two need not be equal, e.g. a report made later by a newer
        # fwaudit for an older audit.
        run_cli(["init"], self._root)
        path = os.path.join(self.host_dir(), "state", "manifest.json")
        with open(path) as fh:
            data = json.load(fh)
        data["fwaudit"] = "9.9.9"                     # what "ran the audit"
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("by fwaudit %s." % fw_audit_version, md)
        self.assertIn("| fwaudit (audit run) | 9.9.9 |", md)

    def test_section_title_is_used_in_heading_and_summary(self):
        # a title replaces the dashed module name wherever the section is
        # displayed (summary and heading); without one, the name remains.
        def titled(rep):
            return "SUCCESS", "ok"

        def untitled(rep):
            return "SUCCESS", "ok"

        report_mod.SECTIONS["titled"] = report_mod.Section(
            name="titled", func=titled, title="Checked thing")
        report_mod.SECTIONS["untitled"] = report_mod.Section(
            name="untitled", func=untitled)
        self.addCleanup(_pop_section, "titled")
        self.addCleanup(_pop_section, "untitled")
        run_cli(["init"], self._root)
        rc, out, err = run_cli(["report"], self._root)
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Checked thing — SUCCESS", md)
        self.assertIn("## untitled — SUCCESS", md)
        self.assertIn("**INFO** (1): [Audited machine](#init)", md)
        self.assertIn("**SUCCESS** (2): [Checked thing](#titled), "
                      "[untitled](#untitled)", md)

    # -- uefi-configuration section ------------------------------------------

    def test_uefi_config_clean_is_info(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## UEFI configuration — INFO", md)
        self.assertIn("**INFO** (2): [Audited machine](#init), "
                      "[UEFI configuration](#uefi-configuration)", md)
        self.assertNotIn("Policy violations", md)
        self.assertNotIn("Unknown options", md)
        self.assertFalse(os.path.exists(
            os.path.join(self.host_dir(), "fwsetup-review.json")))

    def test_uefi_config_violations_fail(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        self.fake_env("FAKE_FWSETUP_VIOLATIONS", "BootLocker PhotoOnly")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("| VIOLATION | 2 |", md)
        self.assertIn("### Policy violations", md)
        self.assertIn("- **BootLocker**: `On`", md)
        self.assertIn("- **PhotoOnly**: `On`", md)
        self.assertIn("## UEFI configuration — FAIL", md)
        self.assertIn("**FAIL** (1): [UEFI configuration]"
                      "(#uefi-configuration)", md)

    def test_uefi_config_violations_show_acceptable_values(self):
        # Violation lines name the policy-accepted values worth spelling out
        # (the self-evident enable/disable booleans are already dropped by
        # fwsetup itself; the section renders what it is told).
        run_cli(["init"], self._root)
        self.write_attrs()
        self.fake_env("FAKE_FWSETUP_VIOLATIONS", "BootLocker PhotoOnly")
        self.fake_env("FAKE_FWSETUP_ACCEPTABLE",
                      "BootLocker=Auto,Custom|PhotoOnly=Daily")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("- **BootLocker**: `On` "
                      "(acceptable: `Auto`, `Custom`)", md)
        self.assertIn("- **PhotoOnly**: `On` (acceptable: `Daily`)", md)
        # a bare violation without acceptable values stays unannotated
        self.fake_env("FAKE_FWSETUP_ACCEPTABLE", "")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        self.assertIn("- **BootLocker**: `On`", self._md())
        self.assertNotIn("(acceptable:", self._md())

    def test_uefi_config_both_sources_one_section_fwupd_first(self):
        # When both dumps are present they are analyzed under one section
        # heading, the fwupdmgr version first, each source named in its block,
        # with violations sorted alphabetically.
        run_cli(["init"], self._root)
        attrs = self.write_attrs()
        hpsetup = self.write_hpsetup()
        self.fake_env("FAKE_FWSETUP_VIOLATIONS", "BootLocker Zebra Apple")
        args = self.fwsetup_args()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertEqual(md.count("## UEFI configuration"), 1)
        self.assertIn("## UEFI configuration — FAIL", md)
        # both blocks, fwupdmgr version first
        self.assertLess(md.index("### firmware-attributes.json"),
                        md.index("### HpSetup.txt"))
        self.assertLess(
            md.index("Analyzed `%s`" % attrs),
            md.index("Analyzed `%s`" % hpsetup))
        self.assertEqual(md.count("| VIOLATION | 3 |"), 2)
        # sorted violations (Apple < BootLocker < Zebra)
        apple = md.index("- **Apple**: `On`")
        locker = md.index("- **BootLocker**: `On`")
        zebra = md.index("- **Zebra**: `On`")
        self.assertLess(apple, locker)
        self.assertLess(locker, zebra)
        # identical violations need listing once: the HP block says
        # "*same as above*" instead of repeating the list
        self.assertEqual(md.count("- **Apple**: `On`"), 1)
        self.assertEqual(md.count("*same as above*"), 1)
        self.assertIn("*same as above*", md.split("### HpSetup.txt")[1])
        # each source invoked with its own format
        argv = self.read_fwsetup_args(args)
        self.assertIn(attrs, argv)
        self.assertIn(hpsetup, argv)
        self.assertIn("fwupd-json", argv)
        self.assertIn("hp-setup", argv)

    def test_uefi_config_hpsetup_violations_subset_collapses(self):
        # HpSetup.txt violations being a subset of the fwupdmgr ones show as
        # "*subset of above*" rather than a repeated list.
        run_cli(["init"], self._root)
        self.write_attrs()
        self.write_hpsetup()
        self.fake_env("FAKE_FWSETUP_VIOLATIONS", "BootLocker Zebra Apple")
        self.fake_env("FAKE_FWSETUP_VIOLATIONS_HPSETUP", "BootLocker")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertEqual(md.count("- **Apple**: `On`"), 1)   # fwupd block only
        self.assertEqual(md.count("- **BootLocker**: `On`"), 1)
        self.assertEqual(md.count("- **Zebra**: `On`"), 1)
        self.assertEqual(md.count("*subset of above*"), 1)
        self.assertIn("*subset of above*", md.split("### HpSetup.txt")[1])

    def test_uefi_config_hpsetup_violations_not_a_subset_lists_all(self):
        # A violation present in HpSetup.txt but not in the fwupdmgr dump
        # keeps both full lists (no collapse).
        run_cli(["init"], self._root)
        self.write_attrs()
        self.write_hpsetup()
        self.fake_env("FAKE_FWSETUP_VIOLATIONS", "BootLocker")
        self.fake_env("FAKE_FWSETUP_VIOLATIONS_HPSETUP", "BootLocker Zebra")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        # BootLocker is reported by both sources; Zebra only by HpSetup.txt
        self.assertEqual(md.count("- **BootLocker**: `On`"), 2)
        self.assertEqual(md.count("- **Zebra**: `On`"), 1)
        self.assertNotIn("*subset of above*", md)
        self.assertNotIn("*same as above*", md)

    def test_uefi_config_both_sources_unknowns_get_own_review(self):
        # With both sources present each unknown-producing source writes its
        # own review file (fwupdmgr / hpsetup variants), so the unknowns of
        # both are listed and mergeable without clobbering each other.
        run_cli(["init"], self._root)
        self.write_attrs()
        self.write_hpsetup()
        self.fake_env("FAKE_FWSETUP_UNKNOWN", "BuildId PhyAddr")
        policy = self.fwsetup_policy()
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        review_fwupd = os.path.join(self.host_dir(),
                                    "fwsetup-review-fwupdmgr.json")
        review_hpsetup = os.path.join(self.host_dir(),
                                      "fwsetup-review-hpsetup.json")
        self.assertTrue(os.path.exists(review_fwupd))
        self.assertTrue(os.path.exists(review_hpsetup))
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "fwsetup-review.json")))
        md = self._md()
        self.assertIn("## UEFI configuration — WARN", md)
        self.assertEqual(md.count("### Unknown options"), 2)
        # each source has its own review file, so each block also carries its
        # own review/merge workflow
        self.assertEqual(md.count("### Review the unknown options"), 2)
        self.assertNotIn("*subset of above*", md)
        self.assertIn("fwsetup policy review --review %s" % review_fwupd, md)
        self.assertIn("fwsetup policy review --review %s" % review_hpsetup,
                      md)
        self.assertIn("fwsetup policy update --review %s --policy %s --backup"
                      % (review_fwupd, self.fwsetup_update_target(policy)), md)
        self.assertIn("fwsetup policy update --review %s --policy %s --backup"
                      % (review_hpsetup, self.fwsetup_update_target(policy)),
                      md)

    def test_uefi_config_hpsetup_unknowns_subset_collapses(self):
        # HpSetup.txt unknowns being a subset of the fwupdmgr ones show as
        # "*subset of above*" (and both sources still get their own review).
        run_cli(["init"], self._root)
        self.write_attrs()
        self.write_hpsetup()
        self.fake_env("FAKE_FWSETUP_UNKNOWN", "BuildId PhyAddr")
        self.fake_env("FAKE_FWSETUP_UNKNOWN_HPSETUP", "BuildId")
        policy = self.fwsetup_policy()
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        md = self._md()
        # fwupd block lists both; the HP block collapses its one unknown
        self.assertEqual(md.count("- **BuildId**: `Off`"), 1)
        self.assertEqual(md.count("- **PhyAddr**: `Off`"), 1)
        self.assertEqual(md.count("*subset of above*"), 1)
        self.assertIn("*subset of above*", md.split("### HpSetup.txt")[1])
        # each source still wrote its own review file, and the report
        # carries each source's own review/merge workflow
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "fwsetup-review-fwupdmgr.json")))
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "fwsetup-review-hpsetup.json")))
        self.assertEqual(md.count("### Review the unknown options"), 2)

    def test_uefi_config_multiple_policy_files_note_between_commands(self):
        # A policy directory with several candidates produces one update
        # command per file, with a "choose one" comment between 'policy
        # review' and the 'policy update' list.
        run_cli(["init"], self._root)
        self.write_attrs()
        d = os.path.join(self._root, "policy")
        os.makedirs(os.path.join(d, "fwsetup"), exist_ok=True)
        with open(os.path.join(d, "fwaudit.json"), "w") as fh:
            json.dump({"version": 1, "fwsetup_policy": "fwsetup/",
                       "dbx_min_size": 31, "hsi_level": 3}, fh)
        for name in ("a.json", "b.json"):
            with open(os.path.join(d, "fwsetup", name), "w") as fh:
                json.dump({"version": 1, "policy": {}}, fh)
        policy = os.path.join(d, "fwaudit.json")
        self.fake_env("FAKE_FWSETUP_UNKNOWN", "BuildId")
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        md = self._md()
        review = os.path.join(self.host_dir(), "fwsetup-review.json")
        comment = "# choose one of the following commands to merge reviews " \
                  "into the appropriate policy"
        update_a = "fwsetup policy update --review %s --policy %s --backup" \
                   % (review, os.path.join(d, "fwsetup", "a.json"))
        update_b = "fwsetup policy update --review %s --policy %s --backup" \
                   % (review, os.path.join(d, "fwsetup", "b.json"))
        order = [md.index(x) for x in (
            "fwsetup policy review --review %s" % review, comment,
            update_a, update_b)]
        self.assertEqual(order, sorted(order))

    def test_uefi_config_hpsetup_without_fwupd_dump(self):
        # The HP report alone is enough: no fwupd attributes dump required.
        run_cli(["init"], self._root)
        hpsetup = self.write_hpsetup()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("Analyzed `%s`" % hpsetup, md)
        self.assertIn("## UEFI configuration — INFO", md)

    def test_uefi_config_unknowns_write_review_and_warn(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        self.fake_env("FAKE_FWSETUP_UNKNOWN", "BuildId PhyAddr")
        policy = self.fwsetup_policy()
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        review = os.path.join(self.host_dir(), "fwsetup-review.json")
        self.assertTrue(os.path.exists(review))
        with open(review) as fh:
            data = json.load(fh)
        self.assertEqual(sorted(data["review"]), ["BuildId", "PhyAddr"])
        md = self._md()
        self.assertIn("## UEFI configuration — WARN", md)
        self.assertIn("**WARN** (7): [UEFI configuration]"
                      "(#uefi-configuration), [Secure Boot](#secure-boot), "
                      "[CPU](#cpu), [HSI](#hsi), [TPM](#tpm), [Firmware image]"
                      "(#firmware-image), [Chipsec](#chipsec)", md)
        self.assertIn("### Unknown options", md)
        self.assertIn("- **BuildId**: `Off` (values not covered: `On`, `Off`)", md)
        self.assertIn("(freshly written by this run)", md)
        self.assertIn("fwsetup policy review --review %s" % review, md)
        self.assertIn(
            "fwsetup policy update --review %s --policy %s --backup"
            % (review, self.fwsetup_update_target(policy)), md)

    def test_uefi_config_existing_review_conflict_saves_new(self):
        # An existing review file that no longer matches this run is never
        # clobbered: the run's fresh copy goes to <review>.new, the report
        # still lists the unknown options, and warns about the conflict.
        run_cli(["init"], self._root)
        self.write_attrs()
        review = os.path.join(self.host_dir(), "fwsetup-review.json")
        sentinel = '{"version": 1, "review": {"Keep Me": {"current": "A"}}}\n'
        with open(review, "w") as fh:
            fh.write(sentinel)
        self.fake_env("FAKE_FWSETUP_UNKNOWN", "BuildId")
        args = self.fwsetup_args()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        # the user's review is preserved verbatim
        with open(review) as fh:
            self.assertEqual(fh.read(), sentinel)
        # this run's review is saved separately, not over the user's file
        new_review = review + ".new"
        self.assertTrue(os.path.exists(new_review))
        with open(new_review) as fh:
            data = json.load(fh)
        self.assertEqual(list(data["review"]), ["BuildId"])
        # fwsetup wrote to a scratch file; the editable review was untouched
        argv = self.read_fwsetup_args(args)
        self.assertIn("--review", argv)
        self.assertTrue(argv[argv.index("--review") + 1].endswith(".tmp"))
        self.assertNotEqual(argv[argv.index("--review") + 1], review)
        md = self._md()
        # the unknown listing is still present even though a review existed
        self.assertIn("### Unknown options", md)
        self.assertIn("- **BuildId**: `Off` (values not covered: `On`, `Off`)", md)
        self.assertIn("saved as `%s` instead" % new_review, md)
        self.assertIn("## UEFI configuration — WARN", md)

    def test_uefi_config_existing_review_unchanged_skips_copy(self):
        # When the on-disk review already equals this run's decisions, the
        # copy is skipped (no .new, no clobbering) and the report lists the
        # unknowns with the "already covered" guidance.
        run_cli(["init"], self._root)
        self.write_attrs()
        review = os.path.join(self.host_dir(), "fwsetup-review.json")
        pre = ('{"version": 1, "review": {"BuildId": {"current": "Off", '
               '"unknown": ["On", "Off"]}}}\n')
        with open(review, "w") as fh:
            fh.write(pre)
        self.fake_env("FAKE_FWSETUP_UNKNOWN", "BuildId")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        with open(review) as fh:
            self.assertEqual(json.load(fh), json.loads(pre))
        self.assertFalse(os.path.exists(review + ".new"))
        md = self._md()
        self.assertIn("### Unknown options", md)
        self.assertIn("- **BuildId**: `Off` (values not covered: `On`, `Off`)", md)
        self.assertIn("A review file already exists at `%s` and already "
                      "covers these options" % review, md)
        self.assertNotIn("freshly written by this run", md)
        self.assertIn("## UEFI configuration — WARN", md)

    def test_uefi_config_missing_dump_warns(self):
        run_cli(["init"], self._root)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## UEFI configuration — WARN", md)
        self.assertIn("no `bios/HpSetup.txt` (the `collect-hp-attributes` "
                      "step) nor `bios/firmware-attributes.json`", md)

    def test_uefi_config_missing_policy_warns(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        missing = os.path.join(self._root, "nope", "fwaudit.json")
        rc, out, err = self.run_report(missing)
        self.assertEqual(rc, 0, err)
        self.assertIn("fwaudit policy file not found", self._md())

    def test_uefi_config_missing_fwsetup_binary_warns(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        nopath = tempfile.mkdtemp(prefix="fwaudit-nofwsetup-")
        self.addCleanup(shutil.rmtree, nopath)
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = nopath
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        # …and no sibling next to the running fwaudit either (in-process,
        # sys.argv[0] would otherwise resolve to this checkout's scripts/
        # dir, where the real fwsetup lives): point it at an empty dir.
        bare = tempfile.mkdtemp(prefix="fwaudit-bare-")
        self.addCleanup(shutil.rmtree, bare)
        old_argv = list(sys.argv)
        sys.argv = [os.path.join(bare, "fwaudit")]
        self.addCleanup(setattr, sys, "argv", old_argv)
        rc, out, err = self.run_report(self.fwsetup_policy(),
                                       host=self.host_dir())
        self.assertEqual(rc, 0, err)
        self.assertIn("fwsetup is not on PATH", self._md())

    def test_uefi_config_uses_colocated_fwsetup(self):
        # fwsetup missing on PATH but present next to the running fwaudit
        # (the scripts/ checkout without scripts on PATH): the section runs
        # ``fwsetup check`` against that sibling binary instead of warning.
        run_cli(["init"], self._root)
        self.write_attrs()
        sibling = tempfile.mkdtemp(prefix="fwaudit-colocated-")
        self.addCleanup(shutil.rmtree, sibling)
        fake = os.path.join(sibling, "fwsetup")
        with open(fake, "w") as fh:
            fh.write(FAKE_FWSETUP)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
        nopath = tempfile.mkdtemp(prefix="fwaudit-nofwsetup-")
        self.addCleanup(shutil.rmtree, nopath)
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = nopath
        self.addCleanup(os.environ.__setitem__, "PATH", old)
        args = self.fwsetup_args()
        self.fake_env("FAKE_FWSETUP_OK", "23")
        old_argv = list(sys.argv)
        sys.argv = [os.path.join(sibling, "fwaudit")]
        self.addCleanup(setattr, sys, "argv", old_argv)
        rc, out, err = self.run_report(self.fwsetup_policy(),
                                       host=self.host_dir())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## UEFI configuration — INFO", md)
        self.assertNotIn("fwsetup is not on PATH", md)
        self.assertIn("| OK | 23 |", md)  # the sibling binary's output
        argv = self.read_fwsetup_args(args)
        self.assertEqual(argv[0], "# check")          # the check did run…
        self.assertEqual(argv[1], "check")            # …with the subcommand…
        self.assertEqual(Path(argv[2]).name,          # …on the collected dump
                         "firmware-attributes.json")

    def test_uefi_config_fwsetup_error_is_fail(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        self.fake_env("FAKE_FWSETUP_RC", "1")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## UEFI configuration — FAIL", md)
        self.assertIn("`fwsetup check` failed (rc=1)", md)

    # -- secure-boot section --------------------------------------------------

    def test_secure_boot_all_pass_is_success(self):
        run_cli(["init"], self._root)
        self.secure_boot_inputs()
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — SUCCESS", md)
        self.assertIn("**SUCCESS** (1): [Secure Boot](#secure-boot)", md)
        self.assertIn("**INFO** (2): [Audited machine](#init), "
                      "[UEFI configuration](#uefi-configuration)", md)
        # factory keys: PK/KEK/db certificates, dbx as a bare count, and no
        # MOK store leaks into the report
        self.assertIn("- **PK**: `HP UEFI Secure Boot PK 2024`", md)
        self.assertIn("- **dbx**: 2 entries", md)
        self.assertNotIn("fedoraca", md)
        # custom keys, HSI and dbx capacity all reported
        self.assertIn("- **PK**: `mkosi of kerneis`", md)
        self.assertIn("- **dbx**: 0 entries", md)
        self.assertIn("`UEFI secure boot` (org.fwupd.hsi.Uefi.SecureBoot): "
                      "`enabled` — Secure Boot is enforced by default.", md)
        self.assertIn("`Secure Boot: enabled (user)`", md)
        self.assertIn("accepted up to **31 KiB** of new entries (policy "
                      "requires at least 31 KiB)", md)

    def test_secure_boot_hsi_missing_attribute_warns(self):
        # The HSI JSON exists but never tests Secure Boot: inconclusive.
        run_cli(["init"], self._root)
        self.secure_boot_inputs(hsi='{"SecurityAttributes": []}')
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — WARN", md)
        self.assertIn("cannot be checked", md)

    def test_secure_boot_hsi_disabled_value_fails(self):
        run_cli(["init"], self._root)
        self.secure_boot_inputs(
            hsi='{"SecurityAttributes": [{"AppstreamId": '
                '"org.fwupd.hsi.Uefi.SecureBoot", '
                '"HsiResult": "disabled"}]}')
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("was **not** enforced at boot", md)

    def test_secure_boot_hsi_txt_fallback(self):
        # With no JSON dump the ANSI-coloured text output is enough.
        run_cli(["init"], self._root)
        self.secure_boot_inputs(hsi=None)
        os.remove(os.path.join(self.host_dir(), "bios", "fwupd-hsi.json"))
        self.write_hsi_txt()
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — SUCCESS", md)
        self.assertIn("`UEFI secure boot` (fwupd-hsi.txt): `Enabled`", md)

    def test_secure_boot_factory_configuration_lists_oem_bootloaders(self):
        # The 'Factory configuration' subsection lists the boot entries of
        # bios/bootctl.txt's 'Boot Loaders Listed in EFI Variables:' section
        # (Title and File per bootloader the OEM left in the firmware).
        run_cli(["init"], self._root)
        self.secure_boot_inputs(bootctl=(
            "# bootctl status\nSystem:\n"
            "   Secure Boot: enabled (user)\n\n"
            "Boot Loaders Listed in EFI Variables:\n"
            "        Title: Windows Boot Manager\n"
            "           ID: 0x0001\n"
            "       Status: active, boot-order\n"
            "    Partition: /dev/disk/by-partuuid/"
            "99e3bece-7116-4708-a335-f7874e503a04\n"
            "         File: \u2514\u2500/efi//EFI/Microsoft/Boot/"
            "bootmgfw.efi\n\n"
            "Boot Loader Entry Locations:\n"
            "          ESP: /efi\n"))
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — SUCCESS", md)
        self.assertIn("### Factory configuration", md)
        self.assertNotIn("### Secure Boot (HSI)", md)
        self.assertIn("OEM bootloaders in the EFI variables", md)
        # the box-drawing prefix bootctl prints is stripped from the path
        self.assertIn("**Windows Boot Manager**: "
                      "`/efi//EFI/Microsoft/Boot/bootmgfw.efi`", md)
        self.assertNotIn("**Windows Boot Manager**: "
                         "`\u2514\u2500/efi//EFI/Microsoft/Boot/bootmgfw.efi`",
                         md)
        # the subsection's references now include bootctl.txt
        self.assertIn("[`bootctl.txt`](<bios/bootctl.txt>)", md)

    def test_secure_boot_bootctl_setup_mode_fails(self):
        # Still in Setup Mode: the custom-keys switch did not take.
        run_cli(["init"], self._root)
        self.secure_boot_inputs(
            bootctl="# bootctl status\nSystem:\n"
                    "   Secure Boot: enabled (setup)\n\n")
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("expected `Secure Boot: enabled (user)`", md)

    def test_secure_boot_bootctl_disabled_fails(self):
        run_cli(["init"], self._root)
        self.secure_boot_inputs(
            bootctl="# bootctl status\nSystem:\n"
                    "   Secure Boot: disabled\n\n")
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("expected `Secure Boot: enabled (user)`", md)

    def test_secure_boot_no_custom_pk_fails(self):
        # The pivot wrote nothing: the custom summary exists but has no PK.
        run_cli(["init"], self._root)
        self.secure_boot_inputs(
            custom="[MokListRT]\n[PK]\n[KEK]\n[db]\n[dbx]\n")
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("lists **no PK**", md)

    def test_secure_boot_dbx_below_policy_default_fails(self):
        run_cli(["init"], self._root)
        self.secure_boot_inputs(dbx_fill="3 success\n7 success\n15 success\n"
                                          "31 fail apply\n")
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("accepted at most **15 KiB**", md)
        self.assertIn("below the policy-required **31 KiB**", md)

    def test_secure_boot_dbx_respects_policy_field(self):
        # dbx_min_size in the policy raises the bar and lowers it back.
        run_cli(["init"], self._root)
        d = os.path.join(self._root, "policy")
        os.makedirs(os.path.join(d, "fwsetup"), exist_ok=True)
        policy = os.path.join(d, "fwaudit.json")
        with open(policy, "w") as fh:
            json.dump({"version": 1, "fwsetup_policy": "fwsetup/",
                       "dbx_min_size": 63, "hsi_level": 3}, fh)
        with open(os.path.join(d, "fwsetup", "default.json"), "w") as fh:
            json.dump({"version": 1, "policy": {}}, fh)
        self.secure_boot_inputs()
        self.write_attrs()
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("policy-required **63 KiB**", md)
        # a lower bar the firmware meets passes the dbx check
        with open(policy, "w") as fh:
            json.dump({"version": 1, "fwsetup_policy": "fwsetup/",
                       "dbx_min_size": 31, "hsi_level": 3}, fh)
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        self.assertIn("## Secure Boot — SUCCESS", self._md())

    def test_secure_boot_dbx_no_success_fails(self):
        run_cli(["init"], self._root)
        self.secure_boot_inputs(dbx_fill="3 fail apply\n7 fail apply\n")
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — FAIL", md)
        self.assertIn("records **no successful** dbx write", md)

    def test_secure_boot_missing_inputs_warn(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Secure Boot — WARN", md)
        self.assertIn("no `bios/factory_keys/summary.txt`", md)
        self.assertNotIn("## Secure Boot — FAIL", md)

    # -- cpu section -----------------------------------------------------------

    def test_cpu_all_pass_is_success(self):
        run_cli(["init"], self._root)
        self.cpu_inputs()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — SUCCESS", md)
        self.assertIn("**SUCCESS** (1): [CPU](#cpu)", md)
        self.assertIn("**INFO** (1): [Audited machine](#init)", md)
        self.assertIn("CPU virtualization (`hardware/lscpu.*`): **AMD-V**", md)
        self.assertIn("`IOMMU` (org.fwupd.hsi.Iommu): `enabled` — IOMMU is "
                      "**enabled**.", md)
        # grouping: IOMMUGroup property from lspci -vmm, group 1 holds two
        # devices, the ungrouped one comes last
        self.assertIn("Devices by kernel IOMMU group "
                      "(`hardware/lspci-vmm.txt`):", md)
        self.assertIn("| 0 | `00:00.0` Host bridge: AMD Root Complex |", md)
        self.assertIn(
            "| 1 | `00:02.0` Host bridge: AMD Dummy<br>"
            "`00:03.1` PCI bridge: AMD Tunnel |", md)
        self.assertIn("| *no group* | `00:05.0` Host bridge: AMD Ungrouped |",
                      md)
        self.assertIn("All known vulnerabilities are mitigated.", md)

    def test_cpu_iommu_disabled_fails(self):
        run_cli(["init"], self._root)
        self.cpu_inputs(iommu="disabled")
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — FAIL", md)
        self.assertIn("expected `enabled`; IOMMU is **disabled**.", md)

    def test_cpu_unmitigated_vuln_fails(self):
        run_cli(["init"], self._root)
        self.cpu_inputs(lscpu=json.dumps({"lscpu": [
            {"field": "Virtualization:", "data": "AMD-V"},
            {"field": "Vulnerability Meltdown:", "data": "Not affected"},
            {"field": "Vulnerability Old microcode:", "data": "Vulnerable"}]}))
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — FAIL", md)
        self.assertIn("**1 vulnerability not mitigated:**", md)
        self.assertIn("- **Old microcode**: `Vulnerable`", md)

    def test_cpu_mitigation_not_supported_fails(self):
        # "Mitigation not supported" is not a working mitigation.
        run_cli(["init"], self._root)
        self.cpu_inputs(lscpu=json.dumps({"lscpu": [
            {"field": "Virtualization:", "data": "VT-x"},
            {"field": "Vulnerability Spec store bypass:", "data":
             "Mitigation not supported"}]}))
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — FAIL", md)
        self.assertIn("- **Spec store bypass**: `Mitigation not supported`",
                      md)

    def test_cpu_missing_inputs_warn(self):
        run_cli(["init"], self._root)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — WARN", md)
        self.assertIn("virtualization support cannot be checked", md)
        self.assertIn("the IOMMU state cannot be checked", md)
        self.assertIn("CPU mitigations cannot be checked", md)

    def test_cpu_lscpu_txt_fallback(self):
        # Without lscpu.json the text dump carries the same fields.
        run_cli(["init"], self._root)
        self.cpu_inputs()
        os.remove(os.path.join(self.host_dir(), "hardware", "lscpu.json"))
        self.write_lscpu_txt()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — SUCCESS", md)
        self.assertIn("**AMD-V**", md)
        self.assertIn("All known vulnerabilities are mitigated.", md)

    def test_cpu_hsi_txt_fallback_iommu(self):
        # The IOMMU result can also come from the ANSI-coloured text dump.
        run_cli(["init"], self._root)
        self.cpu_inputs()
        os.remove(os.path.join(self.host_dir(), "bios", "fwupd-hsi.json"))
        self.write_hsi_iommu_txt()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## CPU — SUCCESS", md)
        self.assertIn("`IOMMU` (fwupd-hsi.txt): `Enabled`", md)

    # -- hsi section -----------------------------------------------------------

    def test_hsi_meets_policy_success(self):
        run_cli(["init"], self._root)
        self.write_hsi_attrs(self.HSI_JSON_OK)      # score 4, all levels pass
        self.write_hsi_score_txt(4)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## HSI — SUCCESS", md)
        self.assertIn("Recomputed from `bios/fwupd-hsi.json`: **4**.", md)
        self.assertIn("The policy requires **HSI ≥ 3**: reached.", md)
        self.assertIn("matches the recomputation.", md)
        self.assertIn("All HSI attributes match their expected result.", md)
        self.assertNotIn("Failed tests by level", md)

    def test_hsi_below_policy_fails(self):
        run_cli(["init"], self._root)
        self.write_hsi_attrs(self.HSI_JSON_BELOW)   # HSI-3 and HSI-4 tests fail
        self.write_hsi_score_txt(2)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## HSI — FAIL", md)
        self.assertIn("Recomputed from `bios/fwupd-hsi.json`: **2**.", md)
        self.assertIn("the machine reaches **2** — below it.", md)
        self.assertIn("matches the recomputation.", md)
        # failures listed per level, one blank line between the level
        # blocks (so the next heading is not a lazy list item)
        self.assertLess(md.index("#### HSI-3"), md.index("#### HSI-4"))
        self.assertRegex(md, r"`not-supported` \(expected `enabled`\)\n\n"
                             r"#### HSI-4")
        # a failed test's name links to the attribute's Uri documentation
        self.assertIn("- ✘ **[SPI replay protection](<https://fwupd.github.io/"
                      "libfwupdplugin/hsi.html#org.fwupd.hsi.Amd."
                      "SpiReplayProtection>)**: `not-supported` "
                      "(expected `enabled`)", md)
        self.assertIn("- ✘ **[Encrypted RAM](<https://fwupd.github.io/"
                      "libfwupdplugin/hsi.html#org.fwupd.hsi.EncryptedRam>)**: "
                      "`not-supported` (expected `encrypted`)", md)

    def test_hsi_sanity_mismatch_warns(self):
        # Score passes, but the text report disagrees with the recomputation:
        # a WARN (data or parser drift), not a security FAIL.
        run_cli(["init"], self._root)
        self.write_hsi_attrs(self.HSI_JSON_OK)      # recomputed 4
        self.write_hsi_score_txt(3)                 # but the text says 3
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## HSI — WARN", md)
        self.assertIn("sanity check mismatch:", md)
        self.assertIn("reports **HSI:3**", md)
        self.assertIn("the recomputation reaches **4**.", md)
        self.assertNotIn("the machine reaches", md)

    def test_hsi_policy_level_override(self):
        # A policy raising the bar fails; a lower target the machine meets
        # succeeds — hsi_level is a mandatory policy field, not a constant.
        run_cli(["init"], self._root)
        self.write_hsi_attrs(self.HSI_JSON_OK)      # score 4
        self.write_hsi_score_txt(4)
        policy = self.hsi_policy(5)
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        self.assertIn("## HSI — FAIL", self._md())
        self.assertIn("The policy requires **HSI ≥ 5**; the machine reaches "
                      "**4** — below it.", self._md())
        policy = self.hsi_policy(4)
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        self.assertIn("## HSI — SUCCESS", self._md())
        self.assertIn("The policy requires **HSI ≥ 4**: reached.", self._md())

    def test_hsi_missing_json_warns(self):
        run_cli(["init"], self._root)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## HSI — WARN", md)
        self.assertIn("the HSI cannot be recomputed.", md)

    def test_hsi_missing_txt_warns(self):
        run_cli(["init"], self._root)
        self.write_hsi_attrs(self.HSI_JSON_OK)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## HSI — WARN", md)
        self.assertIn("cannot be cross-checked", md)

    def test_report_policy_flag_and_env_override(self):
        run_cli(["init"], self._root)
        self.write_attrs()
        args = self.fwsetup_args()
        policy = self.fwsetup_policy()
        rc, out, err = self.run_report(policy)
        self.assertEqual(rc, 0, err)
        argv = self.read_fwsetup_args(args)
        self.assertIn(str((Path(policy).resolve().parent / "fwsetup")), argv)
        # $FWAUDIT_POLICY drives the same resolution when --policy is absent
        self.fake_env("FWAUDIT_POLICY", policy)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        self.assertIn(str((Path(policy).resolve().parent / "fwsetup")),
                      self.read_fwsetup_args(args))

    # -- tpm section ----------------------------------------------------------

    TPM_IDENTITY_DISCRETE = (
        '{"family_indicator": "2.0", "level": 0, "revision": "1.59", '
        '"manufacturer": "NTC", "vendor_string": "NPCT75x_\\"!#>rls", '
        '"firmware_version": "7.2.262145"}')

    TPM_IDENTITY_FIRMWARE = (
        '{"family_indicator": "2.0", "manufacturer": "INTC", '
        '"vendor_string": "Intel(R) PTT", "firmware_version": "300.4.0.1"}')

    TPM_IDENTITY_UNKNOWN = (
        '{"family_indicator": "2.0", "manufacturer": "XXXX", '
        '"vendor_string": "Mystery"}')

    TPM_IDENTITY_1_2 = (
        '{"family_indicator": "1.2", "manufacturer": "NTC", '
        '"vendor_string": "NPCT"}')

    TPM_RECOMPUTE_OK = "Matched per TPM bank calculated digest(s).\n"
    TPM_RECOMPUTE_SHA1 = "Matched SHA1 padded TPM digest(s).\n"
    TPM_RECOMPUTE_FAIL = ("Failed to match per TPM bank or SHA1 padded TPM "
                          "digest(s).\n")

    def write_tpm_identity(self, text=None):
        """bios/tpm-identity.json, a passing discrete NTC 2.0 by default."""
        path = os.path.join(self.host_dir(), "bios", "tpm-identity.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text if text is not None else self.TPM_IDENTITY_DISCRETE)
        return path

    def write_tpm_pcrlogs(self, recompute=None, pcrs=None):
        """bios/recompute_ima.txt + a systemd-pcrlock.json ``pcrs`` array.

        ``pcrs`` is a list of PCI dicts; the default is every PCR 0-23
        matching (true ``hashMatchesEventLog``), PCR 10 excluded."""
        bios = os.path.join(self.host_dir(), "bios")
        os.makedirs(bios, exist_ok=True)
        with open(os.path.join(bios, "recompute_ima.txt"), "w") as fh:
            fh.write(recompute if recompute is not None
                     else self.TPM_RECOMPUTE_OK)
        if pcrs is None:
            pcrs = [{"pcr": pcr, "pcrname": "ima" if pcr == 10
                     else "pcr%d" % pcr, "hashMatchesEventLog": True}
                    for pcr in range(24)]
        with open(os.path.join(bios, "systemd-pcrlock.json"), "w") as fh:
            json.dump({"pcrs": pcrs}, fh)

    def test_tpm_all_pass_is_success(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — SUCCESS", md)
        self.assertIn("**SUCCESS** (1): [TPM](#tpm)", md)
        # the identity properties and the discrete-nature verdict
        self.assertIn("- TPM version (family indicator): **2.0**", md)
        self.assertIn("- Manufacturer (`NTC`): **Nuvoton**", md)
        self.assertIn("- Nature: **discrete TPM**", md)
        self.assertIn("The TPM is a **discrete TPM 2.0** (Nuvoton).", md)
        # both PCR-log blocks pass
        self.assertIn("replays into **PCR 10** matching the live TPM", md)
        self.assertIn("`hashMatchesEventLog` true for all **23** checked "
                      "PCRs", md)
        # references: the assessed files and the collecting step's log
        self.assertIn("[`tpm-identity.json`](<bios/tpm-identity.json>)", md)
        self.assertIn("[`recompute_ima.txt`](<bios/recompute_ima.txt>)", md)
        self.assertIn("[`systemd-pcrlock.json`](<bios/systemd-pcrlock.json>)",
                      md)
        # the collecting step's log is linked when it exists (as in a real
        # audit); in this fixture no collect-tpm ran, so only the data files
        self.assertNotIn("collect-tpm.log]", md)

    def test_tpm_firmware_tpm_fails(self):
        # Intel PTT: a firmware TPM — not a discrete chip, so the check fails
        run_cli(["init"], self._root)
        self.write_tpm_identity(self.TPM_IDENTITY_FIRMWARE)
        self.write_tpm_pcrlogs()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — FAIL", md)
        self.assertIn("- Nature: **firmware TPM**", md)
        self.assertIn("The TPM is a **firmware TPM** (Intel)", md)
        self.assertIn("not a standalone discrete TPM chip", md)
        self.assertNotIn("discrete TPM 2.0", md)

    def test_tpm_not_version_2_fails(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity(self.TPM_IDENTITY_1_2)
        self.write_tpm_pcrlogs()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — FAIL", md)
        self.assertIn("The TPM family indicator is **1.2** — not a TPM 2.0.",
                      md)

    def test_tpm_unknown_vendor_warns(self):
        # A CAP_VID outside the registry: nature cannot be established.
        run_cli(["init"], self._root)
        self.write_tpm_identity(self.TPM_IDENTITY_UNKNOWN)
        self.write_tpm_pcrlogs()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — WARN", md)
        self.assertIn("- Nature: **unknown**", md)
        self.assertIn("`XXXX` is not a known TCG CAP_VID", md)

    def test_tpm_missing_identity_warns(self):
        run_cli(["init"], self._root)
        self.write_tpm_pcrlogs()
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — WARN", md)
        self.assertIn("No `bios/tpm-identity.json`", md)
        self.assertIn("cannot be assessed", md)
        # nothing linked for the missing identity, only the step log
        self.assertNotIn("tpm-identity.json]", md)

    def test_tpm_ima_recompute_failed_fails(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs(recompute=self.TPM_RECOMPUTE_FAIL)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — FAIL", md)
        self.assertIn("**the replay failed to match the live TPM**", md)

    def test_tpm_ima_recompute_sha1_variant_matches(self):
        # evmctl also ends with the SHA1-padded success line.
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs(recompute=self.TPM_RECOMPUTE_SHA1)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        self.assertIn("## TPM — SUCCESS", self._md())
        self.assertIn("`Matched SHA1 padded TPM digest(s).`", self._md())

    def test_tpm_ima_recompute_no_verdict_warns(self):
        # Neither a matched nor a failed summary: unverifiable.
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs(
            recompute="ima_measurement: replaying IMA log from: x\n"
                      "violations: 0\n")
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — WARN", md)
        self.assertIn("carries no replay verdict", md)
        self.assertIn("cannot be verified", md)

    def test_tpm_missing_recompute_warns(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs()
        os.remove(os.path.join(self.host_dir(), "bios", "recompute_ima.txt"))
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        self.assertIn("## TPM — WARN", self._md())
        self.assertIn("no `bios/recompute_ima.txt`", self._md())

    def test_tpm_pcrlock_mismatch_fails(self):
        # PCR 7 and 22 mismatch the event-log replay; PCR 10 (the IMA
        # register, runtime-extended) always mismatches and is not counted.
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        pcrs = [{"pcr": pcr,
                 "pcrname": "ima" if pcr == 10 else "pcr%d" % pcr,
                 "hashMatchesEventLog": pcr not in (7, 10, 22)}
                for pcr in range(24)]
        self.write_tpm_pcrlogs(pcrs=pcrs)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — FAIL", md)
        self.assertIn("**2 PCRs do not match** the event-log replay:", md)
        self.assertIn("- `PCR 7` (`pcr7`): `hashMatchesEventLog` **false**",
                      md)
        self.assertIn("- `PCR 22` (`pcr22`): `hashMatchesEventLog` "
                      "**false**", md)
        # PCR 10's own mismatch is ignored, not reported
        self.assertNotIn("`PCR 10`", md)
        self.assertNotIn("hashMatchesEventLog` **false**\n- `PCR 10`", md)
        self.assertIn("replays into **PCR 10** matching the live TPM", md)

    def test_tpm_pcrlock_single_mismatch_grammar(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        pcrs = [{"pcr": 4, "pcrname": "pcr4",
                 "hashMatchesEventLog": False}]
        self.write_tpm_pcrlogs(pcrs=pcrs)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        self.assertIn("**1 PCR does not match** the event-log replay:",
                      self._md())

    def test_tpm_pcrlock_missing_warns(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        bios = os.path.join(self.host_dir(), "bios")
        os.makedirs(bios, exist_ok=True)
        with open(os.path.join(bios, "recompute_ima.txt"), "w") as fh:
            fh.write(self.TPM_RECOMPUTE_OK)
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — WARN", md)
        self.assertIn("no `bios/systemd-pcrlock.json`", md)
        self.assertNotIn("collect-tpm.log`](<logs/steps", md)

    def test_tpm_pcrlock_garbled_prefix_still_parses(self):
        # Older captures merged the tool's stderr in front of the JSON; the
        # section locates the first '{' instead of assuming line 1.
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs()
        path = os.path.join(self.host_dir(), "bios", "systemd-pcrlock.json")
        with open(path, "w") as fh:
            fh.write("Didn't find component '950-shutdown' in event log.\n"
                     "Skipped 2 components (950-shutdown, 990-final).\n")
            fh.write('{"pcrs": [{"pcr": 4, "pcrname": null, '
                     '"hashMatchesEventLog": false},\n'
                     '{"pcr": 8, "pcrname": null, '
                     '"hashMatchesEventLog": true}]}\n')
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## TPM — FAIL", md)
        self.assertIn("**1 PCR does not match** the event-log replay:", md)
        self.assertIn("- `PCR 4`: `hashMatchesEventLog` **false**", md)
        # PCR 8 passes: it is not listed
        self.assertNotIn("`PCR 8`", md)

    def test_tpm_pcrlock_json_invalid_warns(self):
        run_cli(["init"], self._root)
        self.write_tpm_identity()
        self.write_tpm_pcrlogs()
        with open(os.path.join(self.host_dir(), "bios",
                               "systemd-pcrlock.json"), "w") as fh:
            fh.write("{ not json\n")
        rc, out, err = self.run_report()
        self.assertEqual(rc, 0, err)
        self.assertIn("## TPM — WARN", self._md())
        self.assertIn("is not valid JSON", self._md())

    # -- firmware-image section fixtures ----------------------------------------

    FWHUNT_OK = (
        "# fwhunt_scan_analyzer.py scan-firmware -d /usr/local/lib/fwhunt/rules "
        "/srv/.../bios/spibios_16MB_vX.bin\n"
        "Scanner result BRLY-2021-036 (variant: default) No threat detected\n"
        "Scanner result CVE-2023-45233 (variant: variant1) No threat detected\n")

    FWHUNT_TRIGGERED = (
        "# fwhunt_scan_analyzer.py scan-firmware -d /usr/local/lib/fwhunt/rules "
        "/srv/.../bios/spibios_16MB_vX.bin\n"
        "Scanner result BRLY-2021-007 (variant: default) FwHunt rule has been "
        "triggered and threat detected! (0138)\n"
        "Scanner result CVE-2023-45230 (variant: variant2) No threat detected\n")

    def write_fwhunt_report(self, content=None,
                            name="spibios_16MB_vX.bin.txt"):
        path = os.path.join(self.host_dir(), "bios", "fwhunt", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content if content is not None else self.FWHUNT_OK)
        return path

    def write_fwhunt_txt(self, content=None):
        path = os.path.join(self.host_dir(), "bios", "fwhunt.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content if content is not None
                     else self.FWHUNT_TRIGGERED)
        return path

    def write_dump(self, name="spibios_16MB_vX.bin", size=4096):
        path = os.path.join(self.host_dir(), "bios", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(b"0" * size)
        return path

    def test_firmware_image_clean_success(self):
        run_cli(["init"], self._root)
        self.write_dump()
        self.write_fwhunt_report()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — SUCCESS", md)
        # the dumps subsection lists each bios/spibios_*.bin with its size
        self.assertIn("### Firmware dumps", md)
        self.assertIn("- `spibios_16MB_vX.bin`: **4096** bytes", md)
        self.assertIn("Every firmware image was dumped non-empty and "
                      "scanned.", md)
        # the FwHunt subsection finds no known vulnerability
        self.assertIn("### Known vulnerabilities (FwHunt)", md)
        self.assertIn("No FwHunt rule triggered across **2** scanner results",
                      md)
        self.assertNotIn("triggered and threat detected", md)

    def test_firmware_image_triggered_fails(self):
        # any line carrying the "triggered" verdict fails the section, and
        # the offending line is shown verbatim in the report
        run_cli(["init"], self._root)
        self.write_dump()
        self.write_fwhunt_report(self.FWHUNT_TRIGGERED)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — FAIL", md)
        self.assertIn("**1 FwHunt rule triggered:**", md)
        self.assertIn("Scanner result BRLY-2021-007 (variant: default) "
                      "FwHunt rule has been triggered and threat detected! "
                      "(0138)", md)
        self.assertNotIn("No FwHunt rule triggered", md)

    def test_firmware_image_missing_warns(self):
        # no dump at all -> the firmware image could not be dumped
        run_cli(["init"], self._root)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — WARN", md)
        self.assertIn("could not be dumped", md)

    def test_firmware_image_no_scan_warns(self):
        # the dump did not land: the scan only records an error
        run_cli(["init"], self._root)
        self.write_dump()
        self.write_fwhunt_report(
            "# fwhunt_scan_analyzer.py scan-firmware -d /usr/local/lib/fwhunt "
            "rules /srv/.../bios/spibios_16MB_vX.bin\n"
            "ERROR check image path\n")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — WARN", md)
        self.assertIn("produced no scanner result", md)
        self.assertIn("ERROR check image path", md)

    def test_firmware_image_legacy_combined_ignored(self):
        # bios/fwhunt.txt was a legacy concatenated layout; a modern audit
        # reads per-image reports only, so the combined file is ignored and
        # the dump simply shows as never scanned.
        run_cli(["init"], self._root)
        self.write_dump()
        self.write_fwhunt_txt(self.FWHUNT_TRIGGERED)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — WARN", md)
        self.assertIn("never scanned", md)
        self.assertNotIn("triggered", md)          # combined file not parsed
        self.assertNotIn("fwhunt.txt", md)         # combined file not read

    def test_firmware_image_empty_dump_warns(self):
        # a 0-byte dump means dump-firmware failed for that image
        run_cli(["init"], self._root)
        self.write_dump()
        self.write_dump("spibios_partial.bin", size=0)
        self.write_fwhunt_report()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — WARN", md)
        self.assertIn("empty dump", md)
        self.assertIn("- `spibios_partial.bin`", md)

    def test_firmware_image_dump_without_report_warns(self):
        # the dump exists but analyze-firmware produced no report for it
        run_cli(["init"], self._root)
        self.write_dump()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Firmware image — WARN", md)
        self.assertIn("never scanned", md)
        self.assertIn("- `spibios_16MB_vX.bin`", md)

    # -- chipsec section fixtures ----------------------------------------------

    CHIPSEC_JSON_OK = json.dumps({
        "chipsec.modules.common.bios_wp": {"result": "Passed"},
        "chipsec.modules.common.ia32cfg": {"result": "Information"},
        "chipsec.modules.common.smm": {"result": "NotApplicable"},
    })

    CHIPSEC_JSON_FAIL = json.dumps({
        "chipsec.modules.common.bios_wp": {"result": "Passed"},
        "chipsec.modules.common.spi_desc": {"result": "Failed"},
    })

    def write_chipsec_json(self, content=None):
        path = os.path.join(self.host_dir(), "bios", "chipsec.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content if content is not None else self.CHIPSEC_JSON_OK)
        return path

    def write_chipsec_md(self, content=None):
        path = os.path.join(self.host_dir(), "bios",
                            "chipsec_vX_Ver._01.00.00.md")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content if content is not None else (
                "# Passed:2\n"
                "#### common.bios_wp\n"
                "#### common.spi_desc\n"
                "# Warning:1\n"
                "#### common.remap\n"
                "# NotApplicable:1\n"
                "#### common.smm\n"))
        return path

    def write_chipsec_transcript(self, content=None):
        path = os.path.join(self.host_dir(), "bios", "chipsec.txt")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(content if content is not None else (
                "[CHIPSEC] Platform is not supported (Unknown Platform: "
                "synthetic)\n"))
        return path

    def test_chipsec_clean_success(self):
        run_cli(["init"], self._root)
        self.write_chipsec_json()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — SUCCESS", md)
        self.assertIn("| Passed | 1 |", md)
        self.assertIn("| Information | 1 |", md)
        self.assertIn("| **Total** | **3** |", md)
        self.assertIn("No module FAILed.", md)

    def test_chipsec_failed_fails(self):
        run_cli(["init"], self._root)
        self.write_chipsec_json(self.CHIPSEC_JSON_FAIL)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — FAIL", md)
        self.assertIn("**1 module FAILed:**", md)
        self.assertIn("- `chipsec.modules.common.spi_desc`", md)

    def test_chipsec_warning_warns(self):
        run_cli(["init"], self._root)
        self.write_chipsec_json(json.dumps({
            "chipsec.modules.common.bios_wp": {"result": "Warning"}}))
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — WARN", md)
        self.assertIn("**1 module warned or failed to run:**", md)

    def test_chipsec_error_warns(self):
        # a module that failed to run (the Error summary bucket) makes the
        # results incomplete: a WARN, not a confirmed FAIL
        run_cli(["init"], self._root)
        self.write_chipsec_json(json.dumps({
            "chipsec.modules.common.cpu.cpu_info": {"result": "Error"}}))
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — WARN", md)
        self.assertNotIn("## Chipsec — FAIL", md)

    def test_chipsec_unsupported_platform_warns(self):
        run_cli(["init"], self._root)
        self.write_chipsec_json()
        self.write_chipsec_transcript(
            "ERROR: Unknown Platform: VID = 0x1022, DID = 0x14E8, "
            "RID = 0x01, CPUID = 0xA70FC0\n")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — WARN", md)
        self.assertIn("unsupported platform", md)
        self.assertIn("VID = 0x1022", md)

    def test_chipsec_legacy_artifacts_ignored(self):
        # chipsec_v*.md summaries and a chipsec.log transcript are legacy
        # formats a modern audit cannot produce; the section only reads
        # bios/chipsec.json and bios/chipsec.txt, so both are ignored.
        run_cli(["init"], self._root)
        self.write_chipsec_md()
        log = os.path.join(self.host_dir(), "bios", "chipsec.log")
        with open(log, "w") as fh:
            fh.write("ERROR: Unknown Platform: VID = 0x1022\n")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — WARN", md)
        self.assertIn("cannot be summarized", md)      # JSON is the only source
        self.assertNotIn("unsupported platform", md)   # chipsec.log ignored
        self.assertNotIn("chipsec_vX_Ver._01.00.00.md", md)   # not referenced
        self.assertNotIn("chipsec.log", md)

    def test_chipsec_missing_warns(self):
        run_cli(["init"], self._root)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        md = self._md()
        self.assertIn("## Chipsec — WARN", md)
        self.assertIn("cannot be summarized", md)

    # -- pandoc HTML render -----------------------------------------------------

    def pandoc_args(self):
        """Point $FAKE_PANDOC_ARGS at an isolated file and return it."""
        path = os.path.join(self._root, "pandoc-args")
        self.fake_env("FAKE_PANDOC_ARGS", path)
        return path

    def use_report_config(self, content=None, installed=False):
        """Point the pandoc default-settings resolution at a temporary file."""
        d = os.path.join(self._root, "installed" if installed else "config")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, "fwaudit-report.yaml")
        with open(path, "w") as fh:
            fh.write(content if content is not None else (
                "standalone: true\nnumber-sections: true\n"))
        missing = os.path.join(d, "missing.yaml")
        old_checkout = report_mod.REPORT_PANDOC_CONFIG
        old_installed = report_mod.INSTALLED_PANDOC_CONFIG
        self.addCleanup(setattr, report_mod, "REPORT_PANDOC_CONFIG",
                        old_checkout)
        self.addCleanup(setattr, report_mod, "INSTALLED_PANDOC_CONFIG",
                        old_installed)
        if installed:
            report_mod.INSTALLED_PANDOC_CONFIG = path
            report_mod.REPORT_PANDOC_CONFIG = missing
        else:
            report_mod.REPORT_PANDOC_CONFIG = path
            report_mod.INSTALLED_PANDOC_CONFIG = missing
        return path

    def test_report_pandoc_writes_html(self):
        run_cli(["init"], self._root)
        config = self.use_report_config()
        args = self.pandoc_args()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        html = os.path.join(self.host_dir(), "fwaudit-results.html")
        self.assertTrue(os.path.exists(html))
        self.assertIn("fake pandoc", self.read_file("fwaudit-results.html"))
        self.assertIn("report: pandoc: wrote", err)
        # the invocation is: pandoc -d <config> <report.md> -o <report.html>
        with open(args) as fh:
            argv = fh.read().splitlines()
        self.assertEqual(argv, ["-d", config,
                                os.path.join(self.host_dir(),
                                             "fwaudit-results.md"),
                                "-o", html])

    def test_report_pandoc_resolves_bundled_config_outside_cwd(self):
        # the bundled fwaudit-report.yaml resolves inside the fw_audit
        # package (fw_audit/config), not against the current directory:
        # running 'fwaudit report' from the repo root renders the HTML just
        # like from scripts/ (this is the quirk that made pandoc silently
        # skip).
        run_cli(["init"], self._root)
        old = os.getcwd()
        os.chdir(self._root)                     # no fwaudit-report.yaml here
        self.addCleanup(os.chdir, old)
        self.pandoc_args()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        self.assertIn("report: pandoc: wrote", err)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "fwaudit-results.html")))

    def test_report_pandoc_prefers_installed_config(self):
        # an /etc-style installed file present next to the bundled copy is
        # the interesting case: the system copy wins, so mkosi.extra can
        # override the bundled default
        run_cli(["init"], self._root)
        d = os.path.join(self._root, "installed")
        os.makedirs(d, exist_ok=True)
        installed = os.path.join(d, "fwaudit-report.yaml")
        with open(installed, "w") as fh:
            fh.write("installed: true\n")
        old_installed = report_mod.INSTALLED_PANDOC_CONFIG
        report_mod.INSTALLED_PANDOC_CONFIG = installed
        self.addCleanup(setattr, report_mod, "INSTALLED_PANDOC_CONFIG",
                        old_installed)
        args = self.pandoc_args()
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        with open(args) as fh:
            argv = fh.read().splitlines()
        self.assertIn(installed, argv)

    def test_report_pandoc_uses_installed_config(self):
        run_cli(["init"], self._root)
        self.use_report_config(installed=True)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        self.assertIn("report: pandoc: wrote", err)
        self.assertTrue(os.path.exists(os.path.join(
            self.host_dir(), "fwaudit-results.html")))

    def test_report_without_pandoc_skips_silently(self):
        # no pandoc on PATH: the HTML render is skipped without any warning
        run_cli(["init"], self._root)
        self.use_report_config()
        self.assertIsNotNone(shutil.which("pandoc"))   # the fake is on PATH
        old_which = shutil.which

        def fake_which(name, *args, **kwargs):
            if name == "pandoc":
                return None
            return old_which(name, *args, **kwargs)

        shutil.which = fake_which
        self.addCleanup(setattr, shutil, "which", old_which)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        self.assertNotIn("pandoc", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "fwaudit-results.html")))

    def test_report_pandoc_missing_config_skips_silently(self):
        # pandoc is present but no fwaudit-report.yaml resolves: no HTML and
        # no warning about it
        run_cli(["init"], self._root)
        missing = os.path.join(self._root, "no-such", "fwaudit-report.yaml")
        old_checkout = report_mod.REPORT_PANDOC_CONFIG
        old_installed = report_mod.INSTALLED_PANDOC_CONFIG
        report_mod.REPORT_PANDOC_CONFIG = missing
        report_mod.INSTALLED_PANDOC_CONFIG = missing
        self.addCleanup(setattr, report_mod, "REPORT_PANDOC_CONFIG",
                        old_checkout)
        self.addCleanup(setattr, report_mod, "INSTALLED_PANDOC_CONFIG",
                        old_installed)
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        self.assertNotIn("pandoc", err)
        self.assertFalse(os.path.exists(os.path.join(
            self.host_dir(), "fwaudit-results.html")))

    def test_report_pandoc_failure_notes_but_does_not_fail(self):
        run_cli(["init"], self._root)
        self.use_report_config()
        self.fake_env("FAKE_PANDOC_RC", "3")
        rc, out, err = self.run_report(self.fwsetup_policy())
        self.assertEqual(rc, 0, err)
        self.assertIn("report written to", err)
        self.assertIn("pandoc failed (rc=3)", err)


class PolicyTest(unittest.TestCase):
    """fwaudit --policy resolution and fwaudit.json loading."""

    def _policy_file(self, d, content):
        path = os.path.join(d, "fwaudit.json")
        with open(path, "w") as fh:
            fh.write(content)
        return path

    def test_resolve_flag_beats_env_beats_default(self):
        from fw_audit.policy import resolve_policy
        env = {"FWAUDIT_POLICY": "/env/policy.json"}
        self.assertEqual(str(resolve_policy("/flag.json", env)), "/flag.json")
        self.assertEqual(str(resolve_policy(None, env)), "/env/policy.json")
        self.assertTrue(str(resolve_policy(None, {})).endswith("policy/fwaudit.json"))

    def test_resolve_policy_prefers_system_then_bundled(self):
        # no flag/env: the /etc-style INSTALLED_POLICY (mkosi.extra can
        # override it there) wins when present, otherwise the bundled
        # default (the checkout copy in a checkout, the pip-shipped copy
        # in an install).
        import fw_audit.policy as policy_mod
        d = tempfile.mkdtemp(prefix="fwaudit-policy-")
        self.addCleanup(shutil.rmtree, d)
        bundled = os.path.join(d, "bundled", "fwaudit.json")
        installed = os.path.join(d, "installed", "fwaudit.json")
        for path in (bundled, installed):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write("{}")
        old = (policy_mod.DEFAULT_POLICY, policy_mod.INSTALLED_POLICY)

        def restore():
            policy_mod.DEFAULT_POLICY, policy_mod.INSTALLED_POLICY = old
        self.addCleanup(restore)
        policy_mod.DEFAULT_POLICY = bundled
        policy_mod.INSTALLED_POLICY = installed
        self.assertEqual(str(policy_mod.resolve_policy(None, {})),
                         str(Path(installed).resolve()))
        policy_mod.INSTALLED_POLICY = os.path.join(d, "missing", "fwaudit.json")
        self.assertEqual(str(policy_mod.resolve_policy(None, {})),
                         str(Path(bundled).resolve()))

    def test_fwsetup_policy_path_resolves_against_policy_file(self):
        from fw_audit.policy import fwsetup_policy_path, load_policy
        d = tempfile.mkdtemp(prefix="fwaudit-policy-")
        self.addCleanup(shutil.rmtree, d)
        path = Path(self._policy_file(d, json.dumps(
            {"version": 1, "fwsetup_policy": "fwsetup/",
             "dbx_min_size": 31, "hsi_level": 3})))
        data = load_policy(path)
        self.assertEqual(fwsetup_policy_path(path, data), (path.parent / "fwsetup").resolve())
        # absolute specs pass through untouched
        path = Path(self._policy_file(d, json.dumps(
            {"version": 1, "fwsetup_policy": "/opt/fwsetup-policy",
             "dbx_min_size": 31, "hsi_level": 3})))
        self.assertEqual(fwsetup_policy_path(path, load_policy(path)),
                         Path("/opt/fwsetup-policy"))

    def test_load_policy_rejects_bad_shape(self):
        from fw_audit.policy import load_policy
        from fw_audit.state import AuditError
        d = tempfile.mkdtemp(prefix="fwaudit-policy-")
        self.addCleanup(shutil.rmtree, d)
        for content in ('{"version": 1}',
                        '{"version": 2, "fwsetup_policy": "x"}',
                        '{"version": 1, "fwsetup_policy": ""}',
                        'not json'):
            with self.assertRaises(AuditError):
                load_policy(Path(self._policy_file(d, content)))
        # dbx_min_size and hsi_level are mandatory: a policy omitting one
        # (or carrying a bogus value) is rejected
        for content in ('{"version": 1, "fwsetup_policy": "x"}',
                        '{"version": 1, "fwsetup_policy": "x", '
                        '"dbx_min_size": 31}',
                        '{"version": 1, "fwsetup_policy": "x", '
                        '"hsi_level": 3}',
                        '{"version": 1, "fwsetup_policy": "x", '
                        '"dbx_min_size": "big", "hsi_level": 3}'):
            with self.assertRaises(AuditError):
                load_policy(Path(self._policy_file(d, content)))
        with self.assertRaises(AuditError):
            load_policy(Path(os.path.join(d, "missing.json")))

    def test_dbx_min_size_mandatory(self):
        from fw_audit.policy import dbx_min_size
        from fw_audit.state import AuditError
        # mandatory: a dict without it is rejected, not defaulted
        with self.assertRaises(AuditError):
            dbx_min_size({"fwsetup_policy": "x"})
        # a valid value is honoured; junk is rejected
        self.assertEqual(dbx_min_size({"dbx_min_size": 63}), 63)
        self.assertEqual(dbx_min_size({"dbx_min_size": 0}), 0)
        for bad in ("31", 3.5, -1, True, "x"):
            with self.assertRaises(AuditError):
                dbx_min_size({"dbx_min_size": bad})

    def test_hsi_level_mandatory(self):
        from fw_audit.policy import hsi_level
        from fw_audit.state import AuditError
        # mandatory: a dict without it is rejected, not defaulted
        with self.assertRaises(AuditError):
            hsi_level({"fwsetup_policy": "x"})
        # a valid value is honoured; junk is rejected
        self.assertEqual(hsi_level({"hsi_level": 4}), 4)
        for bad in ("3", 2.5, 0, -1, True, "x"):
            with self.assertRaises(AuditError):
                hsi_level({"hsi_level": bad})


class FindFwsetupTest(unittest.TestCase):
    """``find_fwsetup``: PATH first, then colocated with the running fwaudit."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="fwaudit-fwsetup-")
        self.addCleanup(shutil.rmtree, self.d)
        self.old_path = os.environ.get("PATH", "")
        self.addCleanup(os.environ.__setitem__, "PATH", self.old_path)

    def _script(self, name, where):
        path = os.path.join(where, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def test_prefers_path(self):
        # fwsetup found on PATH wins even when a sibling exists next to the
        # (fake) running fwaudit.
        from fw_audit.sections.uefi_configuration import find_fwsetup

        onpath = tempfile.mkdtemp(prefix="fwaudit-onpath-")
        self.addCleanup(shutil.rmtree, onpath)
        self._script("fwsetup", onpath)
        os.environ["PATH"] = onpath
        sibling = os.path.join(self.d, "bin")
        os.makedirs(sibling)
        self._script("fwsetup", sibling)
        found = find_fwsetup(argv0=os.path.join(sibling, "fwaudit"))
        self.assertEqual(str(Path(found).resolve()),
                         str(Path(onpath, "fwsetup").resolve()))

    def test_falls_back_to_running_fwaudit_sibling(self):
        # fwsetup missing on PATH: the sibling of the running fwaudit is used.
        from fw_audit.sections.uefi_configuration import find_fwsetup

        nopath = tempfile.mkdtemp(prefix="fwaudit-nopath-")
        self.addCleanup(shutil.rmtree, nopath)
        os.environ["PATH"] = nopath
        sibling = os.path.join(self.d, "bin")
        os.makedirs(sibling)
        self._script("fwsetup", sibling)
        found = find_fwsetup(argv0=os.path.join(sibling, "fwaudit"))
        self.assertEqual(str(found), os.path.join(sibling, "fwsetup"))

    def test_nowhere_returns_none(self):
        from fw_audit.sections.uefi_configuration import find_fwsetup

        nopath = tempfile.mkdtemp(prefix="fwaudit-nopath-")
        self.addCleanup(shutil.rmtree, nopath)
        os.environ["PATH"] = nopath
        empty = os.path.join(self.d, "bin")
        os.makedirs(empty)
        self.assertIsNone(find_fwsetup(argv0=os.path.join(empty, "fwaudit")))


class FactoryKeysTest(FwauditTestCase):
    """collect/restore the factory Secure Boot keys: raw ESL snapshot,

    signed bottom-up replace, and the empty/empty no-op rules shared with
    dbx-fill."""

    SB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"          # image-security-db
    GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"     # global variable
    #: (file stem, var name, guid); restore goes bottom-up
    KEYS = (("dbx", "dbx", SB), ("db", "db", SB),
            ("kek", "KEK", GLOBAL), ("pk", "PK", GLOBAL))

    def set_var(self, name, guid, payload):
        path = os.path.join(self._efivars, "%s-%s" % (name, guid))
        with open(path, "wb") as fh:
            fh.write(b"\x07\x00\x00\x00" + payload)
        self.addCleanup(_rm, path)

    def read_var_payload(self, name, guid):
        with open(os.path.join(self._efivars, "%s-%s" % (name, guid)),
                  "rb") as fh:
            return fh.read()[4:]

    def factory_file(self, stem):
        return os.path.join(self.host_dir(), "bios", "factory_keys",
                            stem + ".esl")

    def step(self, name):
        run_cli(["init"], self._root)
        return run_cli(["run", name, "--force"], self._root)

    def collect(self):
        return self.step("collect-factory-keys")

    def restore(self):
        return self.step("restore-factory-keys")

    def sign_vars(self):
        """Set an isolated $FAKE_SIGN_VARSFILE and return its path."""
        path = os.path.join(self._root, "signed-vars")
        old = os.environ.get("FAKE_SIGN_VARSFILE")
        os.environ["FAKE_SIGN_VARSFILE"] = path
        self.addCleanup(_pop_env, "FAKE_SIGN_VARSFILE", old)
        return path

    def read_sign_vars(self, path):
        """The signer record; empty when no signing happened."""
        try:
            with open(path) as fh:
                return fh.read()
        except FileNotFoundError:
            return ""

    def set_factory(self):
        """Populate every database, collect the backups, then swap them for
        correspondingly-named 'custom' values (the post-pivot state)."""
        for stem, name, guid in self.KEYS:
            self.set_var(name, guid, b"FACTORY " + stem.encode())
        render = lambda stem: b"CUSTOM " + stem.encode()
        rc, _, err = self.collect()
        self.assertEqual(rc, 0, err)
        for stem, name, guid in self.KEYS:
            self.set_var(name, guid, render(stem))
        return {stem: b"FACTORY " + stem.encode() for stem, _, _ in self.KEYS}

    def test_collect_snapshots_all_four_dbs(self):
        for stem, name, guid in self.KEYS:
            self.set_var(name, guid, b"FACTORY " + stem.encode())
        rc, _, err = self.collect()
        self.assertEqual(rc, 0, err)
        for stem, _, _ in self.KEYS:
            with open(self.factory_file(stem), "rb") as fh:
                self.assertEqual(fh.read(), b"FACTORY " + stem.encode(), stem)

    def test_collect_missing_db_records_empty(self):
        self.set_var("KEK", self.GLOBAL, b"ONLY-KEK")
        rc, _, err = self.collect()
        self.assertEqual(rc, 0, err)
        for stem in ("dbx", "db", "kek", "pk"):
            with open(self.factory_file(stem), "rb") as fh:
                data = fh.read()
            self.assertEqual(data, b"ONLY-KEK" if stem == "kek" else b"", stem)

    def test_restore_replaces_all_bottom_up_signed(self):
        factory = self.set_factory()
        sign_vars = self.sign_vars()
        rc, _, err = self.restore()
        self.assertEqual(rc, 0, err)
        # every database is back to its factory payload
        for stem, name, guid in self.KEYS:
            self.assertEqual(self.read_var_payload(name, guid),
                             factory[stem], stem)
        # ... and it was signed, in bottom-up order
        with open(sign_vars) as fh:
            self.assertEqual(fh.read().splitlines(),
                             ["dbx", "db", "KEK", "PK"])

    def test_restore_signer_chatter_goes_to_step_log_not_terminal(self):
        # sign-efi-sig-list prints the signed envelope to stdout; the step
        # must capture it into logs/steps/restore-factory-keys.log instead
        # of polluting the terminal with it.
        self.set_factory()
        rc, _, err = self.restore()
        self.assertEqual(rc, 0, err)
        self.assertNotIn("fake envelope", err)
        log = self.read_file("logs/steps/restore-factory-keys.log")
        for _, name, _ in self.KEYS:
            self.assertIn("signing %s (fake envelope)" % name, log)

    def test_restore_noop_when_unchanged(self):
        for stem, name, guid in self.KEYS:
            self.set_var(name, guid, b"FACTORY " + stem.encode())
        self.collect()
        sign_vars = self.sign_vars()
        rc, _, err = self.restore()
        self.assertEqual(rc, 0, err)
        self.assertIn("already equals the backup", err)
        self.assertEqual(self.read_sign_vars(sign_vars), "")
        # the backups survive (audit evidence)
        for stem, _, _ in self.KEYS:
            self.assertTrue(os.path.exists(self.factory_file(stem)), stem)

    def test_restore_empty_backup_over_missing_var_is_noop(self):
        # a firmware without a dbx: collect records b''; restore must NOT
        # write the empty signed dbx (OWF/OVMF EIO regression), just skip.
        rc, _, err = self.collect()
        self.assertEqual(rc, 0, err)
        sign_vars = self.sign_vars()
        rc, _, err = self.restore()
        self.assertEqual(rc, 0, err)
        self.assertIn("already equals the backup", err)
        self.assertFalse(os.path.exists(
            os.path.join(self._efivars, "dbx-" + self.SB)))
        self.assertEqual(self.read_sign_vars(sign_vars), "")

    def test_restore_failure_reports_which_restored_and_stops(self):
        factory = self.set_factory()
        # sabotage 'db': replace its variable file with a directory, so the
        # read/write of that variable fails mid-hierarchy
        db_path = os.path.join(self._efivars, "db-" + self.SB)
        os.unlink(db_path)
        os.mkdir(db_path)
        self.addCleanup(shutil.rmtree, db_path)
        sign_vars = self.sign_vars()
        rc, _, err = self.restore()
        self.assertEqual(rc, 1)
        # dbx went through; db failed; kek/pk never attempted
        self.assertEqual(self.read_var_payload("dbx", self.SB), factory["dbx"])
        self.assertIn("key restoration FAILED", err)
        self.assertIn("dbx: restored", err)
        self.assertIn("db: FAILED (IsADirectoryError", err)
        self.assertIn("not attempted (stopped after the failure): KEK, PK", err)
        with open(sign_vars) as fh:
            self.assertEqual(fh.read().splitlines(), ["dbx"])

    def test_restore_fails_without_factory_backup(self):
        rc, _, err = self.step("restore-factory-keys")
        self.assertEqual(rc, 1)
        self.assertIn("no factory backup for: dbx, db, kek, pk", err)
        self.assertIn("collect-factory-keys", err)

    def test_restore_fails_without_signing_pair(self):
        self.collect()          # backups exist, so only signing can fail
        old_key, old_crt = (os.environ.get("FWAUDIT_DBX_KEY"),
                            os.environ.get("FWAUDIT_DBX_CRT"))
        os.environ["FWAUDIT_DBX_KEY"] = "/nonexistent/key"
        os.environ["FWAUDIT_DBX_CRT"] = "/nonexistent/crt"
        self.addCleanup(_pop_env, "FWAUDIT_DBX_KEY", old_key)
        self.addCleanup(_pop_env, "FWAUDIT_DBX_CRT", old_crt)
        rc, _, err = run_cli(["run", "restore-factory-keys", "--force"],
                             self._root)
        self.assertEqual(rc, 1)
        self.assertIn("cannot sign", err)
        self.assertIn("firmware is not in Setup Mode", err)


class StateMachineTest(FwauditTestCase):
    """Register temporary steps to exercise reboot/strictness logic."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._steps = []

        @registry.register(description="plain test step")
        def test_a(state):
            return 0

        @registry.register(description="test step asking for a reboot",
                           reboot_after=True)
        def test_b(state):
            return 0

        @registry.register(description="step after the reboot point")
        def test_c(state):
            return 0

        @registry.register(description="opt-in test step", manual=True)
        def test_manual(state):
            return 0

        cls._steps = ["test-a", "test-b", "test-c", "test-manual"]

    @classmethod
    def tearDownClass(cls):
        for name in cls._steps:
            registry.STEPS.pop(name, None)
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        self.set_setup_mode()           # the pivot steps are part of the chain
        self.loader_files()             #   and need the fake ESP to succeed
        run_cli(["init"], self._root)   # scaffolding
        # advance through the real steps (incl. the custom-keys pivot and the
        # dbx benchmark: collect-system-logs-before, ..., check-dbx-max-size,
        # collect-system-logs-after) until the first test-only step is pending
        st = self.state()
        while st.current() != "test-a":
            self.maybe_enroll_after_pivot()     # simulate the enrollment reboot
            rc, out, err = run_cli(["next"], self._root)
            self.assertEqual(rc, 0, err)
            st = self.state()

    def state(self):
        st = State(self._root, self.dmi())
        st.set_host(self.dmi())
        st.ensure_dirs()
        return st

    def test_run_all_stops_at_reboot_step(self):
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        st = self.state()
        self.assertIn("reboot required", err)
        self.assertTrue(st.is_done("test-a"))
        self.assertTrue(st.is_done("test-b"))
        self.assertFalse(st.is_done("test-c"))   # stopped before it
        self.assertEqual(st.current(), "test-c") # resume point recorded
        # resuming after reboot finishes the audit
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertTrue(self.state().is_done("test-c"))
        self.assertIn("audit complete", err)

    def test_refuses_out_of_order_run(self):
        st = self.state()
        self.assertEqual(st.current(), "test-a")
        rc, out, err = run_cli(["run", "test-c"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("pending step is 'test-a'", err)

    def test_force_runs_step_out_of_order(self):
        rc, out, err = run_cli(["run", "test-c", "--force"], self._root)
        self.assertEqual(rc, 0)
        st = self.state()
        self.assertTrue(st.is_done("test-c"))
        self.assertFalse(st.is_done("test-b"))
        # test-a is still pending: advancing stops at the missing link
        self.assertEqual(st.current(), "test-a")

    def test_running_a_failing_step_keeps_it_pending(self):
        calls = []

        @registry.register(description="always failing")
        def test_fail(state):
            calls.append(1)
            return 7

        self.addCleanup(registry.STEPS.pop, "test-fail", None)
        rc, out, err = run_cli(["run", "test-fail", "--force"], self._root)
        self.assertEqual(rc, 7)
        st = self.state()
        self.assertFalse(st.is_done("test-fail"))
        self.assertEqual(st.current(), "test-fail")  # retryable

    def test_manual_steps_are_skipped_by_the_default_chain(self):
        st = self.state()
        self.assertEqual(st.current(), "test-a")
        self.assertFalse(st.is_done("test-manual"))
        # an explicit run works without --force (manual steps bypass the
        # pending-order guard)
        rc, out, err = run_cli(["run", "test-manual"], self._root)
        self.assertEqual(rc, 0)
        self.assertTrue(self.state().is_done("test-manual"))
        # the chain never scheduled it, so 'next' still resumes at test-a
        self.assertEqual(self.state().current(), "test-a")

    def test_skip_removes_step_from_chain(self):
        # skip the reboot-point test-b: the chain sails through to test-c
        st = self.state()
        self.assertEqual(st.current(), "test-a")
        rc, out, err = run_cli(["skip", "test-b"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("SKIPPED", err)
        self.assertIn("test-b", st.skip_list())
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("audit complete", err)
        st = self.state()
        self.assertTrue(st.is_done("test-a"))
        self.assertFalse(st.is_done("test-b"))   # never ran
        self.assertTrue(st.is_done("test-c"))    # reboot point was bypassed

    def test_skip_no_arg_marks_the_pending_step(self):
        st = self.state()
        self.assertEqual(st.current(), "test-a")
        rc, out, err = run_cli(["skip"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("skipping the pending step 'test-a'", err)
        st = self.state()
        self.assertIn("test-a", st.skip_list())
        self.assertEqual(st.current(), "test-b")   # resume point advanced

    def test_explicit_run_lifts_a_skip(self):
        run_cli(["skip", "test-b"], self._root)
        st = self.state()
        self.assertIn("test-b", st.skip_list())
        # explicit run needs no --force and un-skips, like a manual step
        rc, out, err = run_cli(["run", "test-b"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("un-skipped", err)
        st = self.state()
        self.assertNotIn("test-b", st.skip_list())
        self.assertTrue(st.is_done("test-b"))

    def test_skip_rejects_unknown_and_done_steps(self):
        rc, out, err = run_cli(["skip", "no-such-step"], self._root)
        self.assertEqual(rc, 1)
        self.assertIn("unknown step", err)
        rc, out, err = run_cli(["skip", "init"], self._root)   # already done
        self.assertEqual(rc, 1)
        self.assertIn("already completed", err)
        self.assertEqual(self.state().current(), "test-a")    # untouched

    def test_skip_with_everything_skipped(self):
        for step in ("test-a", "test-b", "test-c"):
            rc, out, err = run_cli(["skip", step], self._root)
            self.assertEqual(rc, 0, err)
        # nothing left to mark as the pending step
        rc, out, err = run_cli(["skip"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("nothing pending to skip", err)
        # the chain is empty, so a plain run reports the audit complete
        rc, out, err = run_cli(["run"], self._root)
        self.assertEqual(rc, 0)
        self.assertIn("audit complete", err)
        for step in ("test-a", "test-b", "test-c"):
            self.assertFalse(self.state().is_done(step), step)


class CpuVendorTest(unittest.TestCase):
    def temp_cpuinfo(self, text):
        path = tempfile.NamedTemporaryFile(prefix="fwaudit-cpu-",
                                           suffix=".info", delete=False)
        path.write(text)
        path.close()
        self.addCleanup(os.unlink, path.name)
        return path.name

    def test_reads_intel(self):
        from fw_audit.cpu import read_cpu_vendor

        path = self.temp_cpuinfo(b"processor\t: 0\nvendor_id\t: GenuineIntel\n")
        self.assertEqual(read_cpu_vendor(path),
                         {"vendor_id": "GenuineIntel", "vendor": "Intel"})

    def test_reads_amd(self):
        from fw_audit.cpu import read_cpu_vendor

        path = self.temp_cpuinfo(b"vendor_id\t: AuthenticAMD\n")
        self.assertEqual(read_cpu_vendor(path),
                         {"vendor_id": "AuthenticAMD", "vendor": "AMD"})

    def test_unknown_vendor_id_kept_verbatim(self):
        from fw_audit.cpu import read_cpu_vendor

        path = self.temp_cpuinfo(b"vendor_id\t: HygonGenuine\n")
        self.assertEqual(read_cpu_vendor(path),
                         {"vendor_id": "HygonGenuine", "vendor": None})

    def test_missing_file_raises(self):
        from fw_audit.cpu import CpuError, read_cpu_vendor

        with self.assertRaises(CpuError):
            read_cpu_vendor("/nonexistent/cpuinfo")

    def test_no_vendor_id_raises(self):
        from fw_audit.cpu import CpuError, read_cpu_vendor

        path = self.temp_cpuinfo(b"processor\t: 0\nmodel name\t: x\n")
        with self.assertRaises(CpuError):
            read_cpu_vendor(path)


class FirmwarePlanTest(unittest.TestCase):
    def plan(self, vendor):
        from fw_audit.steps.dump_firmware import firmware_dumps
        return firmware_dumps(vendor, "R1CET85W(1.54)", Path("/bios"))

    def test_intel_single_spi_dump(self):
        argv, path = self.plan("Intel")[0]
        # the exact Intel SPI dump command line, filenames included
        self.assertEqual(argv, ["chipsec_util", "-v", "spi", "dump",
                                "/bios/spibios_chipsec_vR1CET85W(1.54).bin"])
        self.assertEqual(path, Path(
            "/bios/spibios_chipsec_vR1CET85W(1.54).bin"))

    def test_amd_two_big_mem_reads(self):
        # the two physical-memory SPI windows only; the useless 1 MB low read
        # and the never-working MTD dump are deliberately not reproduced
        plan = self.plan("AMD")
        self.assertEqual(len(plan), 2)
        for (argv, path), name, addr, size in zip(
                plan,
                ("16MB", "64MB"),
                ("0xFF000000", "0xFD00000000"),
                ("0xFFFFFF", "0x3FFFFFF")):
            self.assertEqual(
                argv,
                ["chipsec_util", "mem", "read", addr, size,
                 "/bios/spibios_%s_vR1CET85W(1.54).bin" % name])
            self.assertEqual(
                path, Path("/bios/spibios_%s_vR1CET85W(1.54).bin" % name))

    def test_unknown_vendor_rejected(self):
        with self.assertRaises(ValueError):
            self.plan("HygonGenuine")


class SecureBootKeysUnitTest(FwauditTestCase):
    def test_collect_keys_dest_dir_is_parametric(self):
        # the future custom-keys step reuses collect_keys with its own dest
        from fw_audit.dmi import DmiInfo
        from fw_audit.state import State
        from fw_audit.steps._secure_boot_keys import KEYS, collect_keys

        root = tempfile.mkdtemp(prefix="fwaudit-keys-unit-")
        self.addCleanup(shutil.rmtree, root)
        st = State(root, DmiInfo("M", "P", "V", "B", "u"))
        st.set_host(st.get_dmi())
        st.ensure_dirs()
        dest = st.bios_dir / "custom_keys"   # not bios/factory_keys
        rc = collect_keys(st, "collect-custom-keys", dest)
        self.assertEqual(rc, 0)
        for key in KEYS:
            self.assertEqual((dest / ("%s.txt" % key)).read_text(),
                             "FAKE MOKUTIL %s\n" % key.upper(), key)
        self.assertEqual((dest / "summary.txt").read_text(),
                         "FAKE MOKUTIL SUMMARY\n")


class HpSetupParseTest(unittest.TestCase):
    PROD = "HP EliteBook 650 14 inch G10 Notebook PC"

    def from_module(self):
        from fw_audit.steps.collect_hp_attributes import read_product_name
        return read_product_name

    def test_utf16_bom_crlf(self):
        self.assertEqual(self.from_module()(hpsetup_bytes(self.PROD)), self.PROD)

    def test_utf16_bom_blank_second_line(self):
        self.assertEqual(self.from_module()(
            hpsetup_bytes(self.PROD, blank=True)), self.PROD)

    def test_utf16_without_bom(self):
        self.assertEqual(self.from_module()(
            hpsetup_bytes(self.PROD, bom=False)), self.PROD)

    def test_utf8(self):
        self.assertEqual(self.from_module()(
            hpsetup_bytes(self.PROD, utf16=False)), self.PROD)

    def test_utf8_with_bom(self):
        self.assertEqual(self.from_module()(
            hpsetup_bytes(self.PROD, utf16=False, bom=True)), self.PROD)

    def test_no_product_name_returns_none(self):
        self.assertIsNone(self.from_module()(b"Network Secure Boot\tDisabled\n"))


class StateUnitTest(unittest.TestCase):
    def setUp(self):
        self._root = tempfile.mkdtemp(prefix="fwaudit-unit-")
        self.addCleanup(shutil.rmtree, self._root)
        self.dmi = DmiInfo("M", "P", "V", "B", "UUUUUUUU-0000-0000-0000-000000000000")

    def _state(self, host=True):
        st = State(self._root)
        if host:
            st.set_host(self.dmi)
            st.ensure_dirs()
        return st

    def test_run_cmd_appends_to_log_and_writes_file(self):
        st = self._state()
        rc = st.run_cmd("probe", ["sh", "-c", "echo hi; echo err >&2"],
                        to_file=st.hardware_dir / "probe.txt")
        self.assertEqual(rc, 0)
        log = (st.log_dir / "probe.log").read_text()
        self.assertIn("$ sh -c", log)
        self.assertIn("hi", log)
        self.assertIn("err", log)
        self.assertEqual((st.hardware_dir / "probe.txt").read_text(), "hi\nerr\n")
        # append-only: a second run adds another block
        st.run_cmd("probe", ["sh", "-c", "echo again"])
        lines = [ln for ln in (st.log_dir / "probe.log").read_text().splitlines()
                 if ln.strip() == "again"]
        self.assertEqual(len(lines), 1)  # nothing overwritten
        self.assertEqual(log.count("=== "), 0)  # headers are the runner's job

    def test_run_cmd_split_stderr_keeps_file_clean(self):
        # split_stderr: the file captures stdout only, stderr stays in the
        # step log; default mode keeps the historical merged behaviour.
        st = self._state()
        rc = st.run_cmd("probe", ["sh", "-c", "echo data; echo warn >&2"],
                        to_file=st.hardware_dir / "probe.json",
                        split_stderr=True)
        self.assertEqual(rc, 0)
        self.assertEqual((st.hardware_dir / "probe.json").read_text(),
                         "data\n")
        log = (st.log_dir / "probe.log").read_text()
        self.assertIn("data", log)
        self.assertIn("warn", log)                       # log keeps both
        rc = st.run_cmd("probe", ["sh", "-c", "echo data; echo warn >&2"],
                        to_file=st.hardware_dir / "probe-merged.txt")
        self.assertEqual(rc, 0)
        self.assertEqual((st.hardware_dir / "probe-merged.txt").read_text(),
                         "data\nwarn\n")                 # merged as before

    def test_run_cmd_missing_command(self):
        st = self._state()
        rc = st.run_cmd("probe", ["no-such-binary-xyz"])
        self.assertEqual(rc, 127)
        self.assertIn("command not found",
                      (st.log_dir / "probe.log").read_text())

    def test_run_cmd_forces_no_color_and_inherits_env(self):
        # NO_COLOR=1 is handed to the child (run_env) so colorizing tools
        # write plain text; the parent's environment is left untouched.
        st = self._state()
        tag = "FWAUDIT_NO_COLOR_TAG"
        old = os.environ.get(tag)
        had_no_color = "NO_COLOR" in os.environ
        os.environ[tag] = "handed-down"
        try:
            rc = st.run_cmd(
                "probe",
                ["sh", "-c",
                 "echo \"$NO_COLOR|$%s\"" % tag],
                to_file=st.hardware_dir / "probe-env.txt")
        finally:
            if old is None:
                os.environ.pop(tag, None)
            else:
                os.environ[tag] = old
        self.assertEqual(rc, 0)
        self.assertEqual((st.hardware_dir / "probe-env.txt").read_text(),
                         "1|handed-down\n")
        self.assertEqual("NO_COLOR" in os.environ, had_no_color)

    def test_log_version_forces_no_color(self):
        from fw_audit.versions import log_version

        st = self._state()
        import stat
        probe = Path(self._root) / "envprobe.sh"
        probe.write_text('#!/bin/sh\nprintf "%s" "$NO_COLOR"\n')
        probe.chmod(probe.stat().st_mode | stat.S_IXUSR)
        rc = log_version(st, str(probe))
        self.assertEqual(rc, 0)
        path = st.logs_dir / "versions" / ("%s.txt" % probe)
        self.assertEqual(path.read_text(), "$ %s --version\n1\n" % probe)

    def test_append_log_requires_host(self):
        from fw_audit.state import AuditError

        st = State(self._root)
        self.assertFalse(st.is_done("x"))
        with self.assertRaises(AuditError):
            st.append_log("x", "text")

    def test_log_version_writes_versions_file(self):
        from fw_audit.versions import log_version

        st = self._state()
        rc = log_version(st, "echo", "VERSION")
        self.assertEqual(rc, 0)
        path = st.logs_dir / "versions" / "echo.txt"
        self.assertEqual(path.read_text(), "$ echo VERSION\nVERSION\n")

    def test_log_version_missing_binary(self):
        from fw_audit.versions import log_version

        st = self._state()
        rc = log_version(st, "no-such-version-binary-xyz")
        self.assertEqual(rc, 127)
        path = st.logs_dir / "versions" / "no-such-version-binary-xyz.txt"
        self.assertIn("command not found", path.read_text())


if __name__ == "__main__":
    unittest.main()
