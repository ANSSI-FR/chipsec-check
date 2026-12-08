"""analyze-firmware — FwHunt-scans of the firmware dumps (``bios/fwhunt/``).

Runs ``fwhunt_scan_analyzer.py scan-firmware -d <rules>`` over every
non-empty ``bios/spibios_*.bin`` produced by ``dump-firmware``, writing one
report per image into ``bios/fwhunt/<image>.txt``.  (The historical
dump_bios loop concatenated every scan into a single ``bios/fwhunt.txt``;
per-image reports keep the outputs of independent dumps separable, and
``cat bios/fwhunt/*.txt`` still recovers the historical combined view.)
Empty dumps are skipped: a failed ``mem read`` in dump-firmware leaves a
0-byte file that would waste a scan and pollute the analysis.

**Exit codes are result data, not a step failure** (as with chipsec_main):
``scan-firmware`` returns 0 when it scanned (threat or not) and 1 when it
found no extractable modules or no matching rules — both are legitimate
outcomes on unsupported or unusual images, and the reason is printed in
the report.  The step fails only when the rules directory is missing
(AuditError), when there is nothing to scan (no dumps — run
``dump-firmware`` first), or when a scan produced no report artifact.

``$FWAUDIT_FWHUNT_RULES`` overrides the default rule directory
(``/usr/local/lib/fwhunt/rules`` — where the audit image installs the
``third-party/fwhunt`` rules).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from ..registry import register
from ..state import AuditError, State
from ..versions import log_version

STEP = "analyze-firmware"

#: Where the FwHunt rules live (dump_bios hardcoded this same path).
DEFAULT_RULES = Path("/usr/local/lib/fwhunt/rules")

#: Env var naming the FwHunt rules directory ($FWAUDIT_FWHUNT_RULES).
FWAUDIT_FWHUNT_RULES = "FWAUDIT_FWHUNT_RULES"

#: ``fwhunt_scan_analyzer.py`` is a click CLI and has no ``--version``; the
#: ``--help`` listing documents the command set and the tool's provenance.
VERSION_PARAM = "--help"


@register(description="FwHunt-scan the firmware dumps (bios/fwhunt/)")
def analyze_firmware(state: State) -> int:
    rules = Path(os.environ.get(FWAUDIT_FWHUNT_RULES) or DEFAULT_RULES)
    if not rules.is_dir():
        raise AuditError(
            "FwHunt rules directory %s missing (set $FWAUDIT_FWHUNT_RULES)"
            % rules)
    log_version(state, "fwhunt_scan_analyzer.py", VERSION_PARAM)

    images: List[Path] = []
    skipped: List[Path] = []
    for image in sorted(state.bios_dir.glob("spibios_*.bin")):
        if image.stat().st_size == 0:
            skipped.append(image)
        else:
            images.append(image)
    for image in skipped:
        state.note("[fwaudit] %s: skipping empty dump %s"
                   % (STEP, image.name))
    if not images:
        state.note("[fwaudit] %s: no firmware dumps to analyze; "
                   "run dump-firmware first" % STEP)
        return 1

    out_dir = state.bios_dir / "fwhunt"
    rc = 0
    for image in images:
        report = out_dir / (image.name + ".txt")
        argv = ["fwhunt_scan_analyzer.py", "scan-firmware", "-d",
                str(rules), str(image)]
        code = state.run_cmd(STEP, argv, to_file=report)
        if report.exists():
            header = "# fwhunt_scan_analyzer.py scan-firmware -d %s %s\n" \
                     % (rules, image)
            report.write_text(header + report.read_text(errors="replace"))
        if code == 127 or (code == 0 and not report.exists()):
            state.note("[fwaudit] %s: no scan report for %s (rc=%d)"
                       % (STEP, image.name, code))
            rc |= 1
        elif code:
            state.note("[fwaudit] %s: %s scan exited %d (result data)"
                       % (STEP, image.name, code))
    state.note("[fwaudit] %s: scanned %d firmware image(s) -> %s"
               % (STEP, len(images), out_dir))
    return rc
