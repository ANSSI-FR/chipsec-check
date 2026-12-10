"""init — the scaffolding step.

First step of an audit (``first=True``): read the machine identity from the
kernel DMI tree (``/sys/class/dmi/id``), create the host directory tree under
the configured root, and write ``state/manifest.json``.  It does *no* data
collection — the dmidecode dumps are the follow-up ``collect-dmi`` step.

Subsequent steps run in a directory that was resolved *from* this step, so
this one is deliberately a well-defined standalone function that anyone adding
a step can pattern-match.
"""

from __future__ import annotations

from ..dmi import DmiInfo
from ..registry import register
from ..state import AuditError, State


@register(description="collect machine identity and initialize the audit",
          first=True)
def init(state: State) -> int:
    dmi: DmiInfo = state.get_dmi()
    state.set_host(dmi)
    state.ensure_dirs()
    # Log delimiters (=== run / exit ===) come from the registry runner,
    # which the CLI supplies a resolved host directory to.

    if state.manifest_exists():
        # Re-run (--force): refuse if the manifest records a different machine.
        prev = state.load_manifest().get("dmi")
        if prev != dmi.to_dict():
            raise AuditError(
                "manifest machine identity differs from current machine "
                "(%r vs %r); refusing to re-initialize in the same directory"
                % (prev, dmi.to_dict())
            )
        # start the audit over: forget done/current/skip so every step is
        # pending again (logs and collected data are kept)
        state.reset_progress()
        state.append_log("init", "# re-initializing (--force)\n")
        state.note("[fwaudit] init: audit restarted (done/, current and skip "
                   "reset; logs kept)")
    else:
        state.append_log("init",
                         "# %s / %s, bios %s\n"
                         % (dmi.manufacturer, dmi.product_name, dmi.bios_version))

    state.save_manifest()
    state.append_log("init", "# host directory: %s\n" % state.host_dir)
    return 0
