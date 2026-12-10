"""restore-factory-keys — put the machine's original Secure Boot keys back.

The custom-keys pivot enrolled the audit's own keys and the dbx benchmark
ran; this step turns the machine back into what
``collect-factory-keys`` recorded at audit start: ``dbx``, ``db``, ``KEK``
and ``PK`` are replaced, bottom-up, by the payloads archived in
``bios/factory_keys/<key>.esl``.

Each write is signed with the same pair ``check-dbx-max-size`` uses —
``$FWAUDIT_DBX_KEY``/``$FWAUDIT_DBX_CRT`` if set, else ``$KEY``/``$CRT``,
else ``/efi/mkosi.key``/``.crt`` — and the order is
not cosmetic: a database is only updatable when signed by a key above it
in the hierarchy, so ``dbx``/``db`` are signed by the custom KEK, ``KEK``
by the custom PK, and ``PK`` by the custom PK itself.  The pivot-enrolled
pair covers all four because it serves as both the KEK and the PK.  In
firmware Setup Mode the writes are raw (unsigned), like dbx-fill.

Writes are **replaces, never appends**, and a database whose firmware
value already equals its backup is skipped — the empty/empty case in
particular (a firmware shipped without e.g. a ``dbx``): writing an empty
signed database aimed at a *missing* variable is what some firmware (OVMF)
rejects with EFI_DEVICE_ERROR/EIO, so restoring nothing over nothing must
not write at all.

Fails fast: a failing database stops the rest, and the step reports
exactly which restores worked and which one failed, so the remaining keys
can be retried with ``fwaudit next`` once the cause is fixed.

Part of the default chain, *after* ``restore-shim`` (which follows
``check-dbx-max-size``): the benchmark signs with the custom KEK, so it
must run while those keys are still enrolled — and the shim must be back
before the keys are replaced.  If the machine is rebooted mid-restore
with the *shim* already in place, it still boots (the Microsoft-signed
shim + MOK chain boots under any key set) and the keys can be reset from
the firmware setup; restoring the *keys* first would leave systemd-boot —
signed by the custom key the factory database no longer trusts — as the
only boot path, an unbootable stick with no recovery interface.

``$FWAUDIT_EFIVARS`` overrides the efivarfs tree (tests).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Sequence

from uefi_vars import efivarfs, signing

from ..registry import register
from ..state import State
from ._factory_keys import KEYS, var_path

STEP = "restore-factory-keys"

#: The signing pair the audit boots with (the pivot-enrolled custom keys).
DEFAULT_KEY = "/efi/mkosi.key"
DEFAULT_CRT = "/efi/mkosi.crt"
FWAUDIT_DBX_KEY = "FWAUDIT_DBX_KEY"
FWAUDIT_DBX_CRT = "FWAUDIT_DBX_CRT"


def _setup_mode() -> bool:
    """True when the firmware reports Setup Mode (same probe as
    ``finish-custom-keys-switch``, honoring ``$FWAUDIT_EFIVARS``)."""
    try:
        payload = var_path("SetupMode", efivarfs.G_GLOBAL).read_bytes()
    except OSError:
        return False
    return len(payload) > 4 and payload[4] != 0


def _fail(state: State, lines: Sequence[str]) -> int:
    """Print (and log) a step-failing explanation; return 1."""
    for ln in lines:
        state.note("[fwaudit] %s: %s" % (STEP, ln))
    state.append_log(STEP, "".join("[fwaudit] %s: %s\n" % (STEP, ln)
                                   for ln in lines))
    return 1


def _restore_env(name: str, old) -> None:
    if old is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = old


@register(description="restore the original Secure Boot keys (dbx/db/KEK/PK) from bios/factory_keys")
def restore_factory_keys(state: State) -> int:
    src = state.bios_dir / "factory_keys"
    missing = [stem for (stem, _, _) in KEYS
               if not (src / (stem + ".esl")).is_file()]
    if missing:
        return _fail(state, [
            "no factory backup for: %s" % ", ".join(missing),
            "The raw ESLs must exist (bios/factory_keys/<key>.esl); run",
            "'fwaudit run collect-factory-keys' first — nothing is changed.",
        ])

    key = (os.environ.get(FWAUDIT_DBX_KEY)
           or os.environ.get("KEY") or DEFAULT_KEY)
    crt = (os.environ.get(FWAUDIT_DBX_CRT)
           or os.environ.get("CRT") or DEFAULT_CRT)
    signed = Path(key).is_file() and Path(crt).is_file()
    if not signed and not _setup_mode():
        return _fail(state, [
            "cannot sign: no key pair at %s / %s (set $KEY/$CRT or"
            " $FWAUDIT_DBX_KEY/$FWAUDIT_DBX_CRT), and the firmware is not"
            " in Setup Mode.  Nothing is changed." % (key, crt),
        ])

    # the signer (sign-efi-sig-list) and any helper read the pair from
    # $KEY/$CRT, as in check-dbx-max-size
    old_key, old_crt = os.environ.get("KEY"), os.environ.get("CRT")
    os.environ["KEY"] = key
    os.environ["CRT"] = crt
    state.state_dir.mkdir(parents=True, exist_ok=True)
    results = []
    rc = 0
    try:
        for stem, name, guid in KEYS:
            target = (src / (stem + ".esl")).read_bytes()
            state.state_dir.joinpath("in.esl").unlink(missing_ok=True)
            state.state_dir.joinpath("in.auth").unlink(missing_ok=True)
            try:
                if efivarfs.read_var(var_path(name, guid)) == target:
                    state.note("[fwaudit] %s: %s: already equals the backup"
                               % (STEP, name))
                    continue
                if signed:
                    blob = signing.sign_esl(
                        target, key, crt, state.state_dir, var=name,
                        log=lambda text: state.append_log(STEP, text))
                else:
                    blob = target                 # Setup Mode: raw write
                efivarfs.write_var(var_path(name, guid), blob, append=False)
                if efivarfs.read_var(var_path(name, guid)) != target:
                    raise OSError("firmware did not keep the new value")
            except Exception as exc:              # fail fast on this key
                results += [(name, "FAILED (%s: %s)"
                             % (type(exc).__name__, exc))]
                rc = 1
                break
            results += [(name, "restored")]
            state.note("[fwaudit] %s: %s restored" % (STEP, name))
    finally:
        _restore_env("KEY", old_key)
        _restore_env("CRT", old_crt)

    summary = "; ".join("%s: %s" % (name, res) for name, res in results)
    if rc:
        pending = [name for _, name, _ in KEYS[len(results):]]
        _fail(state, [
            "key restoration FAILED: %s" % summary,
            "not attempted (stopped after the failure): %s"
            % ", ".join(pending),
        ])
    else:
        state.note("[fwaudit] %s: %s" % (STEP, summary))
    return rc
