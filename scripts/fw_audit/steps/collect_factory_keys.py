"""collect-factory-keys — the Secure Boot keys the machine booted with.

Dumps ``mokutil -l --pk|--kek|--db|--dbx|--mok|--mokx`` (one file per key)
and the ``mokutil -l -a --short`` summary into ``bios/factory_keys/``
(``collect_custom_keys`` re-runs the identical dump after the switch), and
alongside those human listings also snapshots the *raw* payloads of the
four Secure Boot databases — ``dbx``, ``db``, ``KEK``, ``PK`` — as
``bios/factory_keys/<key>.esl``, so ``restore-factory-keys`` can sign and
write them back verbatim after the custom-keys pivot.  A missing database
records an empty file either way (absent == empty).

The step therefore replaces what would be two collections: the mokutil
listings (for the factory-vs-custom comparison) and the writable snapshot
(the raw ESLs).  Part of the default audit chain, *before* the custom-keys
pivot mutates any of them.

``$FWAUDIT_EFIVARS`` overrides the efivarfs tree (tests).
"""

from __future__ import annotations

from uefi_vars import efivarfs

from ..registry import register
from ..state import State
from ._factory_keys import KEYS, var_path
from ._secure_boot_keys import collect_keys

STEP = "collect-factory-keys"


@register(description="dump the Secure Boot keys into bios/factory_keys (mokutil listings + writable ESLs)")
def collect_factory_keys(state: State) -> int:
    dest = state.bios_dir / "factory_keys"
    rc = collect_keys(state, STEP, dest)        # mokutil -l --<key> + summary
    for stem, name, guid in KEYS:
        payload = efivarfs.read_var(var_path(name, guid))
        (dest / (stem + ".esl")).write_bytes(payload)
        state.note("[fwaudit] %s: %s: %d B" % (STEP, name, len(payload)))
    return rc
