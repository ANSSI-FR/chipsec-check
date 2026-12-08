"""collect-secure-boot-keys — the Secure Boot keys the machine booted with.

Dumps ``mokutil -l --pk|--kek|--db|--dbx|--mok|--mokx`` (one file per key)
and the ``mokutil -l -a --short`` summary into ``bios/factory_keys/`` —
the same data dump_system pulled via ``efi-readvar``, but from mokutil,
which also sees the shim MOK/MOKX store and names the certificates.

``collect-custom-keys`` re-runs the same collection after enrolling custom
keys, saving to ``bios/custom_keys/``; the shared logic lives in
``_secure_boot_keys.py`` (``collect_keys(state, step, dest_dir)``).
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ._secure_boot_keys import collect_keys

STEP = "collect-secure-boot-keys"


@register(description="dump the Secure Boot keys (mokutil) into bios/factory_keys")
def collect_secure_boot_keys(state: State) -> int:
    return collect_keys(state, STEP, state.bios_dir / "factory_keys")
