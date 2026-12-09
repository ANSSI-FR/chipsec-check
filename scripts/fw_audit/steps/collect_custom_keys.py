"""collect-custom-keys — the Secure Boot keys after enrolling the custom ones.

Re-runs the identical dump as ``collect-secure-boot-keys`` (see
``_secure_boot_keys.collect_keys``) *after* the custom keys were enrolled
and the shim removed, saving to ``bios/custom_keys/`` instead of
``bios/factory_keys/`` — the factory-vs-custom comparison then reduces to
diffing the two directories.

Post-pivot the MOK/MOKX databases are expected to be empty (no shim populates
them); the pk/kek/db/dbx listings show the custom keys the machine now boots
with.  Note the collection is one tool call per database, so a missing
database (e.g. an unset mokx) records an empty file rather than an error.

This step is part of the **default audit** chain, after the switch
(``check-no-shim`` first): the custom-keys workflow culminates in these
two archives, so a plain ``fwaudit run`` runs them like any collection
step.
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ._secure_boot_keys import collect_keys

STEP = "collect-custom-keys"


@register(description="dump the Secure Boot keys (mokutil) into bios/custom_keys")
def collect_custom_keys(state: State) -> int:
    return collect_keys(state, STEP, state.bios_dir / "custom_keys")
