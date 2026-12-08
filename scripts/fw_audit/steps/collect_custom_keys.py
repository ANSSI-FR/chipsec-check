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

This step is **manual**, like the pivot steps it follows: certificate
lifetimes and the exact enroll flow are operator decisions, so a plain
``fwaudit run`` never runs it — invoke ``fwaudit run collect-custom-keys``
after ``check-no-shim`` confirms the new boot path.
"""

from __future__ import annotations

from ..registry import register
from ..state import State
from ._secure_boot_keys import collect_keys

STEP = "collect-custom-keys"


@register(description="dump the Secure Boot keys (mokutil) into bios/custom_keys",
          manual=True)
def collect_custom_keys(state: State) -> int:
    return collect_keys(state, STEP, state.bios_dir / "custom_keys")
