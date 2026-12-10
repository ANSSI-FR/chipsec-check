"""Step implementations.  Importing this package registers every step.

Registration (and therefore run) order follows the imports below: the
``-after`` step is deliberately last, so the audit-start/-end log snapshots
bracket everything in between.  The custom-keys pivot runs first
(``prepare-`` + ``finish-custom-keys-switch``, reboot points; its rollback
is manual; then ``check-secure-boot`` — the enrollment proof — then
``check-no-shim``, so bootctl status is recorded against a fully ready
pivot, then ``collect-custom-keys``), the dbx
benchmark follows — it signs dbx writes with the custom KEK the pivot
enrolled — then ``restore-shim`` and ``restore-factory-keys``.  The shim
goes back before the factory keys so the machine always has a bootable
path (the Microsoft-signed shim + MOK chain boots under any key set,
whereas systemd-boot only boots under the custom keys).  ``collect-fwts``
(manual, opt-in) sits right before the pivot: the last pre-pivot
fingerprint while the factory keys are still enrolled.
"""

from . import init  # noqa: F401  (registration side effect)
from . import collect_system_logs_before  # noqa: F401  (registration side effect)
from . import collect_dmi  # noqa: F401  (registration side effect)
from . import collect_hardware  # noqa: F401  (registration side effect)
from . import collect_fwupd  # noqa: F401  (registration side effect)
from . import collect_factory_keys  # noqa: F401  (registration side effect; also the mokutil .txt dumps)
from . import collect_hp_attributes  # noqa: F401  (registration side effect)
from . import collect_efivars  # noqa: F401  (registration side effect)
from . import collect_tpm  # noqa: F401  (registration side effect)
from . import recompute_pcr  # noqa: F401  (registration side effect)
from . import collect_chipsec  # noqa: F401  (registration side effect)
from . import dump_firmware  # noqa: F401  (registration side effect)
from . import analyze_firmware  # noqa: F401  (registration side effect)
from . import collect_fwts  # noqa: F401  (registration side effect; manual, pre-pivot)
from . import prepare_custom_keys_switch  # noqa: F401  (registration side effect)
from . import rollback_custom_keys_switch  # noqa: F401  (registration side effect; manual)
from . import finish_custom_keys_switch  # noqa: F401  (registration side effect)
from . import check_secure_boot  # noqa: F401  (registration side effect)
from . import check_no_shim  # noqa: F401  (registration side effect)
from . import collect_custom_keys  # noqa: F401  (registration side effect)
from . import check_dbx_max_size  # noqa: F401  (registration side effect; post-pivot, pre-shim-restore)
from . import restore_shim  # noqa: F401  (registration side effect)
from . import restore_factory_keys  # noqa: F401  (registration side effect; post-shim-restore)
from . import collect_system_logs_after  # noqa: F401  (registration side effect; must stay last)
