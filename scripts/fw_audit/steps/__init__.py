"""Step implementations.  Importing this package registers every step.

Registration (and therefore run) order follows the imports below: the
``-after`` step is deliberately last, so the audit-start/-end log snapshots
bracket everything in between.  The custom-keys pivot (``prepare-`` +
``finish-custom-keys-switch``, reboot points), its rollback (manual), and
the post-switch ``check-no-shim`` / ``collect-custom-keys`` / ``restore-shim``
sit right before it, so a default audit goes through the whole switch and
back.
"""

from . import init  # noqa: F401  (registration side effect)
from . import collect_system_logs_before  # noqa: F401  (registration side effect)
from . import collect_dmi  # noqa: F401  (registration side effect)
from . import collect_hardware  # noqa: F401  (registration side effect)
from . import collect_fwupd  # noqa: F401  (registration side effect)
from . import collect_secure_boot_keys  # noqa: F401  (registration side effect)
from . import collect_hp_attributes  # noqa: F401  (registration side effect)
from . import collect_efivars  # noqa: F401  (registration side effect)
from . import collect_tpm  # noqa: F401  (registration side effect)
from . import recompute_pcr  # noqa: F401  (registration side effect)
from . import collect_chipsec  # noqa: F401  (registration side effect)
from . import dump_firmware  # noqa: F401  (registration side effect)
from . import analyze_firmware  # noqa: F401  (registration side effect)
from . import prepare_custom_keys_switch  # noqa: F401  (registration side effect)
from . import rollback_custom_keys_switch  # noqa: F401  (registration side effect; manual)
from . import finish_custom_keys_switch  # noqa: F401  (registration side effect)
from . import check_no_shim  # noqa: F401  (registration side effect)
from . import collect_custom_keys  # noqa: F401  (registration side effect)
from . import restore_shim  # noqa: F401  (registration side effect)
from . import collect_system_logs_after  # noqa: F401  (registration side effect; must stay last)
