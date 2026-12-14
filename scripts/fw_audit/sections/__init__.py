"""Report sections.  Importing this package registers every section.

Registration order follows the imports below (matching the steps package);
``init`` is additionally marked ``first=True`` so it always stays the
report header.  Unlike steps, sections are never run incrementally:
``fwaudit report`` runs the whole package in one shot.
"""

from . import (init, cpu, tpm, hsi, secure_boot,   # noqa: F401  (registration side effect)
               firmware_image, chipsec, uefi_configuration)
