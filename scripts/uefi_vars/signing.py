"""Authenticated-variable signing: sign-efi-sig-list glue.

Turns a variable payload -- typically an EFI_SIGNATURE_LIST -- into an
EFI_VARIABLE_AUTHENTICATION_2 blob fit for writing to efivarfs.

Signing is only needed in Secure Boot user mode. In setup mode the firmware
does not verify authenticated writes, so the raw payload can be stored
directly and no signing is required.
"""

import os
import subprocess
import sys
from pathlib import Path


def user_keypair():
    """Return ``(key, crt)`` file paths from the ``KEY``/``CRT`` env vars.

    Returns None when either is unset. Fails fast when a set path does not
    point at an existing file.
    """
    k, c = os.environ.get('KEY'), os.environ.get('CRT')
    if not (k and c):
        return None
    for path, var in ((k, 'KEY'), (c, 'CRT')):
        if not Path(path).is_file():
            sys.exit(f'{var}={path}: no such file')
    return k, c


def sign_esl(payload: bytes, k: str, c: str, state: Path, *,
             var: str = 'dbx', append: bool = False) -> bytes:
    """Sign ``payload`` with the ``(k, c)`` key pair into an
    EFI_VARIABLE_AUTHENTICATION_2 blob.

    ``state`` is the scratch/state directory (caller ensures it exists);
    ``in.esl`` / ``in.auth`` are written there.
    """
    src, auth = state / 'in.esl', state / 'in.auth'
    src.write_bytes(payload)
    subprocess.run(
        ['sign-efi-sig-list', *(['-a'] if append else []), '-k', k, '-c', c,
         var, str(src), str(auth)],
        check=True,
    )
    return auth.read_bytes()
