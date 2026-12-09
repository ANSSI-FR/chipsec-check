"""Append N KiB of dummy SHA-256 entries to dbx, verify, restore.

  dbx-fill apply KB | verify | restore

Deps (Fedora): dnf install efitools e2fsprogs   (python3 stdlib only)
  - efitools:  sign-efi-sig-list, signs the dbx write in user mode
  - e2fsprogs: chattr, clears the efivarfs immutable flag before writing
  (openssl is not called directly; efitools links the library itself)
Run as root on an EFI-booted system (efivarfs mounted rw).
User Mode:  export KEY=KEK.key CRT=KEK.crt   (PK pair also valid for dbx)
Setup Mode: writes are not signed (the firmware does not verify).
"""

import hashlib
import os
import shutil
import sys
import uuid
from pathlib import Path

from uefi_vars import efivarfs, esl, signing

DBX = efivarfs.variable('dbx', efivarfs.G_SB)     # EFI_IMAGE_SECURITY_DATABASE_GUID
STATE = Path(os.environ.get('STATE', '/var/lib/dbx-fill'))
OWNER = uuid.UUID('713f8acf-b490-44dc-ac9c-8dcd9c8e5b56').bytes_le  # marker owner GUID, randomly generated


def dummy_hash(i):
    return hashlib.sha256(b'dummy-dbx-%d' % i).digest()


def dummy_count(kb):
    """Number of dummy SHA-256 entries that fit in ``kb`` KiB of ESL payload."""
    return (kb * 1024 - esl.HDR) // esl.SIG


def make_esl(n):
    return esl.build_sha256_esl((OWNER, dummy_hash(i)) for i in range(n))


def read_dbx():
    return efivarfs.read_var(DBX)


def write_dbx(payload, append):
    STATE.mkdir(parents=True, exist_ok=True)
    kp = signing.user_keypair()
    if kp is not None:
        data = signing.sign_esl(payload, *kp, STATE, append=append)
    elif not efivarfs.setup_mode():
        sys.exit('User Mode: export KEY/CRT (KEK or PK key pair)')
    else:
        data = payload                     # setup mode: store unsigned
    efivarfs.write_var(DBX, data, append=append)


def apply(kb):
    n = dummy_count(kb)
    if n < 1:
        sys.exit('KB too small')
    STATE.mkdir(parents=True, exist_ok=True)
    orig = STATE / 'dbx.orig.esl'
    if not orig.exists():                     # never overwrite the first backup
        orig.write_bytes(read_dbx())
    (STATE / 'n').write_text(str(n))
    write_dbx(make_esl(n), append=True)
    print(f'appended {n} dummy hashes ({esl.HDR + esl.SIG * n} B ESL)')
    verify()

def verify():
    n = int((STATE / 'n').read_text())
    want = {dummy_hash(i) for i in range(n)}
    cur = read_dbx()
    ents = esl.parse(cur)
    have = {(o, d) for _, o, d in ents}
    found = sum((OWNER, h) in have for h in want)
    orig = esl.parse((STATE / 'dbx.orig.esl').read_bytes())
    kept = sum((o, d) in have for _, o, d in orig)
    # Do not perform an exact cur == orig + want test because
    # we want to be tolerant of duplicates and of the same dummies being
    # appended again (e.g. apply called twice).
    success = found == n and kept == len(orig)
    print(f'firmware: {len(cur)} B, {len(ents)} entries, '
          f'dummy {found}/{n}, original {kept}/{len(orig)} '
          + ('SUCCESS' if success else 'FAILURE'))
    return success


def restore():
    orig = (STATE / 'dbx.orig.esl').read_bytes()
    if read_dbx() == orig:
        # The firmware dbx already matches the state recorded before the
        # first apply -- e.g. an apply that failed left it untouched.  A
        # signed *empty* write here would be a SetVariable() on a missing
        # variable, which some firmware (OVMF) refuses with
        # EFI_DEVICE_ERROR (efivarfs reports it as EIO); nothing to
        # restore, so don't write at all.
        print('dbx restored')
        shutil.rmtree(STATE)
        return
    write_dbx(orig, append=False)             # replace; empty ESL deletes the variable
    now = {(o, d) for _, o, d in esl.parse(read_dbx())}
    ref = {(o, d) for _, o, d in esl.parse(orig)}
    if now != ref:
        sys.exit(f'restore mismatch: {len(now)} entries vs {len(ref)} expected; state kept in {STATE}')
    print('dbx restored')
    shutil.rmtree(STATE)


def main():
    efivarfs.require_live_system()
    a = sys.argv[1:]
    if len(a) == 2 and a[0] == 'apply':
        apply(int(a[1]))
        return 0
    elif a == ['verify']:
        return 0 if verify() else 1
    elif a == ['restore']:
        restore()
        return 0
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    sys.exit(main())
