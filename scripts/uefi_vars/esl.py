"""EFI_SIGNATURE_LIST (de)serialization (UEFI spec, section 32.4.1).

A signature list stores signatures of one type (e.g. SHA-256 cert digests);
the ``dbx``/``db``/``KEK``/``PK`` variables are concatenations of such lists.
"""

import struct
import uuid

# EFI_CERT_SHA256_GUID: each signature is owner(16) + sha256(32).
SHA256_T = uuid.UUID('c1c41626-504c-4092-aca9-41f936934328').bytes_le
# Fixed headers: type(16) + ListSize(4) + HeaderSize(4) + SigSize(4), then a
# default 48-byte signature (owner + SHA-256).
HDR = 28
SIG = 48


def build_sha256_esl(sigs) -> bytes:
    """Build one SHA-256 ESL from an iterable of ``(owner, digest)`` pairs.

    Each pair carries a 16-byte owner GUID and a 32-byte SHA-256 digest.
    The list header carries the total size and the per-signature size.
    """
    sigs = list(sigs)
    return (SHA256_T + struct.pack('<III', HDR + SIG * len(sigs), 0, SIG)
            + b''.join(owner + digest for owner, digest in sigs))


def parse(data: bytes):
    """Parse a concatenation of ESLs into a flat list of signatures.

    Returns ``[(type, owner, digest), ...]`` -- one tuple per signature --
    raising ValueError on malformed input.
    """
    out, off = [], 0
    while off + HDR <= len(data):
        t = data[off:off + 16]
        ls, hs, ss = struct.unpack_from('<III', data, off + 16)
        if ls < HDR or off + ls > len(data) or ss < 16:
            raise ValueError(f'malformed ESL at offset {off}')
        for p in range(off + HDR + hs, off + ls - ss + 1, ss):
            out.append((t, data[p:p + 16], data[p + 16:p + ss]))
        off += ls
    return out
