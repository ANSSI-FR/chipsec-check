"""fwaudit policy: fwaudit's own configuration file (``--policy``).

The fwaudit policy is **not** a fwsetup policy database (those live in the
directory it points to): it describes fwaudit itself.  It holds the value
of the ``fwsetup check --policy`` flag the audit uses:

    {"version": 1, "fwsetup_policy": "fwsetup/",
     "dbx_min_size": 31, "hsi_level": 3}

``fwsetup_policy`` may be a single file, a directory (fwsetup loads every
``*.json`` in it, non-recursively), or a comma-separated list.  Relative
values resolve against the fwaudit policy file's own directory, so the
checkout layout ``scripts/policy/{fwaudit.json, fwsetup/default.json}``
works whatever the current directory is.

``dbx_min_size`` (integer KiB) is the minimum dbx capacity the
``secure-boot`` report section requires and ``hsi_level`` (integer) the HSI
score the ``hsi`` section requires.  Both are mandatory: a policy that
omits either one is rejected.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from .state import AuditError

#: ``--policy`` default, relative to the current directory.
DEFAULT_POLICY = "policy/fwaudit.json"
#: Image-installed fwaudit policy: mkosi.build.chroot copies ``scripts/policy``
#: there, so an audit machine has a usable default without a checkout.
INSTALLED_POLICY = "/etc/fwaudit/policy/fwaudit.json"
#: Environment variable overriding the default (mirrors ``$FWAUDIT_ROOT``).
POLICY_ENV = "FWAUDIT_POLICY"
POLICY_VERSION = 1


def resolve_policy(flag: Optional[str] = None,
                   env: Optional[dict] = None) -> Path:
    """``--policy`` beats ``$FWAUDIT_POLICY``; then the checkout's
    ``policy/fwaudit.json``, then the image-installed
    ``/etc/fwaudit/policy/fwaudit.json``.  Failing every source, the
    checkout default is returned anyway so a missing policy is reported
    clearly rather than silently ignored."""
    env = os.environ if env is None else env
    value = flag or env.get(POLICY_ENV)
    if value:
        return Path(value).expanduser().resolve()
    for candidate in (DEFAULT_POLICY, INSTALLED_POLICY):
        path = Path(candidate).expanduser()
        if path.exists():
            return path.resolve()
    return Path(DEFAULT_POLICY).expanduser().resolve()


def load_policy(path: Path) -> dict:
    """Read and validate the fwaudit policy file."""
    if not path.is_file():
        raise AuditError("fwaudit policy file not found: %s" % path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AuditError("cannot read fwaudit policy %s: %s" % (path, exc)) from exc
    if not isinstance(data, dict) or data.get("version") != POLICY_VERSION:
        raise AuditError("unsupported fwaudit policy %s (expected version %d: %r)"
                         % (path, POLICY_VERSION, data))
    spec = data.get("fwsetup_policy")
    if not isinstance(spec, str) or not spec.strip():
        raise AuditError("%s: missing non-empty 'fwsetup_policy' string" % path)
    for field, check in (("dbx_min_size", dbx_min_size),
                         ("hsi_level", hsi_level)):
        if field not in data:
            raise AuditError("%s: missing mandatory '%s'" % (path, field))
        check(data)
    return data


def fwsetup_policy_path(policy_path: Path, data: dict) -> Path:
    """The resolved fwsetup ``--policy`` spec: absolute, or relative to the
    fwaudit policy file's directory."""
    spec = data["fwsetup_policy"].strip()
    path = Path(spec)
    if path.is_absolute():
        return path
    return (policy_path.parent / spec).resolve()


def dbx_min_size(data: dict) -> int:
    """The required minimum dbx capacity (KiB) the ``secure-boot`` report
    section enforces — the policy's mandatory ``dbx_min_size``, an integer
    number of KiB matching the ``check-dbx-max-size`` benchmark unit."""
    raw = data.get("dbx_min_size")
    if raw is None:
        raise AuditError("policy has no 'dbx_min_size' (mandatory field)")
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise AuditError(
            "dbx_min_size must be a non-negative integer number of KiB: %r"
            % raw)
    return raw


def hsi_level(data: dict) -> int:
    """The required HSI score (1..4+) the ``hsi`` report section enforces —
    the policy's mandatory ``hsi_level``."""
    raw = data.get("hsi_level")
    if raw is None:
        raise AuditError("policy has no 'hsi_level' (mandatory field)")
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise AuditError("hsi_level must be a positive integer: %r" % raw)
    return raw
