"""fwaudit policy: fwaudit's own configuration file (``--policy``).

The fwaudit policy is **not** a fwsetup policy database (those live in the
directory it points to): it describes fwaudit itself.  It holds the value
of the ``fwsetup check --policy`` flag the audit uses:

    {"version": 1, "fwsetup_policy": "fwsetup/"}

``fwsetup_policy`` may be a single file, a directory (fwsetup loads every
``*.json`` in it, non-recursively), or a comma-separated list.  Relative
values resolve against the fwaudit policy file's own directory, so the
checkout layout ``scripts/policy/{fwaudit.json, fwsetup/default.json}``
works whatever the current directory is.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from .state import AuditError

#: ``--policy`` default, relative to the current directory.
DEFAULT_POLICY = "policy/fwaudit.json"
#: Environment variable overriding the default (mirrors ``$FWAUDIT_ROOT``).
POLICY_ENV = "FWAUDIT_POLICY"
POLICY_VERSION = 1


def resolve_policy(flag: Optional[str] = None,
                   env: Optional[dict] = None) -> Path:
    """``--policy`` beats ``$FWAUDIT_POLICY``, which beats the default."""
    env = os.environ if env is None else env
    value = flag or env.get(POLICY_ENV) or DEFAULT_POLICY
    return Path(value).expanduser().resolve()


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
    return data


def fwsetup_policy_path(policy_path: Path, data: dict) -> Path:
    """The resolved fwsetup ``--policy`` spec: absolute, or relative to the
    fwaudit policy file's directory."""
    spec = data["fwsetup_policy"].strip()
    path = Path(spec)
    if path.is_absolute():
        return path
    return (policy_path.parent / spec).resolve()
