"""Version snapshots of the collection tools (``logs/versions/<binary>.txt``).

Every fwaudit step records which build of each external tool it ran, so the
provenance of any collected file is on hand without re-running the tool:
``log_version`` probes ``binary --version`` (or another flag) and stores the
output under ``logs/versions/<binary>.txt``.

``snapshot_dir`` records the *exact contents* of a directory (the FwHunt
rules) the same way, hashing each file so future upgrades changing the rules
on disk cannot silently invalidate an earlier scan: the same sorted
``<sha256>  <relative-path>`` listing is reproducible on demand, and the
``tree-sha256`` line is a single hash to compare against a re-snapshot.

Probes run with ``NO_COLOR=1`` (``State.run_env``), keeping the snapshots
free of ANSI codes.  Best-effort by design: a version probe that fails
(flag not supported on an unusual build, missing binary) only skips that
snapshot — the step's own collection commands are what hard-fail on a
missing tool.
"""

from __future__ import annotations

import hashlib
import subprocess

from .state import State, run_env


def log_version(state: State, binary: str, param: str = "--version") -> int:
    """Run ``binary param`` and store its output in ``logs/versions/<binary>.txt``.

    The file keeps the command line for context.  Returns the command's exit
    code (127 when the binary is missing); steps call it for its side effect
    and ignore the return value.
    """
    path = state.logs_dir / "versions" / ("%s.txt" % binary)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run([binary, param], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True,
                              errors="replace", env=run_env())
    except FileNotFoundError:
        path.write_text("$ %s %s\ncommand not found\n" % (binary, param))
        return 127
    path.write_text("$ %s %s\n%s\n" % (binary, param, proc.stdout.rstrip("\n")))
    return proc.returncode


def snapshot_dir(state: State, name: str, root) -> int:
    """Snapshot a directory's contents into ``logs/versions/<name>.txt``.

    Records one line per regular file, ``<sha256>  <relative-path>`` sorted by
    relative path, plus a header with the ``tree-sha256`` hash of that entire
    sorted listing.  Deterministic: the same tree yields the same file, so a
    scan's provenance is verifiable without re-running the scanner, and the
    tree hash is a quick "did the rules change" comparison.

    Returns 127 when the directory is missing or unreadable and writes a
    stub snapshot (so the artifact is always present when a step asks);
    otherwise 0.  A file that cannot be read is hashed as ``unreadable``
    rather than aborting the rest of the snapshot.
    """
    path = state.logs_dir / "versions" / ("%s.txt" % name)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        path.write_text("# %s: no directory to snapshot: %s\n" % (name, root))
        return 127
    entries = []
    for file in sorted(root.rglob("*")):
        if not file.is_file():
            continue
        rel = file.relative_to(root).as_posix()
        try:
            digest = hashlib.sha256(file.read_bytes()).hexdigest()
        except OSError:
            digest = "unreadable"
        entries.append("%s  %s" % (digest, rel))
    listing = "".join("%s\n" % ln for ln in entries)
    tree = hashlib.sha256(listing.encode()).hexdigest()
    path.write_text(
        "# %s: tree-sha256 %s (%s, %d file%s)\n%s"
        % (name, tree, root, len(entries), "" if len(entries) == 1 else "s",
           listing))
    return 0
