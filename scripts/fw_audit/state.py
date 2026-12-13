"""Audit root and state: host directory tree, manifest, progress, logs.

Layout of one audit (root defaults to ``/srv``):

``<root>/<vendor>/<model>/``        # model = <product>_<system-version>
  hardware/                       # dmidecode dumps, lshw/lspci/lsusb, …
  bios/                           # fwupd, keys, efivars, firmware-attributes, …
  logs/                           # run summaries, version snapshots, step logs
    steps/<step>.log              # append-only per-step output
  state/
    manifest.json                 # machine identity snapshot (written at init;
                                  #   'updated' re-stamped by every run/next)
    current                       # next step to run ("done" when finished)
    skip                          # steps the operator bypassed ('fwaudit skip')
    done/<step>                   # completion markers (timestamped)

Data files land under ``hardware/``/``bios/``/``logs/``; everything inside
``state/`` is fwaudit housekeeping (identity, progress).  All subprocess
access goes through ``State.run_cmd`` so collected output lands in the step
log (``logs/steps/``) and optionally a data file; the only exception is the
best-effort version probes in ``fw_audit/versions.py``, which write
straight into ``logs/versions/``.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .cpu import read_cpu_vendor
from .dmi import DmiInfo, read_dmi

DEFAULT_ROOT = "/srv"
FWAUDIT_ROOT = "FWAUDIT_ROOT"


def run_env() -> dict:
    """Environment for collected commands: the caller's environment plus
    ``NO_COLOR=1``.

    Tools that colorize their output (``fwupdmgr security``, chipsec_main)
    would otherwise embed ANSI escape sequences in the captured data files
    and step logs; NO_COLOR is the de-facto standard hint to keep them
    plain text.  Returns a copy so the caller's ``os.environ`` is untouched.
    """
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    return env


class AuditError(Exception):
    """User-facing error: bad root, state mismatch, refused re-run, …"""


class NotInitialized(AuditError):
    """The audit was never initialized on this machine (run ``fwaudit init``)."""


def resolve_root(flag: Optional[str] = None,
                 env: Optional[dict] = None) -> Path:
    """``--root`` flag beats ``$FWAUDIT_ROOT``, which beats ``/srv``."""
    env = os.environ if env is None else env
    value = flag or env.get(FWAUDIT_ROOT) or DEFAULT_ROOT
    return Path(value).expanduser()


def _timestamp() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class State:
    """Bind the output root to a specific host once machine identity is known.

    Before any step runs, ``dmi``/``host_dir`` are unknown; ``collect-dmi``
    resolves them via ``set_host`` / ``ensure_dirs``.  Subsequent commands
    re-read dmidecode and re-derive the same path, verified against
    ``state/manifest.json``.
    """

    def __init__(self, root: Path, dmi: Optional[DmiInfo] = None):
        self.root = Path(root)
        self._dmi = dmi
        self.host_dir: Optional[Path] = None
        self._note_buf: list = []  # terminal lines logged before paths exist

    # -- machine identity -----------------------------------------------------

    def get_dmi(self) -> DmiInfo:
        """Return cached DmiInfo, reading it from dmidecode on first use."""
        if self._dmi is None:
            self._dmi = read_dmi()
        return self._dmi

    def set_host(self, dmi: DmiInfo) -> None:
        self._dmi = dmi
        self.host_dir = self.root / dmi.vendor_dir / dmi.model_dir

    # -- paths ----------------------------------------------------------------

    def _require_host(self) -> Path:
        if self.host_dir is None:
            raise AuditError(
                "host directory unknown (audit not initialized on this "
                "machine); run the init step first"
            )
        return self.host_dir

    @property
    def state_dir(self) -> Path:
        return self._require_host() / "state"

    @property
    def log_dir(self) -> Path:
        return self.logs_dir / "steps"

    @property
    def done_dir(self) -> Path:
        return self.state_dir / "done"

    @property
    def hardware_dir(self) -> Path:
        return self._require_host() / "hardware"

    @property
    def bios_dir(self) -> Path:
        return self._require_host() / "bios"

    @property
    def logs_dir(self) -> Path:
        return self._require_host() / "logs"

    def ensure_dirs(self) -> None:
        self._require_host()
        for path in (self.host_dir, self.hardware_dir, self.bios_dir,
                     self.logs_dir, self.log_dir, self.done_dir):
            path.mkdir(parents=True, exist_ok=True)

    # -- manifest -------------------------------------------------------------

    @property
    def manifest_path(self) -> Path:
        return self.state_dir / "manifest.json"

    def manifest_exists(self) -> bool:
        return self.host_dir is not None and self.manifest_path.exists()

    def load_manifest(self) -> dict:
        if not self.manifest_exists():
            raise NotInitialized("audit not initialized; run 'fwaudit init'")
        try:
            return json.loads(self.manifest_path.read_text())
        except (OSError, ValueError) as exc:
            raise AuditError("cannot read %s: %s" % (self.manifest_path, exc))

    def save_manifest(self) -> None:
        """Write (or refresh) the machine identity snapshot."""
        if self.host_dir is None:
            raise AuditError("host directory unknown; run the collect-dmi step")
        existing = None
        if self.manifest_path.exists():
            try:
                existing = json.loads(self.manifest_path.read_text())
            except (OSError, ValueError):
                existing = None
        data = {
            "fwaudit": __version__,
            "root": str(self.root),
            "host": "/".join((self.get_dmi().vendor_dir,
                              self.get_dmi().model_dir)),
            "dmi": self.get_dmi().to_dict(),
            "cpu": read_cpu_vendor(),
            "created": (existing or {}).get("created") or _timestamp(),
            "updated": _timestamp(),
        }
        tmp = self.manifest_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        tmp.replace(self.manifest_path)

    def touch(self) -> None:
        """Stamp ``updated`` in the manifest: audit activity happened.

        Every ``fwaudit run``/``next`` that executes a step calls this, so
        ``manifest.json``'s ``updated`` reflects the last run rather than
        the init time (until this existed, only ``init`` rewrote the
        manifest).  Read/save pattern mirrors :meth:`save_manifest`, without
        re-reading the identity.  No-op before the manifest exists.
        """
        if self.host_dir is None or not self.manifest_path.exists():
            return
        try:
            data = json.loads(self.manifest_path.read_text())
        except (OSError, ValueError):
            return  # unreadable manifest: leave it as it is
        data["updated"] = _timestamp()
        tmp = self.manifest_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        tmp.replace(self.manifest_path)

    def require_initialized(self) -> None:
        """Bind the host dir from dmidecode and verify it matches the manifest."""
        dmi = self.get_dmi()
        self.set_host(dmi)
        if not self.manifest_exists():
            raise NotInitialized("audit not initialized; run 'fwaudit init'")
        manifest = self.load_manifest()
        if manifest.get("dmi") != dmi.to_dict():
            raise AuditError(
                "machine identity changed since init (manifest %r, current %r); "
                "refusing to continue. Use --root for a separate machine, or "
                "'fwaudit init --force' to repurpose this one."
                % (manifest.get("dmi"), dmi.to_dict())
            )

    # -- progress -------------------------------------------------------------

    @property
    def current_path(self) -> Path:
        return self.state_dir / "current"

    def current(self) -> Optional[str]:
        """Name of the next step to run, ``None`` when unset, ``"done"`` at the end."""
        try:
            text = self.current_path.read_text().strip()
        except FileNotFoundError:
            return None
        return text or None

    def set_current(self, name: str) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.current_path.write_text(name + "\n")

    def is_done(self, name: str) -> bool:
        if self.host_dir is None:
            return False  # nothing collected yet (uninitialized machine)
        return (self.done_dir / name).exists()

    def mark_done(self, name: str) -> None:
        if self.host_dir is None:
            raise AuditError("cannot record progress before initialization")
        self.done_dir.mkdir(parents=True, exist_ok=True)
        (self.done_dir / name).write_text("exit 0\n" + _timestamp() + "\n")

    def reset_progress(self) -> None:
        """Restart an audit from scratch: clear ``done/``, ``current`` and
        ``skip`` so every step is pending again.

        Keeps ``manifest.json`` (it is refreshed by the init step), the
        machine tree, and all of ``logs/`` and the collected data files —
        only the run bookkeeping (progress) is reset.  Used by
        ``init`` re-runs (``--force``).
        """
        if self.host_dir is None:
            raise AuditError("cannot reset progress before initialization")
        shutil.rmtree(self.done_dir, ignore_errors=True)
        for path in (self.current_path, self.skip_path):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    # -- skip list -----------------------------------------------------------

    @property
    def skip_path(self) -> Path:
        return self.state_dir / "skip"

    def skip_list(self) -> List[str]:
        """Names currently on the skip list (``state/skip``, one per line)."""
        try:
            text = self.skip_path.read_text()
        except FileNotFoundError:
            return []
        return [ln.strip() for ln in text.splitlines() if ln.strip()]

    def is_skipped(self, name: str) -> bool:
        if self.host_dir is None:
            return False  # no skip list before the host tree exists
        return name in self.skip_list()

    def add_skip(self, name: str) -> None:
        """Add ``name`` to the skip list (idempotent)."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        names = self.skip_list()
        if name not in names:
            names.append(name)
            self.skip_path.write_text("".join("%s\n" % n for n in names))

    def remove_skip(self, name: str) -> None:
        """Drop ``name`` from the skip list if present (idempotent)."""
        names = self.skip_list()
        if name in names:
            names.remove(name)
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.skip_path.write_text("".join("%s\n" % n for n in names))

    # -- logging --------------------------------------------------------------

    def append_log(self, step: str, text: str) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        with (self.log_dir / (step + ".log")).open("a", encoding="utf-8",
                                                   errors="replace") as fh:
            fh.write(text)

    def run_cmd(self, step: str, argv,
                to_file: Optional[Path] = None,
                split_stderr: bool = False) -> int:
        """Run ``argv`` appending stdout+stderr to ``logs/steps/<step>.log``.

        ``to_file`` additionally stores the captured *stdout* (used for data
        files such as ``hardware/dmidecode.txt``).  Tools that print
        diagnostics on stderr — measurement replayers, JSON emitters —
        would taint a structured data file with their notices, so with
        ``split_stderr=True`` the streams are captured separately: the file
        gets stdout only and stderr still lands in the step log.  Either
        way the log records both streams.  Commands run with
        ``NO_COLOR=1`` (:func:`run_env`) so they emit plain ASCII.
        Returns the exit code.
        """
        self.log_dir.mkdir(parents=True, exist_ok=True)
        with (self.log_dir / (step + ".log")).open("a", encoding="utf-8",
                                                   errors="replace") as fh:
            fh.write("$ " + " ".join(str(a) for a in argv) + "\n")
            try:
                proc = subprocess.run(argv, stdout=subprocess.PIPE,
                                      stderr=(subprocess.PIPE if split_stderr
                                              else subprocess.STDOUT),
                                      text=True, errors="replace",
                                      env=run_env())
            except FileNotFoundError as exc:
                fh.write("command not found: %s\n" % exc)
                return 127
            fh.write(proc.stdout)
            if split_stderr:
                fh.write(proc.stderr or "")
            fh.write("\n")
            if to_file is not None:
                to_file.parent.mkdir(parents=True, exist_ok=True)
                to_file.write_text(proc.stdout)
            return proc.returncode

    # -- ui -------------------------------------------------------------------

    def note(self, msg: str) -> None:
        """Terminal status lines go to stderr; stdout stays clean.

        Every line is also appended, timestamped, to ``logs/fwaudit.log`` —
        an append-only trace of exactly what the operator saw.  Before the
        host directory exists (e.g. before ``collect-dmi`` runs) the lines
        are buffered and flushed to the log once it does.
        """
        print(msg, file=sys.stderr)
        if self.host_dir is None:
            self._note_buf.append(msg)
            return
        self._flush_notes()
        self._append_fwaudit_log(msg)

    def _append_fwaudit_log(self, msg: str) -> None:
        path = self.logs_dir / "fwaudit.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", errors="replace") as fh:
            fh.write("%s %s\n" % (_timestamp(), msg))

    def _flush_notes(self) -> None:
        for msg in self._note_buf:
            self._append_fwaudit_log(msg)
        self._note_buf.clear()
