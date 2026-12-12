"""fwaudit - multi-boot firmware audit (replaces dump_system/dump_bios)."""

from __future__ import annotations

from pathlib import Path


def _load_version() -> str:
    """Resolve the fwaudit version from its single source: ``mkosi.version``.

    Bumping the version means editing only ``<repo>/mkosi.version``:

    - a source checkout reads it straight from the repository root (two
      levels above this module, as ``scripts/fw_audit/__init__.py``);
    - ``mkosi.build.chroot`` stamps ``fw_audit/VERSION`` with the same file
      before ``pip install``, so installed copies carry it too;
    - ``pyproject.toml`` derives the distribution metadata from
      ``__version__`` (``[tool.setuptools.dynamic] version = {attr = …}``).

    Fallbacks for a bare ``pip install`` outside mkosi: the distribution
    metadata, then a dev default.
    """
    here = Path(__file__).resolve().parent
    for path in (here / "VERSION", here.parents[1] / "mkosi.version"):
        try:
            text = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if text:
            return text
    try:
        from importlib.metadata import PackageNotFoundError, version
        return version("chipsec-check-scripts")
    except (PackageNotFoundError, ImportError):
        return "0.0.0"


__version__ = _load_version()
