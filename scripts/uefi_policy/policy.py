"""Load, validate, save and merge the policy DB and review DB."""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, field
from typing import Dict, List, Optional

POLICY_VERSION = 1
REVIEW_VERSION = 1


class PolicyError(Exception):
    """Raised for malformed policy or review data."""


@dataclass
class PolicyEntry:
    """Policy for a single option."""

    accept: List[str] = field(default_factory=list)
    reject: List[str] = field(default_factory=list)
    wildcard: bool = False

    @classmethod
    def from_dict(cls, path: str, d: dict) -> "PolicyEntry":
        """Build a PolicyEntry from its raw JSON dict, validating invariants."""
        if not isinstance(d, dict):
            raise PolicyError(f"policy entry for '{path}' is not a JSON object")
        accept = d.get("accept", [])
        reject = d.get("reject", [])
        wildcard = d.get("wildcard", False)
        if not isinstance(accept, list) or not isinstance(reject, list):
            raise PolicyError(f"policy entry for '{path}': accept/reject must be lists")
        if not all(isinstance(v, str) for v in accept) or not all(isinstance(v, str) for v in reject):
            raise PolicyError(f"policy entry for '{path}': accept/reject must contain only strings")
        overlap = set(accept) & set(reject)
        if overlap:
            raise PolicyError(
                f"policy entry for '{path}': value(s) {sorted(overlap)} appear in both "
                "accept and reject"
            )
        return cls(accept=accept, reject=reject, wildcard=bool(wildcard))

    def to_dict(self) -> dict:
        d: dict = {}
        if self.wildcard:
            d["wildcard"] = True
        if self.accept:
            d["accept"] = list(self.accept)
        if self.reject:
            d["reject"] = list(self.reject)
        return d


@dataclass
class Policy:
    """In-memory policy database keyed by normalized option path."""

    entries: Dict[str, PolicyEntry] = field(default_factory=dict)

    def get(self, path: str) -> PolicyEntry:
        return self.entries.get(path)

    def has(self, path: str) -> bool:
        return path in self.entries

    def to_dict(self) -> dict:
        return {p: e.to_dict() for p, e in sorted(self.entries.items())}


def _load_json(path: str) -> object:
    """Read and parse a JSON file, wrapping failures into a PolicyError.

    Catches empty files, invalid JSON, decode errors and I/O errors so callers
    get a clear, actionable message instead of a raw exception.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from exc
    text = text.strip()
    if not text:
        raise PolicyError(f"{path}: file is empty")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{path}: invalid JSON ({exc})") from exc


def load_policy(path: str) -> Policy:
    if not os.path.exists(path):
        raise PolicyError(f"policy file not found: {path}")
    data = _load_json(path)
    entries_section = data.get("policy") if isinstance(data, dict) else None
    if not isinstance(entries_section, dict):
        raise PolicyError(f"{path}: missing 'policy' object")
    policy = Policy()
    for option_path, entry in entries_section.items():
        policy.entries[option_path] = PolicyEntry.from_dict(option_path, entry)
    return policy


def _expand_policy_sources(sources: List[str]) -> List[str]:
    """Expand policy specifications into an ordered list of JSON file paths.

    Each item may be:
      - a single file path,
      - a comma-separated list of file paths,
      - a directory (all ``*.json`` files inside it, non-recursive, sorted).
    """
    files: List[str] = []
    for spec in sources:
        for part in (p.strip() for p in spec.split(",")):
            if not part:
                continue
            if os.path.isdir(part):
                names = sorted(f for f in os.listdir(part) if f.endswith(".json"))
                files.extend(os.path.join(part, name) for name in names)
            else:
                files.append(part)
    return files


def load_policies(sources: List[str]) -> Policy:
    """Load and merge policy entries from several sources into one Policy.

    A source may be a single file, a comma-separated list, or a directory. A
    given key must appear in at most one source file; a collision is a hard
    error (fail-closed) listing the key and both origin files.
    """
    policy = Policy()
    origin: dict = {}
    for path in _expand_policy_sources(sources):
        loaded = load_policy(path)
        for option_path, entry_obj in loaded.entries.items():
            if option_path in policy.entries:
                raise PolicyError(
                    f"conflicting policy key '{option_path}' in '{path}' "
                    f"(already defined in '{origin[option_path]}')"
                )
            policy.entries[option_path] = entry_obj
            origin[option_path] = path
    return policy


def save_policy(policy: Policy, path: str, backup: bool = False) -> None:
    if backup and os.path.exists(path):
        shutil.copy2(path, path + ".bak")
    data = {"version": POLICY_VERSION, "policy": policy.to_dict()}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


@dataclass
class ReviewOption:
    """Review state for a single option, mirroring a policy entry.

    Mirrors the policy shape (accept/reject/wildcard) so a reviewer edits the
    review file just like the policy: move values between ``accept`` and
    ``reject`` (and can set ``wildcard: true``). ``current`` is the option's
    current value from the dump; ``unknown`` lists values not yet decided.
    Only options needing review are present.
    """

    path: str
    accept: List[str] = field(default_factory=list)
    reject: List[str] = field(default_factory=list)
    wildcard: bool = False
    current: Optional[str] = None
    unknown: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, path: str, d: dict) -> "ReviewOption":
        """Build a ReviewOption from its raw JSON dict, validating invariants."""
        if not isinstance(d, dict):
            raise PolicyError(f"review entry for '{path}' is not a JSON object")
        accept = _str_list(d.get("accept", []))
        reject = _str_list(d.get("reject", []))
        unknown = _str_list(d.get("unknown", []))
        wildcard = bool(d.get("wildcard", False))
        current = d.get("current")
        if current is not None and not isinstance(current, str):
            raise PolicyError(f"review entry for '{path}': 'current' must be a string")
        return cls(path=path, accept=accept, reject=reject, wildcard=wildcard,
                   current=current, unknown=unknown)

    def to_dict(self) -> dict:
        d: dict = {}
        # Always include accept/reject (even empty) so a reviewer can see both
        # targets and cut/paste values between them.
        d["accept"] = list(self.accept)
        d["reject"] = list(self.reject)
        if self.wildcard:
            d["wildcard"] = True
        if self.current is not None:
            d["current"] = self.current
        if self.unknown:
            d["unknown"] = list(self.unknown)
        return d


def _str_list(items) -> List[str]:
    """Validate a JSON value is a list of strings; returns it."""
    if not isinstance(items, list) or not all(isinstance(v, str) for v in items):
        raise PolicyError(f"expected a list of strings, got {items!r}")
    return list(items)


def load_review(path: str) -> List[ReviewOption]:
    if not os.path.exists(path):
        raise PolicyError(f"review file not found: {path}")
    data = _load_json(path)
    options = data.get("review") if isinstance(data, dict) else None
    if not isinstance(options, dict):
        raise PolicyError(f"{path}: missing 'review' object")
    return [ReviewOption.from_dict(p, d) for p, d in sorted(options.items())]


def review_progress(path: str) -> Optional[str]:
    """Return the review file's ``progress`` marker (the last option visited).

    ``None`` when the file has no such key. Used by ``policy review`` to resume
    where the user left off.
    """
    if not os.path.exists(path):
        return None
    data = _load_json(path)
    if not isinstance(data, dict):
        return None
    value = data.get("progress")
    return value if isinstance(value, str) else None


def _format_review(data: dict) -> str:
    """Serialize the review DB to JSON, expanding empty arrays.

    An empty ``accept``/``reject`` array is written with ``[`` and ``]`` on
    their own lines so a reviewer can cut/paste values between them without
    editing a ``[]`` token:
    ``"reject": [``, then ``],`` on the next line.
    """
    blob = json.dumps(data, indent=2, ensure_ascii=False)
    lines = blob.splitlines()
    out: List[str] = []
    for line in lines:
        stripped = line.rstrip()
        if stripped.endswith(": [],"):
            indent = line[: len(line) - len(line.lstrip())]
            opener = stripped[: -len(" [],")] + " ["
            out.append(opener)
            out.append(indent + "],")
        else:
            out.append(line)
    return "\n".join(out)


def save_review(options: List[ReviewOption], path: str, progress: Optional[str] = None) -> None:
    if progress is None:
        data: dict = {
            "version": REVIEW_VERSION,
            "review": {o.path: o.to_dict() for o in options},
        }
    else:
        data = {
            "version": REVIEW_VERSION,
            "progress": progress,
            "review": {o.path: o.to_dict() for o in options},
        }
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_format_review(data))
        fh.write("\n")


def _dedup(items: List[str]) -> List[str]:
    """Deduplicate preserving first-seen order (dicts are ordered since 3.7)."""
    return list(dict.fromkeys(items))


def apply_review(policy: Policy, options: List[ReviewOption], wildcard_all: bool = False) -> tuple:
    """Apply reviewed options to the policy.

    Returns (applied, skipped): how many options were applied versus skipped
    (left fully undecided — empty accept/reject and no wildcard).

    An option may carry both ``accept`` and ``reject`` values (map each
    enumerated value to accept or reject); the reviewed lists replace any prior
    policy entry for the option (no combining).
    """
    applied = 0
    skipped = 0
    for option in options:
        decided = bool(option.accept or option.reject or option.wildcard)
        if not decided and not wildcard_all:
            skipped += 1
            continue
        entry_obj = policy.entries.setdefault(option.path, PolicyEntry())
        if (wildcard_all and not decided) or option.wildcard:
            entry_obj.accept = []
            entry_obj.reject = []
            entry_obj.wildcard = True
            applied += 1
            continue
        overlap = set(option.accept) & set(option.reject)
        if overlap:
            raise PolicyError(
                f"review entry for '{option.path}': value(s) {sorted(overlap)} "
                "appear in both accept and reject"
            )
        entry_obj.accept = _dedup(option.accept)
        entry_obj.reject = _dedup(option.reject)
        entry_obj.wildcard = False
        applied += 1
    return applied, skipped
