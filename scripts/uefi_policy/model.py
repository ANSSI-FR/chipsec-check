"""Core data structures for the UEFI policy analyzer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Status(str, Enum):
    """Evaluation status for an option."""

    OK = "OK"
    VIOLATION = "VIOLATION"
    UNKNOWN_OPTION = "UNKNOWN_OPTION"
    UNKNOWN_VALUE = "UNKNOWN_VALUE"
    DENIED = "DENIED"  # could not read the value (e.g. /sys permission denied)
    IGNORED = "IGNORED"


# Canonical status priority: lowest index = highest priority. Both
# Result.primary_status and the report Summary iterate this list, so a new
# status is a single-edit change here.
STATUS_PRECEDENCE = [
    Status.VIOLATION,
    Status.DENIED,
    Status.UNKNOWN_OPTION,
    Status.UNKNOWN_VALUE,
    Status.IGNORED,
    Status.OK,
]


@dataclass
class Option:
    """A single UEFI configuration option after parsing a source dump.

    Attributes:
        path: Normalized identity key used for policy lookup, e.g.
            ``hp-bioscfg/Secure Boot`` (the Linux ``/attributes/`` class segment
            has already been stripped).
        name: Human-friendly display name (from ``display_name`` if available,
            else the leaf segment of the raw path).
        type: Optional firmware attribute type (``enumeration``, ``integer``,
            ``ordered-list``, ``string``...). May be ``None`` for metadata rows.
        possible_values: Optional list of values/options the option can take
            (from ``possible_values`` or ``elements``).
        current_value: The current value, if any.
        metadata: All other keys captured from the dump, kept verbatim (e.g.
            ``min_length``, ``upper_bound``, ``display_name``). Values are text
            when the source decoded, or raw ``bytes`` when an incidental file
            could not be decoded as UTF-8 (e.g. binary content).
        raw_path: The full unprefixed path as read (e.g.
            ``hp-bioscfg/attributes/Secure Boot``) for mapping back to sysfs.
        denied: Names of attribute files that could not be read for this option
            (e.g. a permission error on ``/sys``), so the failure surfaces as
            ``Status.DENIED`` instead of the value silently being absent.
    """

    path: str
    name: str
    type: Optional[str] = None
    possible_values: Optional[List[str]] = None
    current_value: Optional[str] = None
    metadata: dict[str, str | bytes] = field(default_factory=dict)
    raw_path: Optional[str] = None
    denied: List[str] = field(default_factory=list)

    @property
    def is_policy_checkable(self) -> bool:
        """Whether this is a real option (has a type) rather than a pure
        metadata row. A typed option is handled even if it has no current value
        in the dump; only type-less rows are ignored."""
        return self.type is not None


@dataclass
class Result:
    """Evaluation result for a single option."""

    option: Option
    statuses: List[Status] = field(default_factory=list)

    @property
    def primary_status(self) -> Status:
        """The most severe status present, per ``STATUS_PRECEDENCE``."""
        return next((s for s in STATUS_PRECEDENCE if s in self.statuses), Status.OK)
