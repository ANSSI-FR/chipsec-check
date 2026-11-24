"""Evaluation: compare parsed options against a policy and classify."""

from __future__ import annotations

from typing import List, Optional, Sequence

from uefi_policy.model import Option, Result, Status
from uefi_policy.policy import Policy, PolicyEntry, ReviewOption


def _option_values(option: Option) -> List[str]:
    """The value universe: enumerable values *plus* the current value.

    The current value is always part of the universe, even when it is not
    among the enumerable values, so an uncovered current value is treated as
    unknown rather than slipping through.
    """
    values = list(option.possible_values or [])
    if option.current_value is not None and option.current_value not in values:
        values.append(option.current_value)
    return values


def _unknown_values(option: Option, entry: Optional[PolicyEntry]) -> List[str]:
    """Values of this option not covered by accept/reject.

    The value universe from ``_option_values`` already includes the current
    value, so an uncovered current value counts as unknown.
    """
    values = _dedup(_option_values(option))
    if entry is None:
        return values
    known = set(entry.accept) | set(entry.reject)
    return _dedup([v for v in values if v not in known])


def _dedup(values: Sequence[str]) -> List[str]:
    """Deduplicate preserving first-seen order (dicts are ordered since 3.7)."""
    return list(dict.fromkeys(values))


def evaluate_option(option: Option, policy: Policy) -> Result:
    result = Result(option=option)
    # An unreadable attribute (e.g. /sys permission denied) must surface
    # regardless of the evaluation branches below.
    if option.denied:
        result.statuses.append(Status.DENIED)
    if not option.is_policy_checkable:
        # Pure metadata row (no type): not a real option, skip it.
        result.statuses.append(Status.IGNORED)
        return result

    entry = policy.get(option.path)
    if entry is None:
        result.statuses.append(Status.UNKNOWN_OPTION)
        return result

    if entry.wildcard:
        result.statuses.append(Status.OK)
        return result

    current = option.current_value

    if current is None:
        # A typed option with no current value in the dump. It is covered by
        # the policy but there is nothing to compare: flag for review rather
        # than silently ignoring it.
        result.statuses.append(Status.UNKNOWN_VALUE)
        return result

    if current in set(entry.reject):
        result.statuses.append(Status.VIOLATION)
    elif current in set(entry.accept):
        result.statuses.append(Status.OK)
    elif not set(entry.accept):
        # Current value is not covered by accept/reject, and nothing at all is
        # accepted: pragmatically a violation (fail-closed). The completeness
        # check below still adds UNKNOWN_VALUE for the uncovered current.

        result.statuses.append(Status.VIOLATION)

    # Completeness: any value (the current one included) not covered by the
    # policy still needs review.
    if _unknown_values(option, entry):
        result.statuses.append(Status.UNKNOWN_VALUE)

    return result


def evaluate(options: Sequence[Option], policy: Policy) -> List[Result]:
    return [evaluate_option(o, policy) for o in options]


def gather_review(results: Sequence[Result], policy: Policy) -> List[ReviewOption]:
    """Collect review state for options needing manual review.

    Returns one ``ReviewOption`` per option to review (mimicking a policy entry):
    - ``accept``/``reject`` carry the option's current policy state (if any).
    - ``current`` is the observed current value from the dump.
    - ``unknown`` lists the values not covered by accept/reject (to move into
      ``accept``/``reject`` when reviewed).

    Only options flagged UNKNOWN_OPTION or UNKNOWN_VALUE (with nothing decided)
    that still need review are returned.
    """
    options: List[ReviewOption] = []
    for r in results:
        needs_review = (Status.UNKNOWN_OPTION in r.statuses
                        or Status.UNKNOWN_VALUE in r.statuses)
        if not needs_review or Status.IGNORED in r.statuses:
            continue
        entry = policy.get(r.option.path)
        accept = list(entry.accept) if entry else []
        reject = list(entry.reject) if entry else []
        unknown = _unknown_values(r.option, entry)
        options.append(
            ReviewOption(
                path=r.option.path,
                accept=accept,
                reject=reject,
                current=r.option.current_value,
                unknown=_dedup(unknown),
            )
        )
    return options
