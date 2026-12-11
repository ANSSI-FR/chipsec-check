"""Step registry and runner.

A step is a plain function ``func(state) -> int`` returning 0 on success,
registered via ``@register``.  The runner takes care of:

- only running the pending step (see ``pending_step``); re-running a completed
  step requires ``--force``,
- never running **manual** steps in the default chain: ``manual=True`` steps
  (e.g. the custom-keys pivot) only run when invoked explicitly with
  ``fwaudit run <step>``,
- never running **skipped** steps either: the dynamic counterpart to manual,
  `fwaudit skip <step>` puts a step on the `state/skip` list, where it is
  bypassed until an explicit ``fwaudit run <step>`` (which lifts the skip),
- appending a ``=== <timestamp> … ===`` header/footer to ``logs/steps/<step>.log``,
- marking the step done and advancing ``state/current`` on success,
- stopping with a distinct message after a ``reboot_after`` step so the
  operator reboots before resuming with ``fwaudit next``.

Add a new step by dropping a module into ``fw_audit/steps/`` that imports
``register`` and decorates its function.  Order follows registration order,
with ``first=True`` steps (e.g. ``collect-dmi``) always in front.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from .state import AuditError, State, _timestamp

STEPS: Dict[str, "Step"] = {}


@dataclass
class Step:
    name: str
    func: Callable[[State], int]
    description: str = ""
    first: bool = False
    #: opt-in step: never part of the default pending chain; the operator
    #: runs it explicitly ("fwaudit run <step>") and it needs no --force.
    manual: bool = False
    reboot_after: bool = False  # stop after this step; reboot before continuing


def register(*, description: str = "", first: bool = False,
             manual: bool = False, reboot_after: bool = False) -> Callable:
    """Register a step function; the step name is the dashed function name."""

    def deco(func: Callable[[State], int]) -> Callable[[State], int]:
        name = func.__name__.replace("_", "-")
        if name in STEPS:
            raise ValueError("duplicate step %r" % name)
        STEPS[name] = Step(name=name, func=func, description=description,
                           first=first, manual=manual,
                           reboot_after=reboot_after)
        return func

    return deco


def ordered_steps() -> List[Step]:
    """All steps: ``first`` ones first, then registration order."""
    return sorted(STEPS.values(), key=lambda s: not s.first)


def step_names() -> List[str]:
    return [s.name for s in ordered_steps()]


def pending_step(state: State) -> Optional[str]:
    """Name of the step that should run next, or ``None`` when done.

    Manual and skipped steps are never returned: they sit outside the default
    chain (the operator runs them explicitly, and skipped steps additionally
    stay on ``state/skip`` until explicitly run).  A completed step is never
    returned either.
    """
    if not state.manifest_exists():
        steps = ordered_steps()
        return steps[0].name if steps else None
    cur = state.current()
    if cur == "done":
        return None
    if cur and not state.is_done(cur):
        # the resume point is authoritative — even for manual and completed
        # steps (a failed manual step stays current for 'next' to retry) —
        # except when it is a skipped step, which is bypassed like any other.
        if STEPS.get(cur) is None or not state.is_skipped(cur):
            return cur
    for step in ordered_steps():
        if not step.manual and not state.is_skipped(step.name) \
                and not state.is_done(step.name):
            return step.name
    return None


def _advance(state: State) -> None:
    remaining = [s.name for s in ordered_steps()
                 if not s.manual and not state.is_skipped(s.name)
                 and not state.is_done(s.name)]
    state.set_current(remaining[0] if remaining else "done")


def _point_current(state: State, name: str) -> None:
    """Make ``name`` the resume point (also used after a failed step).

    No-op before the host directory exists (collect-dmi failing at the very
    start cannot record progress anywhere).
    """
    if state.host_dir is not None:
        state.set_current(name)


def run_step(state: State, name: str, force: bool = False) -> int:
    """Run one step, with precondition checks and logging.  Returns its exit code."""
    step = STEPS.get(name)
    if step is None:
        raise AuditError(
            "unknown step %r; known steps: %s" % (name, ", ".join(step_names()))
        )
    was_skipped = state.is_skipped(name)
    if was_skipped:
        # an explicit run lifts the skip: the operator asked for this step,
        # so it joins the normal chain again (a plain 'run'/'next' never
        # reaches it — pending_step bypasses skipped steps)
        state.remove_skip(name)
        state.note("[fwaudit] %s: un-skipped (explicit run)" % name)
    if state.is_done(name) and not force:
        raise AuditError("step %r already completed; use --force to re-run" % name)
    if not force and not step.manual and not was_skipped:
        pending = pending_step(state)
        if pending != name:
            hint = "the audit is complete" if pending is None \
                else "the pending step is %r" % pending
            raise AuditError("cannot run %r: %s (use --force to override)"
                             % (name, hint))

    ts = _timestamp()
    state.note("[fwaudit] %s: %s" % (name, step.description or "running"))

    def log(text: str) -> None:
        # The init step (collect-dmi) creates the host tree and writes its own
        # header; before that there is nowhere to append a log file.
        if state.host_dir is not None:
            state.append_log(name, text)

    log("=== %s run %s ===\n" % (ts, name))
    try:
        rc = step.func(state)
    except Exception as exc:  # keep the state machine runnable on step bugs
        rc = 1
        log("=== %s exception: %s: %s\n"
            % (_timestamp(), type(exc).__name__, exc))
        state.note("[fwaudit] %s: FAILED: %r" % (name, exc))
        _point_current(state, name)
        return rc

    log("=== %s exit %d ===\n" % (_timestamp(), rc))
    if rc == 0:
        state.mark_done(name)
        _advance(state)
        state.note("[fwaudit] %s: OK" % name)
        if step.reboot_after:
            state.note("[fwaudit] ** reboot required before the next step **")
            state.note("[fwaudit]    run 'fwaudit next' after rebooting")
    else:
        # leave the failed step as the resume point so 'next' retries it
        _point_current(state, name)
        state.note("[fwaudit] %s: FAILED (rc=%d); fix and re-run 'fwaudit "
                   "next', or skip with 'fwaudit skip'" % (name, rc))
    return rc


def run_pending(state: State,
                on_reboot: Optional[Callable[[str], None]] = None) -> int:
    """Run pending steps until completion, a reboot point, or an error.

    After a ``reboot_after`` step completes, ``on_reboot`` (if given) is
    called with the step name — e.g. to schedule an automatic reboot —
    *after* the step was marked done and its log written.
    """
    while True:
        name = pending_step(state)
        if name is None:
            state.note("[fwaudit] audit complete")
            return 0
        rc = run_step(state, name, force=False)
        if rc != 0:
            return rc
        if STEPS[name].reboot_after:
            if on_reboot is not None:
                on_reboot(name)
            return 0
