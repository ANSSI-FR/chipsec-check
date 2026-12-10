"""fwaudit - multi-boot firmware audit.

  fwaudit init              initialize the audit (collect machine identity)
  fwaudit status            show audit progress on this machine
  fwaudit next              run the next pending step
  fwaudit run [STEP]        run STEP; without an argument, run all pending
                            steps until a reboot point or an error is reached
  fwaudit skip [STEP]       add STEP (default: the pending step) to the skip
                            list; skipped steps are bypassed by the chain
                            until an explicit 'fwaudit run <STEP>' lifts it

Output goes under ``$FWAUDIT_ROOT`` (default ``/srv``); ``--root`` overrides
it.  Per-step output is appended to ``logs/steps/<step>.log`` and collected
files land under the host directory (``hardware/``, ``bios/``, …).
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional

from . import __version__, steps  # noqa: F401  (importing steps registers them)
from .dmi import DmiError
from .registry import (STEPS, _advance, ordered_steps, pending_step,
                       run_pending, run_step, step_names)
from .state import (FWAUDIT_ROOT, DEFAULT_ROOT, AuditError, NotInitialized, State,
                    resolve_root)

PROG = "fwaudit"


# -- commands -----------------------------------------------------------------

def cmd_init(args, state: State) -> int:
    step = ordered_steps()[0]
    state.set_host(state.get_dmi())  # resolve the host dir to check existing state
    if state.manifest_exists() and not args.force:
        state.note("error: audit already initialized at %s; use --force to "
                   "re-run %s" % (state.host_dir, step.name))
        return 1
    return run_step(state, step.name, force=args.force)


def cmd_status(args, state: State) -> int:
    try:
        state.require_initialized()
    except NotInitialized:
        state.note("not initialized: run 'fwaudit init'")
        return 0
    dmi = state.get_dmi()
    state.note("host:    %s / %s  (bios %s)"
               % (dmi.vendor_dir, dmi.model_dir, dmi.bios_version))
    state.note("root:    %s" % state.root)
    state.note("state:   initialized (manifest updated %s)"
               % state.load_manifest().get("updated", "?"))
    done = [s.name for s in ordered_steps() if state.is_done(s.name)]
    pending = pending_step(state)
    if done:
        state.note("done:    %s" % ", ".join(done))
    if pending:
        state.note("current: %s  --  %s"
                   % (pending, _description(pending)))
    else:
        state.note("current: done")
    remaining = [s.name for s in ordered_steps()
                 if not s.manual and not state.is_skipped(s.name)
                 and not state.is_done(s.name) and s.name != pending]
    if remaining:
        state.note("remaining: %s" % ", ".join(remaining))
    manual = [s.name for s in ordered_steps()
              if s.manual and not state.is_done(s.name)]
    if manual:
        state.note("manual:  %s (opt-in; run them with 'fwaudit run')"
                   % ", ".join(manual))
    skipped = [s.name for s in ordered_steps()
               if state.is_skipped(s.name) and not state.is_done(s.name)]
    if skipped:
        state.note("skipped: %s (bypass the chain; 'fwaudit run' lifts the "
                   "skip)" % ", ".join(skipped))
    return 0


def cmd_next(args, state: State) -> int:
    state.require_initialized()
    name = pending_step(state)
    if name is None:
        state.note("[fwaudit] audit complete")
        return 0
    return run_step(state, name, force=False)


def cmd_run(args, state: State) -> int:
    first = ordered_steps()[0].name
    target = args.step
    if target is None or target == first:
        # init/collect-dmi is reachable before initialization; anything else
        # requires an initialized audit.  Ignore "not initialized" here and let
        # the runner start with the first step.
        try:
            state.require_initialized()
        except NotInitialized:
            pass
    else:
        state.require_initialized()
    if target:
        return run_step(state, target, force=args.force)
    return run_pending(state)


def cmd_skip(args, state: State) -> int:
    """Put a step on the skip list: the chain bypasses it (like a manual
    step) until an explicit ``fwaudit run <step>`` lifts the skip."""
    state.require_initialized()
    name = args.step
    if name is None:
        name = pending_step(state)
        if name is None:
            state.note("[fwaudit] audit complete: nothing pending to skip")
            return 0
        state.note("[fwaudit] skipping the pending step %r" % name)
    if name not in STEPS:
        raise AuditError("unknown step %r; known steps: %s"
                         % (name, ", ".join(step_names())))
    if state.is_done(name):
        raise AuditError("step %r already completed; nothing to skip" % name)
    if state.is_skipped(name):
        state.note("[fwaudit] %s: already skipped" % name)
        return 0
    state.add_skip(name)
    # keep the resume point honest: move it past the now-skipped step
    _advance(state)
    state.note("[fwaudit] %s: SKIPPED — not run by 'run'/'next'; run it "
               "explicitly ('fwaudit run %s') to lift the skip"
               % (name, name))
    return 0


def _description(name: str) -> str:
    return STEPS[name].description


# -- argparse -----------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=PROG, description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version="%s %s" % (PROG, __version__))
    parser.add_argument("--root", metavar="DIR", default=None,
                        help="output root (default: $%s or %s)" % (FWAUDIT_ROOT, DEFAULT_ROOT))

    # Accepted after the subcommand too (e.g. "fwaudit run --root X").
    root_anywhere = argparse.ArgumentParser(add_help=False)
    root_anywhere.add_argument("--root", metavar="DIR", dest="root",
                               default=argparse.SUPPRESS,
                               help=argparse.SUPPRESS)

    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", parents=[root_anywhere],
                          help="initialize the audit (collect machine identity)")
    init.add_argument("--force", action="store_true",
                      help="re-initialize even if already initialized")
    init.set_defaults(func=cmd_init)

    sub.add_parser("status", parents=[root_anywhere],
                   help="show audit progress").set_defaults(func=cmd_status)

    sub.add_parser("next", parents=[root_anywhere],
                   help="run the next pending step").set_defaults(func=cmd_next)

    run = sub.add_parser("run", parents=[root_anywhere],
                         help="run a step, or all pending steps until a reboot/error")
    run.add_argument("step", nargs="?", default=None,
                     metavar="STEP", help="step to run (default: all pending)")
    run.add_argument("--force", action="store_true",
                     help="allow running a step out of order or re-running a done one")
    run.set_defaults(func=cmd_run)

    skip = sub.add_parser("skip", parents=[root_anywhere],
                          help="skip a step (default: the pending step)")
    skip.add_argument("step", nargs="?", default=None,
                      metavar="STEP",
                      help="step to skip (default: the pending step)")
    skip.set_defaults(func=cmd_skip)

    return parser


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)
    state = State(resolve_root(args.root))
    try:
        return args.func(args, state)
    except (AuditError, DmiError) as exc:
        # errors go through note() so they appear in logs/fwaudit.log as well
        state.note("%s: error: %s" % (PROG, exc))
        return 1
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
