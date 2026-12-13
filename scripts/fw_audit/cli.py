"""fwaudit - multi-boot firmware audit.

  fwaudit init              initialize the audit (collect machine identity)
  fwaudit status            show audit progress on this machine
  fwaudit next              run the next pending step
  fwaudit run [STEP]        run STEP; without an argument, run all pending
                            steps until a reboot point or an error is reached
  fwaudit skip [STEP]       add STEP (default: the pending step) to the skip
                            list; skipped steps are bypassed by the chain
                            until an explicit 'fwaudit run <STEP>' lifts it
  fwaudit report [DIR]      analyze an audit directory (default: this
                            machine's audit under root) and write
                            fwaudit-results.md at its root (+ .html when
                            pandoc is available)

  fwaudit next|run --auto-reboot[=SECONDS]
                            schedule the reboot itself after a reboot-requiring
                            step, so the operator does not have to type it
                            ('systemctl reboot --when=+Ns'); default grace 10 s,
                            '--auto-reboot=15' = 15 s; cancel pending with
                            'systemctl reboot --when=cancel'

Output goes under ``$FWAUDIT_ROOT`` (default ``/srv``); ``--root`` overrides
it.  Per-step output is appended to ``logs/steps/<step>.log`` and collected
files land under the host directory (``hardware/``, ``bios/``, …).

The report analyzes the UEFI configuration against the fwsetup policy named
by the fwaudit policy file: ``--policy`` (``$FWAUDIT_POLICY``), default the
bundled ``policy/fwaudit.json`` (next to the package; ``/etc/fwaudit`` in
the image overrides it).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Optional

from . import __version__, sections, steps  # noqa: F401  (importing steps/sections registers them)
from .dmi import DmiError
from .registry import (STEPS, _advance, ordered_steps, pending_step,
                       run_pending, run_step, step_names)
from .report import Report, write_report
from .state import (FWAUDIT_ROOT, DEFAULT_ROOT, AuditError, NotInitialized, State,
                    resolve_root)
from .policy import DEFAULT_POLICY, INSTALLED_POLICY, POLICY_ENV, resolve_policy

PROG = "fwaudit"

#: Default grace period (seconds) before the --auto-reboot fires
#: (--auto-reboot without a value).
DEFAULT_AUTO_REBOOT_WHEN = 10


def _maybe_auto_reboot(args, state: State, name: str) -> None:
    """After a successful reboot_after step, schedule the reboot (--auto-reboot).

    ``--auto-reboot`` alone means the default grace
    (``DEFAULT_AUTO_REBOOT_WHEN``); ``--auto-reboot=SECONDS`` overrides it.
    Called only once the step was marked done and its logs written, so the
    reboot never races the audit bookkeeping.  ``systemctl reboot --when``
    schedules asynchronously and is cancelable with ``systemctl reboot
    --when=cancel`` (the copy-pastable escape shown to the operator).
    """
    seconds = getattr(args, "auto_reboot", None)
    if seconds is None:
        return
    step = STEPS.get(name)
    if step is None or not step.reboot_after:
        return
    proc = subprocess.run(
        ["systemctl", "reboot", "--when=+%ds" % seconds],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace")
    out = proc.stdout.strip()
    if proc.returncode == 0:
        state.append_log(name, "# auto-reboot: systemctl reboot "
                         "--when=+%ds (%s)\n" % (seconds, out))
        if out:
            state.note("[fwaudit] %s" % out)
        state.note("[fwaudit] rebooting automatically in %d second%s, cancel "
                   "with: systemctl reboot --when=cancel"
                   % (seconds, "s" if seconds != 1 else ""))
    else:
        state.note("[fwaudit] error: could not schedule the reboot (rc=%d): %s"
                   % (proc.returncode, out))
        state.note("[fwaudit]    reboot manually with 'systemctl reboot'")


def _seconds(value: str) -> int:
    n = int(value)
    if n < 0:
        raise argparse.ArgumentTypeError(
            "--auto-reboot must be a non-negative integer of seconds")
    return n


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
    rc = run_step(state, name, force=False)
    if rc == 0:
        _maybe_auto_reboot(args, state, name)
    state.touch()       # 'updated' = last run activity, not the init time
    return rc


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
        rc = run_step(state, target, force=args.force)
        if rc == 0:
            _maybe_auto_reboot(args, state, target)
        state.touch()   # 'updated' = last run activity, not the init time
        return rc

    def on_reboot(name: str) -> None:
        _maybe_auto_reboot(args, state, name)

    rc = run_pending(state,
                     on_reboot=(on_reboot if args.auto_reboot is not None
                                else None))
    state.touch()       # 'updated' = last run activity, not the init time
    return rc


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


def cmd_report(args, state: State) -> int:
    """Analyze an audit directory and write ``fwaudit-results.md`` at its root.

    With no DIR, the current machine's audit (under the output root) is
    analyzed.  One-shot: every report section runs once, and the markdown
    document is regenerated (atomically) — there is no incremental state.
    When pandoc is on PATH and the ``fwaudit-report.yaml`` default-settings
    file resolves, the document is also rendered to ``fwaudit-results.html``
    (best effort; a machine without pandoc does not even warn).
    """
    if args.path:
        host = Path(args.path).expanduser().resolve()
    else:
        host = state.root / state.get_dmi().vendor_dir / state.get_dmi().model_dir
    if not host.is_dir() or not (host / "state" / "manifest.json").is_file():
        if args.path:
            raise AuditError(
                "%s: not an initialized fwaudit audit (no "
                "state/manifest.json)." % host)
        raise AuditError(
            "no audit for this machine at %s; run 'fwaudit init' first, "
            "or pass a directory to 'fwaudit report'." % host)
    # reflect the analyzed tree in state.note so the run lands in its
    # own logs/fwaudit.log (the report touches nothing else)
    state.host_dir = host
    write_report(Report(host, policy=resolve_policy(args.policy)), state.note)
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

    # --auto-reboot for the run-like commands (next and run): bare flag =
    # default grace (10 s), --auto-reboot=SECONDS overrides.  No flag, no
    # auto-reboot.
    reboot_anywhere = argparse.ArgumentParser(add_help=False)
    reboot_anywhere.add_argument(
        "--auto-reboot", nargs="?", const=DEFAULT_AUTO_REBOOT_WHEN,
        type=_seconds, metavar="SECONDS",
        help="after a reboot-requiring step, schedule the reboot itself "
             "(systemctl reboot --when=+Ns); bare --auto-reboot waits %d s, "
             "--auto-reboot=15 waits 15 s; cancel with 'systemctl reboot "
             "--when=cancel'" % DEFAULT_AUTO_REBOOT_WHEN)

    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", parents=[root_anywhere],
                          help="initialize the audit (collect machine identity)")
    init.add_argument("--force", action="store_true",
                      help="re-initialize even if already initialized")
    init.set_defaults(func=cmd_init)

    sub.add_parser("status", parents=[root_anywhere],
                   help="show audit progress").set_defaults(func=cmd_status)

    sub.add_parser("next", parents=[root_anywhere, reboot_anywhere],
                   help="run the next pending step").set_defaults(func=cmd_next)

    run = sub.add_parser("run", parents=[root_anywhere, reboot_anywhere],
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

    report = sub.add_parser("report", parents=[root_anywhere],
                            help="write fwaudit-results.md (and .html via "
                                 "pandoc when available) for an audit directory")
    report.add_argument("path", nargs="?", default=None,
                        metavar="DIR",
                        help="audit directory to analyze (default: this "
                             "machine's audit under the output root)")
    report.add_argument("--policy", metavar="FILE", default=None,
                        help="fwaudit policy file (default: $%s, the "
                             "bundled %s, or the image's %s)"
                             % (POLICY_ENV, DEFAULT_POLICY, INSTALLED_POLICY))
    report.set_defaults(func=cmd_report)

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
