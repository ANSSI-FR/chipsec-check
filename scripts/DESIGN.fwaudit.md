# fwaudit — Multi-boot Firmware Audit: Design and Decisions

`fwaudit` replaces the `mkosi.extra/usr/local/bin/dump_system` and `dump_bios`
shell scripts with a modular Python tool that runs a sequence of *steps*,
some of which require a reboot, records progress and collected files under a
configurable root directory, and reports analysis/errors per step.

This document records the current scaffolding decisions.  It is the place to
record design notes as steps get added.

## 1. What exists today (scaffolding)

- Nineteen steps run in order in the default chain: `init` (scaffolding:
  identity, tree, manifest), `collect-system-logs-before` (system state at
  audit start), `collect-dmi` (the raw dmidecode dumps), `collect-hardware`
  (OS-visible hardware reference: lshw/lspci/lsusb/lscpu), `collect-fwupd`
  (fwupd devices / HSI / bios-settings), `collect-factory-keys` (the
  Secure Boot key databases: the mokutil listings and the raw
  `dbx`/`db`/`KEK`/`PK` payloads as `bios/factory_keys/<key>.esl` so the
  restore step can write them back), `collect-hp-attributes` (the
  HP BIOS-settings report, when it names this host), `collect-efivars`
  (raw mirror of the runtime EFI variables), `collect-tpm` (the TPM
  measurement chain: IMA runtime logs, `evmctl` replay, systemd's
  `tpm2-measure.log` + `systemd-pcrlock` PCR view, `identify-tpm2`
  identity), `collect-chipsec`
  (CHIPSEC platform security tests), `dump-firmware` (raw SPI flash
  image, Intel vs AMD path), `analyze-firmware` (FwHunt scans of the
  images), `collect-fwts` (manual: Firmware Test Suite results), then the
  custom-keys pivot — `prepare-custom-keys-switch` and
  `finish-custom-keys-switch` (reboot points: queue the MOK erasure,
  install systemd-boot), `check-secure-boot` (Secure Boot enforcing, not
  in Setup Mode — the enrollment proof; on failure it prints the
  enroll-and-reboot sequence and stops), `check-no-shim` (verify the
  shim-free boot; `bootctl status` recorded against the now-verified
  pivot), `collect-custom-keys` (archive the newly enrolled keys) — then
  `check-dbx-max-size` (dbx update
  benchmark: dbx-fill apply/verify/restore for 3–127 KiB, signed with the
  pivot-enrolled `/efi/mkosi.{key,crt}`), `restore-shim` (put the shim
  back — after the benchmark, which signs with the custom KEK — and before
  the keys are replaced, so the machine always has a bootable path), then
  `restore-factory-keys` (sign and
  write `dbx`/`db`/`KEK`/`PK` bottom-up back to the `collect-factory-keys`
  payloads, returning the machine to its pre-audit keys), and
  `collect-system-logs-after`
  (system state at audit end, incl. every boot of the audit).  The
  **manual** opt-in steps are `rollback-custom-keys-switch` — the undo,
  runnable only between prepare and its reboot (see "The custom-keys
  switch") — and `collect-fwts`, the slow Firmware Test Suite run just
  before the pivot, under the factory keys (as in dump_system).
- CLI: `fwaudit init | status | next | run [STEP] | skip [STEP] | report [DIR]` (see "The fwaudit report" below).
- Output root configurable via `--root` (flag) or `$FWAUDIT_ROOT` (env),
  defaulting to `/srv`.
- Machine identity sampled from the kernel DMI tree (`/sys/class/dmi/id`);
  host directory derived from it.
- State machine: `state/current` (next step or `done`), `state/done/<step>`
  markers, append-only per-step output under `logs/steps/`.
- Collected data: `hardware/` holds the dmidecode dumps and the
  lshw/lspci/lsusb/lscpu reference, `bios/` the fwupd dumps
  (`fwupd-devices.*`, `fwupd-hsi.*`, `firmware-attributes.*`), the Secure
  Boot key databases under `factory_keys/` (mokutil listings **and** the
  raw `pk/kek/db/dbx.esl` payloads of `collect-factory-keys`), the HP
  BIOS-settings report
  (`HpSetup.txt`, when it names this host), a raw mirror of the runtime
  EFI variables under `efivars/`, the TPM
  measurement chain (`ima_eventlog.{bin,txt}` + `recompute_ima.txt`,
  `tpm2-measure.log`, `systemd-pcrlock.{txt,json}`,
  `tpm2-unified-cel-log.json`, `tpm-identity.{txt,json}`), the CHIPSEC results
  (`chipsec.txt`/`.json`), the raw firmware images (`spibios_*.bin`,
  `dump-firmware`) and their FwHunt analysis under `fwhunt/`
  (`analyze-firmware`), the collected fwts results
  (`bios/fwts.txt.log`, optional manual `collect-fwts`), and `logs/` the
  `dmesg-before/after.txt` + `journal-before/after.txt` snapshots, the
  `journal-audit.txt` window, and per-tool version snapshots under
  `logs/versions/`.

## 2. Host directory (matches dump_system/dump_bios)

```
<root>/<vendor>/<model>/        # e.g. /srv/LENOVO/20UGS45F00_ThinkPad_X13_Gen_1
  hardware/
  bios/
  logs/
  state/
```

- `vendor`  = `system-manufacturer`, whitespace folded to `_`.
- `model`   = `<system-product-name>_<system-version>` **system version**, not
  the bios version (dump_system/dump_bios already did `<productname>_<systemversion>`;
  e.g. product `20UGS45F00` + system version `ThinkPad X13 Gen 1`, while the
  bios version `R1CET85W(1.54)` only appears in the manifest / logs).
- `hardware/`, `bios/`, `logs/` are the pre-existing convention;
  `state/` is new and holds fwaudit housekeeping.  Everything outside
  `state/` is *by-products of the audit*; everything inside is *machine*.
  Other tools reading `srv/` should ignore `state/`.

Sanitization (`fw_audit/dmi.py::slug`): runs of whitespace and of
`/`/`\` are collapsed to a single `_`, mirrors `tr " " _` in the dump scripts.
A trailing-underscore-free result keeps the historical names identical
(e.g. `ThinkPad_X13_Gen_1`), so a dump-script tree and an fwaudit tree can
share the same `srv/` namespace without collision.

## 3. State

- `state/manifest.json` — snapshot of the machine identity: the `dmi` dict of
  the five identity strings (manufacturer, product, system-version,
  bios-version, system-uuid) plus `cpu` = `{vendor_id, vendor}` from the first
  `/proc/cpuinfo` processor block (`GenuineIntel`→`Intel`, `AuthenticAMD`→
  `AMD`; other ids kept verbatim with `vendor` null) for the future chipsec
  steps; root, host path, `created`/`updated` timestamps, fwaudit version.
  Written by `init`, refreshed on `--force` re-runs (keeping `created`).
  `updated` is re-stamped by *every* `fwaudit run`/`next` that executes a
  step (`State.touch`), so it tracks the last audit activity rather than the
  init time — which is what the report's init section displays.
- `state/current` — name of the *next* step to run; `done` when the audit is
  finished.  Missing = audit not started yet.
- `state/done/<step>` — completion markers (timestamps).  `current` is the
  operator-facing pointer; `done/` makes `status` accurate and gives rerun
  guards.
- `state/skip` — steps the operator bypassed (`fwaudit skip`), one name per
  line.  `init --force` clears `current`, `done/` and `skip` so the chain
  restarts from scratch, while `logs/` and the collected data files under
  `hardware/`/`bios/` are kept.
- `logs/steps/<step>.log` — append-only per-step output.  Each run appends a
  `=== <timestamp> run|exit N ===` header/footer around the step's logged
  output.
- `logs/fwaudit.log` — append-only trace of *everything printed to the
  terminal* (`State.note`): the per-step status lines, status/error output,
  live from `init` on.  Lines are timestamped; lines emitted before the host
  tree exists (e.g. the `init` banner) are buffered and flushed into the log
  once the tree is created.  Terminal output is deliberately minimal ("silent"
  logging choice): one status line per step on stderr, full output in the
  step log, the trace mirrored into `logs/fwaudit.log`.

### Identity guard

`fwaudit status|next|run` re-read the DMI identity and re-derive the host
directory, then compare the full `dmi` snapshot against the manifest.  A
mismatch aborts with "machine identity changed".  `init --force` can
repurpose an existing tree (but refuses if the manifest records a *different*
machine, to avoid silently mixing two audits in one directory).

The identity comes from `/sys/class/dmi/id/*` (the kernel's decode of the
SMBIOS tables): `sys_vendor`, `product_name`, `product_version` (= DMI type-1
"Version", **not** `product_family`), `bios_version`, `product_uuid`.  It is
never read via dmidecode; only the `collect-dmi` *dumps* use dmidecode.
`product_uuid` is root-only (mode 0400 on many systems), so fwaudit still
needs root even though the other fields are world-readable.

`system-uuid` is what makes this check meaningful: the host path only encodes
vendor/product/system-version, so two physical units of the same model share
a directory — the manifest tells them apart via their firmware UUID.  There
is deliberately **no fallback** (neither an alternate field nor dmidecode):
if the sysfs tree is absent or a required field is missing, `read_dmi()`
fails and the audit does not start.  The UUID is normalized to lowercase
(firmware case is unreliable).  `bios-version` also differs without changing
the path, but on short-lived audits it is taken as constant.

## 4. Steps

A step is a function `func(state) -> int` (0 = success) registered through
`@register(description=…, first=False, manual=False, reboot_after=False)`:

```python
# fw_audit/steps/new_step.py
from ..registry import register

@register(description="one-line summary shown by status/next")
def new_step(state: State) -> int:
    rc = state.run_cmd("new-step", ["tool", "--flag"], ...)
    ...
    return rc
```

Adding a step = adding one module to `fw_audit/steps/` and importing it in
`fw_audit/steps/__init__.py` (step modules use `from ..registry import
register`; `fw_audit.steps` carries no re-exports).  The runner provides:

- **Ordering**: registry insertion order, `first=True` steps (currently only
  `init`) always first.
- **Strictness**: only the *pending* step (`state/current`, or the first
  step if uninitialized) can run; re-running a completed step or skipping
  ahead needs `--force`.  Rationale: an audit must be reproducible and
  deterministic; guessed order only sneaks in after the checklist.
- **Advance**: on success, mark `done/<step>` and set `state/current` to the
  next not-done step (or `done`).  On failure, leave the step pending and
  point `state/current` at it so `next` retries the same step.
- **Manual steps**: `manual=True` steps (the custom-keys switch rollback,
  and the slow pre-pivot `collect-fwts`) are never
  part of the default chain — `pending_step`/`_advance` skip them, so a
  plain `fwaudit run` completes without ever touching them.  The operator
  runs them explicitly (`fwaudit run <step>`, no `--force` needed);
  `status` lists the not-yet-completed ones under `manual:`.
- **Skipped steps**: the *dynamic* counterpart to manual — `fwaudit skip`
  puts a step on the `state/skip` list, where `pending_step`/`_advance`
  bypass it exactly like a manual step, and `status` lists it under
  `skipped:`.  An explicit `fwaudit run <step>` lifts the skip (removes it
  from the list) and runs the step — so a temporarily-skipped step is
  re-included without fiddling with the file.  Skipping a completed or
  unknown step is refused; `fwaudit skip` with no argument marks the
  pending step (and re-points `state/current` past it).
- **Reboot points**: a step with `reboot_after=True` still completes, but
  `run`/`next` stop afterwards and print a "reboot required" message; the
  next invocation resumes at `state/current`.  No automatic reboot
  detection; explicit operator action.
- **Logging**: same append-only log per step; the runner writes the ``=== run
  / exit ===`` delimiters for every step (the CLI resolves the host directory
  before the runner runs, including for the init step).

### The init steps

`init` (the only `first=True` step) is the scaffolding step, a well-defined
standalone function that future steps pattern-match on: it reads the DMI
identity from `/sys/class/dmi/id`, computes the host path, ensures the tree
and writes the manifest (with the partition: dumps happen later, so a failed
dump cannot leave an "initialized" trail).  It is the only path to resolve
the host directory — that is why `status`/`next`/`run` re-read the DMI
identity instead of searching the tree.

`collect-dmi` is the first *collection* step: it stores the raw dmidecode
data (`dmidecode --dump-bin` and the full text dump) under
`hardware/dmidecode.{bin,txt}`.  Splitting "where am I and what tree to use"
from "collect the firmware's view of itself" keeps scaffolding out of the
collection steps and lets each be re-run independently.

### The system-logs steps (multi-boot)

The audit brackets the whole collection with two system-state snapshots that
mirror the historical `dmesg > logs/dmesg.txt` / `journalctl -b 0 >
logs/journal.txt` calls of dump_system:

```
logs/dmesg-before.txt, logs/journal-before.txt    (collect-system-logs-before)
logs/dmesg-after.txt,  logs/journal-after.txt     (collect-system-logs-after)
```

- `collect-system-logs-before` runs right after `init`: it dumps `dmesg`
  and the *current* boot's journal (`journalctl -b 0`), i.e. the machine as
  it was before the audit poked at the firmware, and records the audit start
  in `state/system-logs.json`.
- `collect-system-logs-after` is the *last* step: it takes the same
  current-boot snapshots at the end, then dumps `journalctl --list-boots`
  (boot index) and the whole audit window — `journalctl --since=<start>`,
  the timestamp `-before` recorded — into `logs/journal-audit.txt`.

**Reboots**: an audit may span an unknown number of reboots between two
steps, and the runner model has a fixed, ordered step list — wrapping every
reboot-prone step with a before/after log pair would make the checklist
depend on collected data.  Instead the journal is the source of truth:
journald keeps every boot (persistent storage, the default for disk
installs), and the `--since=<before>` window in `-after` captures them all in
one file.  With a volatile journal the before/after current-boot snapshots
still bracket the audit even though the intermediate boots are lost.
The `-after` step tolerates a missing marker (e.g. run alone with `--force`):
it then skips the audit-window file and still collects the current-boot
snapshots and boot index.

### The hardware step

`collect-hardware` re-creates the "hardware reference" block of dump_system:
`lshw`, `lsusb`, `lspci`, `lspci -vvvnn`, `lscpu` (all into `hardware/`),
plus a machine-readable variant where the tool exposes one (`lshw -json`,
`lscpu -J`, `lspci -vmm`, `lsusb -tv`).  These are *reference* dumps, not
test inputs — analysis tools read them, nothing executes them.

- `lspci.txt` keeps dump_system's filename but now holds only the short
  listing: the huge `-vvvnn` register dump goes to its own
  `lspci-verbose.txt` instead of being appended into the short list.
- dumps that coincide with other steps stay there: dmidecode lives in
  `collect-dmi`, `dmesg`/`journalctl` in the system-logs steps.  The
  IOMMU and TPM dumps of dump_system are deliberately **not** collected
  here: they belong to dedicated, separate steps (an IOMMU *audit* step
  driven by `fwupdmgr security` or log parsing, and a TPM step), not to
  the hardware reference.
- Standalone hardware steps keep the firmware dumps (`collect-dmi`) and the
  OS-visible enumeration (`collect-hardware`) independently re-runnable, and
  keep "what the firmware thinks" separate from "what the OS sees".
- Missing binaries hard-fail the step (rc 127) on purpose: a silent skip
  would hide an incomplete reference.  A missing tool is a packaging bug to
  fix in the mkosi image, not something to paper over at audit time.

### The fwupd step

`collect-fwupd` dumps fwupd's view of the firmware into `bios/`: the three
subcommands dump_system ran, each with its `--json` machine-readable
variant:

```
bios/fwupd-devices.txt,      bios/fwupd-devices.json      (get-devices)
bios/fwupd-hsi.txt,          bios/fwupd-hsi.json          (security)
bios/firmware-attributes.txt, bios/firmware-attributes.json (get-bios-settings)
```

Only assigned textual names differ from dump_system (`fwupd.txt`→
`fwupd-devices.txt`, `hsi.txt`→`fwupd-hsi.txt`); the sysfs side of the
firmware attributes (`/sys/class/firmware-attributes`) is deliberately left
out — it overlaps with the fwsetup tool and belongs to a dedicated step.

### The secure-boot keys step

`collect-factory-keys` dumps the Secure Boot key databases into
`bios/factory_keys/`: one `mokutil -l --<key>` listing per database, plus
the `mokutil -l -a --short` summary that names each certificate:

```
bios/factory_keys/{pk,kek,db,dbx,mok,mokx}.txt   (mokutil -l --<key>)
bios/factory_keys/summary.txt                    (mokutil -l -a --short)
```

It replaces dump_system's `efi-readvar` loop: `efi-readvar` was missing
from the historical image (the debug logs show `command not found` for
every key) and only lists variables the kernel happens to expose, missing
the shim MokList store entirely.  `mokutil` reads the UEFI variables
(PK/KEK/db/dbx) *and* the EFI MOK store (MOK/MOKX) in one tool, so the
picture is complete even on Mok-booted machines.

The per-database dump lives in `fw_audit/steps/_secure_boot_keys.py`
(`collect_keys(state, step, dest_dir)`), not in the step module, so a
later step can re-run the identical collection *after* enrolling custom
keys and save to `bios/custom_keys/` — the factory-vs-custom comparison
then reduces to diffing the two directories.

### The custom-keys switch

Pivoting the machine from the shim's MOK-based Secure Boot keys to custom
UEFI keys is part of the **default audit**: the two reboot-point steps
(`reboot_after=True`) interrupt a plain `fwaudit run`, nothing collects
data, and both mutate the boot configuration.  The undo —
`rollback-custom-keys-switch` — is a manual step (`manual=True`): it is
only meaningful between prepare and its reboot.  (`collect-fwts`, the
slow Firmware Test Suite, is the other manual step; it runs before the
pivot, under the factory keys.)

`prepare-custom-keys-switch` queues the shim's MOK erasure
(`mokutil --reset --root-pw` — the password MokManager asks for is root's,
so there is no interactive prompt for the audit to answer), then arms the
**next boot** — `bootctl reboot-to-firmware true` (the firmware setup
request MokManager needs) plus `bootctl set-timeout-oneshot 1` (one-second
boot menu) — and prints the operator-facing sequence: `systemctl reboot`,
accept the MOK erasure proposed by the shim (MokManager, password `root`),
and boot back **without** enrolling any key.

`rollback-custom-keys-switch` (manual, no reboot) cancels that pending
erasure *before* its reboot: as long as the machine has not rebooted, the
pending state exists only as the `MokAuth-605dab50-…` efivar mokutil
wrote.  The step no-ops when the variable is absent ("no pending reset"),
otherwise runs `mokutil --revoke-import` and re-checks the variable has
disappeared — so an armed (but not yet rebooted) switch is safely
disarmed, and the same check doubles as "not armed" confirmation.

`finish-custom-keys-switch` runs after that reboot and refuses to touch
anything until the machine is proven to be where the prepare step left it:

- the firmware is in **Setup Mode** — the global `SetupMode` EFI variable
  (read from efivarfs, same `$FWAUDIT_EFIVARS` override as
  `collect-efivars`) must be set; and
- the MOK store is down to the shim's built-in certificate — `mokutil -l
  --short` must list nothing but `fedoraca` (the listing is archived as
  `bios/mok-short.txt`).

Only then does it install systemd-boot where the shim was:
`EFI/BOOT/BOOTX64.EFI` is copied to `BOOTX64.EFI.back` **first** (that
`.back` is the only remaining copy of the shim, so an existing `.back`
aborts the step and offers a `mv` into the audit tree rather than ever
overwrite it) and `EFI/systemd/systemd-bootx64.efi` takes its place.  The
step then arms the **next boot** — `bootctl set-timeout-oneshot 1`
(one-second menu) and `bootctl set-oneshot secure-boot-keys-auto` (the
auto-enrollment entry forced for that single boot, which performs the
key enrollment) — and prints the reboot: a *normal* boot
(`systemctl reboot`, not `--firmware-setup`).  Four further steps close
the loop after that
enrollment reboot:

- **check-secure-boot** verifies the firmware is actually enforcing
  (reads the global `SecureBoot`/`SetupMode` run-time variables): the
  enrollment at systemd-boot's menu either happened or did not.  Still in
  Setup Mode, the step fails and prints the enroll-and-reboot sequence
  (`systemctl reboot` → enroll at the menu → `fwaudit next`); Secure Boot
  reported off outside Setup Mode fails with the firmware-setup
  instructions.  It writes **no** artifact — the values land in the step
  log — so the next check runs only against a demonstrably ready pivot.
- **check-no-shim** fails unless `mokutil -l` is empty — only the shim
  populates the MOK store, so any listed certificate means the shim booted
  again (stale `BOOTX64.EFI`, ESP fallback, …) — and always records the
  boot manager's own account of the boot (`bootctl status` →
  `bios/bootctl.txt`).  It runs *after* `check-secure-boot`, so that
  record documents a fully verified pivot, not a half-armed one.
- **collect-custom-keys** re-runs the factory key dump into
  `bios/custom_keys/`, so the factory-vs-custom comparison is a mechanical
  diff of the two directories (MOK/MOKX are now empty — no shim).
- **restore-shim** moves `BOOTX64.EFI.back` back over `BOOTX64.EFI`
  (failing when there is no backup), so the machine ends the audit booting
  with the original shim again.

### The dbx update benchmark step

`check-dbx-max-size` finds the largest dbx (Secure Boot revocation list)
update this firmware accepts.  It cycles dbx-fill `apply <N>` → `verify` →
`restore` for N in (3, 7, 15, 31, 63, 127) KiB of dummy SHA-256 entries,
recording one line per N in `bios/dbx-fill.txt` (`<N> <success|fail apply|
fail verify>`).

- dbx-fill's `apply` exits non-zero only when the dbx *write* itself
  failed — missing/invalid KEK, a `sign-efi-sig-list` failure, an efivarfs
  write error — not when the dummies do not match (its own verification
  print is informational).  Whether the firmware kept the appended entries
  is the explicit `verify`'s job (exit 0/1), which decides `fail verify`.
- **apply/verify failures are recorded, not fatal**: the file exists to
  find the largest accepted N.  Every iteration — whichever way the
  apply/verify went — ends in a `restore`.
- **a failed `restore` is a step failure** (the step returns the restore's
  exit code): the dbx is left in a state that cannot be trusted and the
  loop cannot continue.  The result file stops at the last clean N, and
  the step log shows where it stopped.
- A one-second settle follows every `restore` before the next `apply`
  cycle: two authenticated writes landing on the same efivarfs timestamp
  tick carry identical timestamps and the second is rejected as a
  replay.  (Tests bypass the wait with `$FWAUDIT_DBX_SETTLE=0`.)
- The writes are signed with the audit's KEK pair `/efi/mkosi.key`/`.crt`
  (exported as `$KEY`/`$CRT` for the subprocesses; `$FWAUDIT_DBX_KEY`/
  `$FWAUDIT_DBX_CRT` override) — the custom keys the pivot enrolled, which
  is why the step runs *after* the pivot (before `restore-shim`; the shim
  is unrelated to signing but is put back after, together with the factory
  keys).  In
  firmware Setup Mode writes are unsigned and no keys are consulted.

### The HP attributes step

`collect-hp-attributes` archives HP's BIOS-settings report
(`/efi/HpSetup.txt`, on the ESP) verbatim as `bios/HpSetup.txt` — but
only when the file exists **and** its `Product Name` entry equals the
machine's DMI product name:

- a missing file (most non-HP machines, or an ESP unmounted at `/efi`)
  is a silent no-op, not an error;
- a report listing a *different* product — or with no usable
  `Product Name` entry — **fails the step**.  The error message shows
  the DMI product name, the parsed product name (or "no Product Name
  entry found") and the two remediation paths with copy-pastable
  commands: `rm /efi/HpSetup.txt` when the file is a leftover from a
  previous audit (it was generated on another machine), or
  `mv /efi/HpSetup.txt <bios>/HpSetup.txt` when the report is relevant
  but merely lacks the entry (the operator archives it manually).
  The step stays pending until resolved, so the audit cannot silently
  carry a foreign report.

The firmware writes the file UTF-16-encoded with a byte order mark
(CRLF or bare LF line endings), with the tab-indented value on the line
after `Product Name` — or the line after a blank "second line";
BOM-less UTF-16 and plain UTF-8 also occur.  `_decode` tolerates all of
these, then the `Product Name` lookup is delegated to `uefi_policy`'s
`HPSetupTxtParser` — the single reference for HpSetup.txt syntax (the
fwsetup tool operates on the same format), so the guard cannot drift
from what the policy analyzer later reads.  `$FWAUDIT_HPSETUP` overrides
the path (tests).

### The efivars step

`collect-efivars` mirrors the runtime UEFI variables (`efivarfs`,
`/sys/firmware/efi/efivars`) verbatim into `bios/efivars/`, keeping the
`<Name>-<GUID>` file names and each file's raw layout (4-byte
little-endian EFI variable attributes followed by the payload).  It is
the forensics mirror; interpreting variables belongs to dedicated steps
(the secure-boot halves go through `mokutil` in
`collect-factory-keys`, etc.).

**It must not use `cp`.**  efivarfs files are not seekable (`lseek`
returns `ESPIPE` — "Illegal seek"), and GNU `cp` insists on lseek()ing
the source to size the copy, then writes an *empty* file for every
variable where that fails (PK, KEK, db, dbx, MokListRT, …).  This is
not a `chattr` matter; the historical dump_system `cp -r` line silently
damaged the corpus (e.g. an archived ODICE EliteBook has 21/289 efivar
files at 0 bytes, `PK` included).  The step streams each file with
Python's `shutil.copyfile` (the same pattern as the TPM event log
copy), which never lseeks and reproduces the bytes exactly.

A missing efivarfs — not UEFI-booted, or the filesystem not mounted —
fails the step (`AuditError`), like a missing TPM event log: an audit
that runs on UEFI firmware should not silently collect nothing.
Unreadable entries (root-only variables, when not running as root) also
fail the step with a count, rather than silently producing an
incomplete mirror.  `$FWAUDIT_EFIVARS` overrides the path (tests).

### The TPM step

`collect-tpm` archives the attestation-relevant TPM evidence under `bios/`,
replacing the old firmware boot event-log dump (`/sys/kernel/security/tpm0`
+ `tpm2_eventlog`/`tpm2_pcrread`/`tpm2_getcap`) with the IMA and systemd
views of the measurement chain:

```
bios/ima_eventlog.bin        IMA runtime log (verbatim copy, root-only)
bios/ima_eventlog.txt        IMA ascii runtime log (verbatim copy)
bios/tpm2-measure.log        systemd's per-boot measurements (verbatim copy)
bios/recompute_ima.txt       evmctl ima_measurement  (replays the IMA log)
bios/systemd-pcrlock.txt     systemd-pcrlock log --full
bios/systemd-pcrlock.json    systemd-pcrlock log --full --json=pretty
bios/tpm2-unified-cel-log.json  systemd-pcrlock cel --json=pretty (TPM2 CEL)
bios/tpm-identity.txt        systemd-analyze identify-tpm2
bios/tpm-identity.json       systemd-analyze identify-tpm2 --json=pretty
```

The `.json` captures keep stdout only: the tools print diagnostics on
stderr — `systemd-pcrlock`'s unmatched-record lines, for instance — which
would corrupt a structured file.  collect-tpm runs the JSON-producing
commands with `State.run_cmd`'s `split_stderr`, so those lines land in
`logs/steps/collect-tpm.log` and never taint the JSON; the `.txt`
transcripts keep both streams, as before (evmctl's replay verdict is
itself stderr).

The three *source* copies are required: a missing IMA or systemd log means
no such measurement took place, which is itself a system finding, so the
step fails on it (as the old TPM event log check did; `$FWAUDIT_IMA_EVENTLOG`,
`$FWAUDIT_IMA_ASCII` and `$FWAUDIT_TPM2_MEASURE_LOG` override the paths for
tests).

**The PCR recompute moved into the step.**  The old `recompute-pcr` step
(which diffed `tpm2_eventlog`'s boot-log PCR replay against `tpm2_pcrread`)
is gone; the replay comparisons now come from the tools themselves:
`evmctl ima_measurement` aggregates the IMA log into the PCRs, and
`systemd-pcrlock log --full` replays the TPM2 boot event log into the
current PCR state.  Both follow the old recompute rule — **a mismatch or
non-zero exit is data, not a step failure**: the step records the exit code
in `logs/steps/collect-tpm.log` and carries on (the whole point of
collecting the evidence is that extended-outside-the-log PCRs legitimately
differ).  The only hard failure there is a missing **collection** binary
`evmctl`/`systemd-pcrlock` (exit 127), which is a mkosi image packaging bug.

**TPM identity.**  `systemd-analyze identify-tpm2` (systemd ≥ 256) records
the family, revision, manufacturer and firmware version in both text and
JSON.  The old `tpm2-info.txt` — the `tpm2_getcap`-derived identity with the
discrete-vs-firmware *nature* heuristic from the TCG CAP_VID — is
deliberately **not** collected any more: it was redundant with the
`Manufacturer`/`Vendor TPM Type` fields this command reports and with
`bios/fwupd-devices.json`, and the nature heuristic was never authoritative.
The probes are best-effort: a systemd without the subcommand (or without
`systemd-analyze` at all) records the failure in the step log and the step
still succeeds — when `systemd-analyze` runs, its output (including an
unsupported-verb error message) is exactly what lands in `tpm-identity.*`.

The historical `tpm2.txt` (`tpm2_getcap` properties/commands) stays
uncollected, as before.  A TPM-less machine fails this step by design (the
measurement sources are absent), signalling a hardware finding rather than
silently producing nothing.

### The chipsec step

`collect-chipsec` runs the CHIPSEC platform security assessment
(`chipsec_main`, installed in the image) once, as root and letting
chipsec load its own kernel module (exactly as dump_system did),
capturing the console transcript into `bios/chipsec.txt` and the
structured per-module results into `bios/chipsec.json` (`-j`); the
CHIPSEC version snapshot goes to `logs/versions/chipsec_main.txt`
(`-h`, since chipsec has no `--version`).

The only difference from dump_system is the artifact set: the historical
`chipsec_v…` markdown report is replaced by the `.json` results + `.txt`
transcript (the transcript name follows the other collected files), and
parsing/reporting is the analysis milestone's job (see §7).

**chipsec's exit code is result data, not a step failure.**  The code is
a bitfield (bit 3 FAIL, bit 4 ERROR, bit 5 EXCEPTION…), and chipsec
routinely exits non-zero — on AMD and on not-yet-supported recent Intel
platforms, "Platform is not supported" plus a flood of
NotApplicable/Error is the *norm*, not an audit failure.  The collection
succeeded whenever the artifacts exist, so the step returns 0 and
records chipsec's code in the step log; only a missing `chipsec_main`
binary fails the step (rc 127 = packaging bug).  Producing an analysis
warning from these results (unsupported platform, meaningful FAILs) is a
later step.

### The firmware dump step

`dump-firmware` transposes the `dump_bios` SPI-flash dumps into `bios/`.
The CPU family — recorded at `init` in the manifest's `cpu.vendor` (from
`read_cpu_vendor()`, see `fw_audit/cpu.py`) — selects the path, because
Intel and AMD expose their flash differently:

```
Intel:  chipsec_util -v spi dump bios/spibios_chipsec_v<ver>.bin
AMD:    chipsec_util mem read 0xFF000000   0xFFFFFF   bios/spibios_16MB_v<ver>.bin
        chipsec_util mem read 0xFD00000000 0x3FFFFFF  bios/spibios_64MB_v<ver>.bin
```

Commands, addresses and sizes are kept verbatim from dump_bios; the file
names follow it too (mem2/mem3 renamed to their window sizes).  The two
AMD `mem read` regions are the physical-memory windows where AMD maps
the SPI flash (top of the 4 GB space, and the 40-bit MMIO hole).
dump_bios's `dump-mtd-ifd.py` (the `/dev/mtd0` ``BIOS`` device is never
exposed on AMD — broken in practice) and its useless 1 MB low-memory
read (mem1) are deliberately dropped.  `chipsec_util -h` is probed into
`logs/versions/`.  Everything runs as root with chipsec loading its own
kernel module, exactly as in dump_bios.

The images are *binary* dumps: the tools write the files themselves, so
the commands never use `to_file` (which would overwrite the image with
the tool's text output).  A dump exiting non-zero — or returning 0
without producing a non-empty file — **fails the step** (a missed
collection artifact), unlike chipsec_main's bitfield which is result
data.  An unknown CPU vendor fails with a message rather than guessing a
path.  The dump list is a pure function
(`fw_audit/steps/dump_firmware.py::firmware_dumps(vendor, version, dest)`)
so the transposition is pinned by unit tests.

### The firmware analysis step

`analyze-firmware` is where dump_bios's fwhunt loop *moved* (a separate
commit so a dump can be taken without re-running the scans): it runs
`fwhunt_scan_analyzer.py scan-firmware -d <rules> <image>` over every
non-empty `bios/spibios_*.bin`, writing one report per image under
`bios/fwhunt/` (the historical dump_bios concatenated all scans into a
single `bios/fwhunt.txt`; per-image reports keep independent dumps
separable — `cat bios/fwhunt/*.txt` recovers the combined view).  Empty
dumps (a failed `mem read`) are skipped with a note.

The rules directory defaults to `/usr/local/lib/fwhunt/rules` (where the
audit image installs `third-party/fwhunt`), overridable via
`$FWAUDIT_FWHUNT_RULES`; a missing directory fails the step (AuditError).
**`scan-firmware`'s exit code is result data, like chipsec_main's**: it
returns 0 when it scanned (threat detected or not) and 1 when it found no
extractable modules or no applicable rules — both legitimate on
unsupported/odd images, and the reason is printed in the report.  The
step fails only when there is nothing to scan (no dumps — run
`dump-firmware` first), when a scan produced no report artifact, or the
binary is missing (rc 127).  `fwhunt_scan_analyzer.py --help` is probed
into `logs/versions/` (click CLI, no `--version`).

## 5. CLI

```
fwaudit --root DIR init|status|next|run [STEP] [--force]
fwaudit next|run [STEP] --auto-reboot[=SECONDS]
```

- `--root` accepted before or after the subcommand (`default=SUPPRESS` on the
  subcommands to avoid the argparse parent-default shadowing bug).
- `init` — run the `init` step (scaffolding); refuses if the audit is already
  initialized on this machine unless `--force`.  `--force` **restarts** the
  audit: `done/`, `current` and `skip` are cleared (every step pending again)
  while `logs/`, the collected data files, and `manifest.json` (refreshed,
  `created` kept) survive — progress bookkeeping is reset, evidence is not.
- `status` — done/current/remaining/manual/skipped step lists, host, root.
- `next` — run the single pending step; reports "audit complete" when done.
- `run` — with `STEP`, run that step (strict/force rules from §4); without
  `STEP`, repeatedly run pending steps until completion, a reboot point, or
  the first error.
- `--auto-reboot[=SECONDS]` (with `next`/`run`) — after a `reboot_after`
  step completes successfully, schedule the reboot itself instead of only
  printing "reboot required": `systemctl reboot --when=+Ns` with a grace
  period of the flag's value — bare `--auto-reboot` = 10 s,
  `--auto-reboot=15` = 15 s; no flag means no auto-reboot.  The scheduling
  runs only *after* the step was marked done and its log written; a failing
  scheduler is noted loudly, not fatal (the audit state is consistent and
  the operator reboots manually).  The scheduled reboot can be cancelled
  with the copy-pastable `systemctl reboot --when=cancel`.

Exit codes: 0 success, 1 error, 2 usage.  Diagnostics on stderr; stdout is
reserved for data output (nothing prints there so far).

## 6. File layout

```
scripts/
  fwaudit           # thin entry point -> fw_audit.cli.main()  (./fwaudit ...)
  fw_audit/
    __init__.py     __version__ (single source: <repo>/mkosi.version)
    cli.py          argparse dispatch
    dmi.py          DmiInfo, read_dmi, slug
    policy.py       fwaudit policy (--policy / $FWAUDIT_POLICY; bundled or /etc/fwaudit/policy default)
    state.py        State, root/dir resolution, manifest, logs, run_cmd
    registry.py     Step, STEPS, register, run_step/run_pending/pending_step
    report.py       Report, SECTIONS, register, one-shot write_report
    versions.py     log_version: per-tool version snapshots (logs/versions/)
    config/         bundled defaults (shipped by pip install; the same files
      fwaudit-report.yaml   a checkout uses, at a known fixed location)
      policy/fwaudit.json   fwaudit policy default (resolution prefers an
      policy/fwsetup/       /etc/fwaudit override when present)
    steps/
      __init__.py   imports step modules in run order (registers them)
      init.py       scaffolding step (identity, tree, manifest)
      collect_system_logs_before.py  audit-start dmesg/journal snapshot
      collect_dmi.py  dmidecode dumps
      collect_hardware.py  OS-visible hardware reference (lshw/lspci/…)
      collect_fwupd.py     fwupd devices / HSI / bios-settings
      collect_factory_keys.py  mokutil listings + raw dbx/db/KEK/PK payloads (factory_keys/*.txt, *.esl)
      collect_hp_attributes.py HP BIOS-settings report (bios/HpSetup.txt)
      collect_efivars.py  raw efivarfs mirror (bios/efivars; streams, no cp)
      collect_tpm.py       TPM measurement chain (IMA logs, systemd-pcrlock, identify-tpm2)
      collect_chipsec.py   CHIPSEC platform tests (bios/chipsec.txt/.json)
      dump_firmware.py     raw SPI flash image (bios/spibios_*.bin; Intel/AMD)
      analyze_firmware.py  FwHunt scans of the images (bios/fwhunt/)
      prepare_custom_keys_switch.py  mokutil --reset + reboot guide
      rollback_custom_keys_switch.py  cancel a pending MOK reset (manual)
      finish_custom_keys_switch.py  verify Setup Mode/MOK, install systemd-boot
      check_secure_boot.py  verify Secure Boot enforcing after the pivot
      check_no_shim.py  verify shim-free boot; record bootctl status
      collect_custom_keys.py  post-switch key dump (custom_keys/)
      restore_shim.py  put the shim back from BOOTX64.EFI.back
      check_dbx_max_size.py  dbx update benchmark (bios/dbx-fill.txt; post-pivot)
      restore_factory_keys.py  sign+write dbx/db/KEK/PK back from factory_keys
      _secure_boot_keys.py  shared key-dump logic (not a step; reused by the
                            custom_keys step)
      _factory_keys.py  shared factory-keys names/paths (collect+restore pair)
      _system_logs.py  shared before/after logic (not a step)
      collect_system_logs_after.py  audit-end snapshot + journal window
    sections/
      __init__.py   imports section modules (registers them)
      init.py       report header "Audited machine": identity (state/manifest.json)
      uefi_configuration.py  fwsetup check vs the fwaudit policy (fwupd bios/firmware-attributes.json, then bios/HpSetup.txt)
      secure_boot.py  enrolled keys + Secure Boot state + dbx capacity vs the policy
      cpu.py  virtualization + IOMMU (HSI check, lspci groups) + CPU mitigations
      hsi.py  recompute the fwupd HSI from fwupd-hsi.json vs hsi_level, sanity-check the text score
      tpm.py  TPM 2.0 identity (bios/tpm-identity.json: discrete 2.0) + PCR logs (recompute_ima.txt, systemd-pcrlock.json)
      firmware_image.py  dumps (bios/spibios_*.bin, sizes + dumped-correctly check) + FwHunt scan results: fail on "triggered" lines
      chipsec.py  CHIPSEC hardening results (bios/chipsec.json or chipsec_v*.md): counts + fail/warn/unsupported
  tests/
    test_fwaudit.py       CLI + state machine (fake dmidecode on PATH)
    test_fwaudit_dmi.py   slug / DmiInfo / read_dmi
  DESIGN.fwaudit.md
```

The package name `fw_audit` differs from the tool name `fwaudit` so the
`./fwaudit` wrapper (and the `fwaudit` console command after `pip install .`)
can coexist with a directory called `fw_audit/` — same pattern as
`fwsetup` → `uefi_policy`.

## 7. The fwaudit report

`fwaudit report [DIR]` analyzes an audit directory — by default the current
machine's, under the output root — and writes `fwaudit-results.md` at the
root of that directory.  The analyzed directory must be an initialized audit
(it has to contain `state/manifest.json`, whose identity the report header
presents); anything else is an error with that explained.

The report is **one-shot**: unlike steps there is no incremental state — no
`state/done/*` markers, no `state/current`, no `--force`.  Every run
regenerates the whole markdown document (atomically via `*.tmp` rename)
from the audit data.  The run is read-only for the audit tree: sections
reach the files through the `Report` view (`host_dir`, `manifest`,
`path(...)`/`read(...)`), and the only writes are the report file itself,
the run's lines in the audit's `logs/fwaudit.log` (via the usual
`state.note`), and — when unknown options exist — the section-generated
review file(s) (`fwsetup-review.json`, or the per-source
`fwsetup-review-fwupdmgr.json`/`fwsetup-review-hpsetup.json` variants)
at the audit root.  When pandoc is on PATH, `write_report` also renders
the markdown to `fwaudit-results.html` via
`pandoc -d fwaudit-report.yaml <report>.md -o <report>.html` (best
effort: the copy bundled inside the package — `fw_audit/config/
fwaudit-report.yaml`, the checkout's file and the pip-shipped file in one
— so it works whatever directory the CLI runs from; an
`/etc/fwaudit/fwaudit-report.yaml` placed there by `mkosi.extra` (or the
operator) wins when present).  A machine without pandoc, or without the config
file, simply skips the HTML render — no warning; a failing pandoc is
noted without failing the report.

A report section is a plain function `func(report) -> (status, body)`,
registered by dropping a module into `fw_audit/sections/` that imports
`register` from `fw_audit.report` — the same pattern as a step module.
Sections return one of `INFO`/`SUCCESS`/`WARN`/`FAIL` and a markdown `body`
(a `str` or a list of lines).  Each section also carries a `title` (default:
the dashed module name) shown wherever the report displays the section — the
summary and the `## …` heading; `init` renders as "Audited machine".  The
summary groups every section by status
at the top of the document, most pressing first (FAIL, WARN, SUCCESS, INFO);
each section name links to `#<section id>`, and every `## …` heading carries
its id as a heading attribute (`## <title> — <status> {#<id>}`, e.g.
`## Secure boot — SUCCESS {#secure-boot}`) so those links work whatever the
title and status.  Every subsection ends with a `#### References {.unnumbered}`
block listing the audit files that subsection assessed — comma-separated
markdown links, relative to the report (`add_references` in
`fw_audit/report.py`; files that do not exist are left out, so a WARN over
missing inputs shows no reference).  Sections additionally link the
`logs/steps/` log of the collection step that produced the assessed data
(per-subsection ``step`` names, e.g. `dump-firmware.log` under `Firmware
image`), so the report can be traced to the tool transcript that recorded
the evidence.
`init` is `first=True`: the report header with the machine identity
(`state/manifest.json`: DMI fields, CPU family, audit created/updated
stamps, fwaudit version).  A broken section — one that raises, or returns
an unknown status — is rendered as a FAIL block with the error text and
never aborts the rest of the report.

**`uefi-configuration`** runs `fwsetup check` on every collected
configuration dump, all under one section heading — the fwupdmgr version
`bios/firmware-attributes.json` (`collect-fwupd`) first, then the HP setup
report `bios/HpSetup.txt` (`collect-hp-attributes`) when present; the
analyzed source and its parser format are named in each block, and
violation/unknown options are sorted alphabetically so the two sources can
be compared — when the second source's violations (respectively unknowns)
are a subset of the first's, its listing collapses to ``*same as above*`` /
``*subset of above*`` — with
the fwsetup policy named by the fwaudit policy file
(`--policy`/`$FWAUDIT_POLICY`; resolution: an
`/etc/fwaudit/policy/fwaudit.json` when present — the override point
`mkosi.extra` (or the operator) can populate — then
the bundled `policy/fwaudit.json` next to the package, the file a checkout
and a pip install both carry, then that same bundled default as a clear
error; its
`fwsetup_policy` value, e.g. `fwsetup/`, resolves relative to that file, so
the bundled layout `fw_audit/config/policy/{fwaudit.json,
fwsetup/default.json}` works from any directory).  Each source block renders a count table, the policy
**violations**, the options the policy does not cover yet (with their
values), and its own copy-pastable `fwsetup policy review`/`update`
workflow (each source has its own review file to merge).
Each violation
names the policy-accepted values worth spelling out, skipping self-evident
enable/disable-style booleans (`Enable`/`Disabled`/`Yes`/`No`/…,
case-insensitive — `fwsetup` drops them from the annotation it emits).
Status: INFO when
every dump fully conforms; WARN when unknown options need review or a
required input (dump, policy, `fwsetup` binary) is missing; FAIL on policy
violations or a failing `fwsetup check`.  `fwsetup check` writes this run's decisions
to a scratch file, which the section lists and then installs as the review
file for each analyzed source — `fwsetup-review.json` for a single source,
or `fwsetup-review-fwupdmgr.json` /
`fwsetup-review-hpsetup.json` when both are analyzed.  An existing review
file is never overwritten: when it already matches this run the copy is
skipped; when it differs (it may hold edits) this run's copy is saved as
`<review>.new` and the report warns about the conflict — the instructions
say to merge the file(s), then delete them and re-run the
report so a fresh one is generated.  `policy update` targets a single
policy FILE, so the command(s) derive it from the spec: a single file, or
the sole `*.json` in a directory, or one command per candidate file — with
a ``# choose one of the following commands …`` comment between the
``policy review`` line and the candidate list when several exist.

**`secure-boot`** shows the key databases the audit booted with (PK, KEK
and db certificates + a bare dbx entry count from
`bios/factory_keys/summary.txt`, never the MOK store or the dbx contents)
and the custom keys enrolled by the pivot (`bios/custom_keys/summary.txt`,
same layout — its leading `Corrupted signature list` line is skipped).
Three checks drive the status, each FAILing when it does not hold: the
fwupd HSI dump (`bios/fwupd-hsi.json`, else the ANSI-coloured `.txt`)
must report `org.fwupd.hsi.Uefi.SecureBoot` = `enabled` — Secure Boot was
enforced by default; `bios/custom_keys/summary.txt` must list an enrolled
PK and `bios/bootctl.txt` (recorded by `check-no-shim` after the pivot)
must read `Secure Boot: enabled (user)` — out of Setup Mode under the
custom keys; and the largest accepted size of `bios/dbx-fill.txt` must
meet the fwaudit policy's mandatory `dbx_min_size` (KiB; 31 in the default
`fw_audit/config/policy/fwaudit.json` — a `check-dbx-max-size` 63/127 reject is
fine, a 31 success meets a 31 minimum).  The **Factory configuration**
subsection additionally lists the bootloaders the OEM left in the EFI
variables — `bios/bootctl.txt`'s `Boot Loaders Listed in EFI Variables:`
section, parsed into `Title` and `File` per entry.  SUCCESS when every
check passes; WARN when any required input (a
key summary, the HSI dump, bootctl, dbx-fill, or the policy) is missing.

**`cpu`** checks virtualization, IOMMU and CPU mitigations.  The
`Virtualization` line of `hardware/lscpu.json` (else `.txt`) — e.g.
`AMD-V`/`VT-x`; fwupd HSI does not report virtualization in this version,
so lscpu is the source and its absence WARNs rather than claiming
support.  HSI must report `org.fwupd.hsi.Iommu` = `enabled`
(`fwupd-hsi.json`, else the ANSI-coloured `.txt`); the per-device blocks
of `hardware/lspci-vmm.txt` (`lspci -vmm`, key-value lines separated by a
blank line) are shown grouped by their `IOMMUGroup:` property, devices
without one grouped as `*no group*`.  Finally the `Vulnerability *` rows
of the lscpu dump (the kernel's report from
`/sys/devices/system/cpu/vulnerabilities/`, identical to the
`vulnerabilities` section of `/proc/cpuinfo`) must each be
`Not affected` or carry a working `Mitigation; …` — `Vulnerable`,
`Unknown` and `Mitigation not supported` statuses FAIL the section.
SUCCESS when every check passes; missing inputs WARN.

**`hsi`** recomputes the fwupd Host Security ID from
`bios/fwupd-hsi.json`: each attribute carrying a `HsiLevel` is checked for
`HsiResult == HsiResultSuccess`, the score starts at the highest level
present and every mismatch drops it to `min(score, level - 1)` (a HSI-3
failure caps the score at 2, exactly as `fwupdmgr security` scales).  The
score must be at least the fwaudit policy's mandatory `hsi_level` (3 in
the default `fw_audit/config/policy/fwaudit.json`); below it the section FAILs.  The
`HSI:2!` score line of
`bios/fwupd-hsi.txt` (ANSI codes stripped, trailing `!` ignored) is
cross-checked against the recomputation — a disagreement WARNs.  The
failed tests are listed per level like the `✘` lines of `fwupdmgr
security`, using each attribute's `Name` — linked to its `Uri`
documentation when the JSON carries one, with a blank line between the
level blocks.

**`tpm`** has two subsections.  **TPM properties** reads
`bios/tpm-identity.json` (`systemd-analyze identify-tpm2`): the family
indicator must read ``2.0`` and the ``manufacturer`` (the TCG CAP_VID, via
the TCG TPM Vendor ID Registry) must map to a *discrete* TPM chip — the
discrete vendors (Infineon, Nuvoton, ST, Winbond, TI, Atmel) versus the
firmware TPMs (Intel PTT in CSME, Microsoft Pluton, AMD fTPM in the PSP);
a firmware nature FAILs the section, an unknown CAP_VID WARNs.  **PCR
logs** checks the measurement chain against the live TPM:
`bios/recompute_ima.txt` is ``evmctl ima_measurement`` replaying the IMA
event log — a ``Matched per TPM bank calculated digest(s).`` (or the
SHA1-padded twin) line attests PCR 10, ``Failed to match …`` FAILs it;
`bios/systemd-pcrlock.json` (``systemd-pcrlock log --full
--json=pretty``) must have ``hashMatchesEventLog`` true for every PCR
except 10 — the runtime IMA register that replay does not predict.  Status:
SUCCESS when a discrete TPM 2.0 is present and every PCR log replays
cleanly; WARN when an input is missing/unreadable or the TPM nature cannot
be established; FAIL when the TPM is not a discrete 2.0 or any PCR
mismatch appears.

**`firmware-image`** has two subsections.  **Firmware dumps** lists the
`dump-firmware` output (`bios/spibios_*.bin`, size each) and checks every
dump was taken correctly: a 0-byte dump (failed `dump-firmware` run —
`analyze-firmware` skips empty dumps), a dump with no `scan-firmware`
report, and a scan whose report carries no scanner results each WARN.
**Known vulnerabilities (FwHunt)** shows the FwHunt verdicts: the per-image
reports of `bios/fwhunt/*.txt` (the `analyze-firmware` step; historical
scans came concatenated as `bios/fwhunt.txt` with `*** … ***` section
headers) are split into one block per image, each listing one
`Scanner result …` line per rule.  Every line is checked for the
`triggered` marker — the “threat detected!” verdict — and the offending
lines are shown verbatim; any one of them FAILs the section.

**`chipsec`** summarizes the CHIPSEC hardening assessment: the per-module
results of `bios/chipsec.json` (the `collect-chipsec` step), or the
historical per-version markdown `bios/chipsec_v*.md` (`# <bucket>:<count>`
lines with `#### <module>` entries), yield the result-bucket counts shown
as a table, and the Failed *and* warned/failed-to-run modules are listed.
The transcript (`bios/chipsec.txt`, historically `chipsec.log`) is also
checked for `Unknown Platform` / `Platform is not supported` — module
results on an unsupported platform are unreliable.  Status: FAIL when any
module FAILed; WARN when a module warned, failed to run (the `Error`
bucket — results incomplete), or the platform is unsupported; SUCCESS
otherwise.

The check-bearing sections above (`secure-boot`, `cpu`, `hsi`, `tpm`,
`firmware-image`, `chipsec`) report
**SUCCESS** on a clean machine (not INFO, which is reserved for the
informational `init` header) — they can both FAIL legitimately.

Layout (what a minimal report looks like):

```
# fwaudit report

Analysis of the fwaudit audit in `<dir>`, generated <ts> by fwaudit <v>.

## Summary

**FAIL** (0)

**WARN** (1): [UEFI configuration](#uefi-configuration)

**SUCCESS** (0)

**INFO** (1): [Audited machine](#init)

---
## Audited machine — INFO {#init}

*machine identity and audit context.*

**LENOVO 20UGS45F00**

| identity | value |
|---|---|
| System version | ThinkPad X13 Gen 1 |
| ... |

---
## UEFI configuration — … {#uefi-configuration}

*firmware setup options vs the fwaudit policy.*
```

Sections to come (each a module in `fw_audit/sections/`): none currently
drafted; the TPM identity and PCR logs, the HSI report card, the
IOMMU/dbx checks, the FwHunt firmware scans and the CHIPSEC results are
now covered by the `hsi`, `cpu`, `secure-boot`, `tpm`, `firmware-image`
and `chipsec` sections above.

## 8. Open decisions / notes

1. **Tooling**: subprocess access goes through `State.run_cmd`, which appends
   to the step log and can tee into a data file (`to_file=`) — dmidecode text
   dump uses that.  Commands missing binaries return 127 and fail the step.
2. **Manifest-based write guard**: all dumps happen before
   `save_manifest()`, so a failed init leaves no "initialized" trail.
3. **`logs/` vs `state/`**: `logs/fwaudit.log` holds the terminal trace and
   `logs/` the system-log dumps (`dmesg-*.txt`, `journal-*.txt`) — the
   historical `dump_system.txt`-style *run summaries* — while `logs/steps/`
   holds the append-only raw per-step output.  Everything under `state/`
   is pure fwaudit housekeeping (identity, progress, skip list).
   Decision pending on whether per-step summary artifacts (e.g.
   `logs/<step>.txt` with a checked-output summary) get recreated.
4. **Step dependencies**: the drafted `register(requires=…)` stays removed.
   `collect-system-logs-after` *does* consume data produced by the `-before`
   step (`state/system-logs.json`), but deliberately degrades when that
   marker is missing (it skips the audit-window file), and the strict
   ordering enforces `-before` ran first in practice.  Sequence position
   still suffices; no dependency mechanism re-introduced.
5. **Root split per vendor**: `--root` selects the *top* of the tree; when
   collecting on several machines of different vendors a shared root carries
   all of them, keyed by their identity — same as the dump scripts.
6. **Analysis/error reporting**: the `report` command (section 7) analyzes
   the collected files directly, so steps still only return an exit code;
   the `Step.result` placeholder remains unused.
7. **Removed-for-now APIs**: `DmiInfo.from_dict` (manifest → `DmiInfo`) and
   `Step.requires` are gone until a consumer exists.  The report reads the
   manifest's `dmi` dict straight in `sections/init.py`, so `DmiInfo.from_dict`
   is still not needed.
8. **Journald storage**: the multi-boot audit window relies on a persistent
   journal (default for disk installs).  Not yet handled: detecting a
   volatile journal and telling the operator the intermediate boots were
   lost.
9. **IOMMU stays a separate audit step**: dump_system collected `iommu.txt`
   in its hardware block; fwaudit audits IOMMU in a dedicated testing step
   (via `fwupdmgr security` and/or log parsing).  Not implemented yet.
   (The TPM, the other dump_system hardware-block item, was moved to its own
   `collect-tpm` step.)  Open on the hardware reference side: whether
   `hardware/` should also hold `lsblk -J` (block storage, JSON) and
   `uname -a` as extras.
10. **Missing tools hard-fail by design**: `collect-hardware` returns rc 127
    when a binary is absent rather than skipping it, so an incomplete
    reference is never silent.  A missing tool is a mkosi image packaging
    bug to fix there (the image already ships lshw, pciutils, usbutils,
    util-linux, tpm2-tools).
11. **Future fwupd subcommands** (suggested, not collected): `fwupdmgr
    --version` (tool context; dump_system appended it to `hsi.txt`),
    `get-updates` (available firmware updates), `get-history` (update
    history), `get-approved-firmware` (approved update hashes) and
    `get-plugins`.  A future step also owns the raw
    `/sys/class/firmware-attributes` sysfs copy (overlaps with the fwsetup
    tool).
12. **Tool version snapshots**: every collection step probes the version of
    the tools it runs via `fw_audit/versions.py::log_version` into
    `logs/versions/<binary>.txt` (provenance of the collected files).
    Best-effort by design — a probe failure never fails the step
    (`subprocess.run` bypasses `State.run_cmd` on purpose; see state.py).
    Steps log each *binary* once: the system-logs pair probes dmesg /
    journalctl in the `-before` phase only.  Note: `--version` is not
    universal — `lshw` only answers single-dash `-version`, and `--version`
    prints its full help text and exits 1 (verified against the man page).
    Inputs that shape the output but are not a tool version — the FwHunt
    rules directory — are snapshotted the same way by
    `fw_audit/versions.py::snapshot_dir` (per-file sha256 + `tree-sha256`
    over the sorted listing) so a change of rules between audits is
    detectable.
13. **Secure-boot keys**: `collect-factory-keys` uses `mokutil -l --<key>`
    per database (pk/kek/db/dbx/mok/mokx) plus `mokutil -l -a --short` into
    `bios/factory_keys/` instead of dump_system's `efi-readvar` loop (absent
    from the historical image, and blind to the shim MokList anyway), and
    additionally mirrors the raw `dbx`/`db`/`KEK`/`PK` payloads into the
    same directory as `*.esl` for the restore step.  The
    per-database dump is shared (`fw_audit/steps/_secure_boot_keys.py::
    collect_keys(…, dest_dir)`), so the `collect-custom-keys` step can
    dump the same data into `bios/custom_keys/` after enrolling our own keys.
14. **HP attributes**: `collect-hp-attributes` archives `/efi/HpSetup.txt`
    into `bios/` only when the file exists *and* its `Product Name` entry
    matches the DMI product name.  A missing file is a silent no-op
    (non-HP machine); a mismatch — or no usable `Product Name` entry —
    fails the step with the DMI vs parsed product names and copy-pastable
    `rm` / `mv` remediation (`rm` for a leftover file from a previous
    audit, `mv` into `bios/` for a relevant report that just lacks the
    entry).  The file is UTF-16LE with a BOM
    (CRLF or LF line endings, value on the next or the third line when the
    second is blank); a decode helper handles BOM-less UTF-16 and UTF-8
    variants, and the `Product Name` lookup is delegated to uefi_policy's
    `HPSetupTxtParser` (only fwaudit ↔ uefi_policy coupling so far).
15. **efivars**: `collect-efivars` mirrors `/sys/firmware/efi/efivars`
    into `bios/efivars/` byte-verbatim.  `cp` is unusable (efivarfs is
    not seekable — `ESPIPE`/"Illegal seek" — and GNU `cp` then writes an
    *empty* file: the dump_system `cp -r` line damaged the historical
    corpus, e.g. a 0-byte PK).  Files are streamed with
    `shutil.copyfile` (no lseek).  Missing efivarfs or unreadable entries
    fail the step; `$FWAUDIT_EFIVARS` overrides the path (tests).
16. **chipsec**: `collect-chipsec` runs `chipsec_main -v -j …` into
    `bios/chipsec.txt`/`.json` as root (chipsec loads its own kernel
    module, as in dump_system).  chipsec's exit code is a result
    bitfield, routinely non-zero on unsupported platforms (AMD / recent
    Intel): the step returns 0 whenever artifacts exist (127 only when
    the binary is missing).  The transcript is parsed for chipsec's
    "Platform is not supported (…)" error and the step **warns** when the
    platform is unsupported — module results on such a system are
    untrustworthy, and the operator should know before reading them —
    while still returning 0.  Surfacing meaningful per-module FAILs
    remains a later analysis step's job.
17. **dump-firmware** transposes dump_bios's SPI-flash dumps, selecting
    Intel `spi dump` vs AMD two `mem read` regions (16 MB window at
    0xFF000000, 64 MB at 0xFD00000000 — named after their window sizes)
    by the init-recorded `cpu.vendor`.  `dump-mtd-ifd.py` and the 1 MB
    low read of dump_bios are dropped: the MTD ``BIOS`` device is never
    exposed on AMD in practice, and 1 MB is useless.  A dump that fails
    or produces nothing fails the step (these are binary dumps, so
    `to_file` is never used).  Not transposed from dump_bios:
    `dmesg -n 1` (suppresses the kernel console — a live-host side
    effect, not a collection) and `ls -lsth` (the produced dumps are
    listed with sizes in the step log instead).
18. **analyze-firmware**: the fwhunt loop of dump_bios, split into its own
    step (and commit).  Reports per image under `bios/fwhunt/` instead of
    the historical single `bios/fwhunt.txt`; empty dumps (failed
    `mem read`s) are skipped.  `scan-firmware` exit codes are result data
    (1 = "no modules found"), as with chipsec_main.  Rules dir
    `/usr/local/lib/fwhunt/rules` is env-overridable and checked against
    dump_bios's hidden assumptions.  The exact rules directory is
    **snapshotted before scanning** — `fw_audit/versions.snapshot_dir`
    hashes every file into `logs/versions/fwhunt_rules.txt`, with a
    `tree-sha256` over the sorted listing, so a later rules upgrade that
    changes scan results is detectable by diffing that one snapshot.
    *Suggested, not implemented*: record sha256 of each `spibios_*.bin`
    (the future post-custom-keys dump then reports whether the firmware
    blob changed).
18b. **collect-fwts** (manual, opt-in, pre-pivot): the Firmware Test Suite
    restored from dump_system's `FAST_MODE`-gated run —
    `fwts --batch --utils -f -r bios/fwts.txt` — a slow sweep of 150+
    batch tests.  fwts appends `.log` to the `-r` target (the backup shows
    `bios/fwts.txt.log`), and its exit code is result data: non-zero means
    a test failed or warned, which is a *finding* in the results file, so
    the step succeeds as long as the artifact exists (0, or 127 when the
    binary is missing).  It sits just before the pivot so it runs while
    the machine still boots under the factory keys, like the rest of the
    pre-pivot fingerprint.
19. **prepare-custom-keys-switch** (default chain, reboot): queues the
    shim's MOK erasure (`mokutil --reset --root-pw`; root's password is the
    one MokManager asks, so nothing is interactive) and prints the reboot
    guide — `systemctl reboot --firmware-setup`, accept the shim's MOK
    erasure (password `root`), boot back *without* enrolling any key.
    A failing `mokutil --reset` fails the step (there is nothing to accept
    at the next boot otherwise).
    (`rollback-custom-keys-switch`, below, disarms it before that reboot.)
20. **finish-custom-keys-switch** (default chain, reboot): verifies the
    machine is where prepare left it — firmware in Setup Mode (the
    `SetupMode` efivar set) and `mokutil -l --short` showing nothing but
    the shim's built-in `fedoraca` (listing archived as
    `bios/mok-short.txt`) — then backs up `EFI/BOOT/BOOTX64.EFI` to
    `BOOTX64.EFI.back` (an existing `.back` aborts, offering a `mv` into
    the audit tree, since it is the only shim copy) and installs
    `EFI/systemd/systemd-bootx64.efi` in its place, so the custom keys can
    be enrolled from systemd-boot's menu.
21. **rollback-custom-keys-switch** (manual, no reboot): the undo.  No-op
    when the `MokAuth-605dab50-…` efivar is absent ("no pending reset");
    otherwise revokes the pending erasure (`mokutil --revoke-import`) and
    re-checks the variable is gone — an armed-but-unbooted switch is
    safely disarmed from the running OS.
22. **check-secure-boot** (default chain, first after the enrollment
    reboot, before `check-no-shim`): the enrollment proof — reads the two
    *global* run-time variables `SecureBoot` and `SetupMode` from efivarfs
    (`$FWAUDIT_EFIVARS` overrides in tests) and requires Secure Boot
    enforcing (SecureBoot=1) while the platform is out of Setup Mode.  In
    Setup Mode the step **fails** and prints the operator sequence —
    reboot normally, enroll the custom keys at systemd-boot's menu,
    `fwaudit next` — because the enrollment at the end of
    `finish-custom-keys-switch` either did not happen or did not stick and
    the audit must not continue with keys that were never enrolled.
    Secure Boot reported off outside Setup Mode fails with the firmware
    setup instructions.  The variable values are appended to the step log;
    the step writes **no** artifact (a pure check — the key databases
    belong to the `collect-*` steps).
23. **check-no-shim** (default chain, after `check-secure-boot` so bootctl
    is recorded against a fully ready pivot): the post-pivot proof —
    `mokutil -l`
    must be empty (only the shim populates the MOK store; any certificate
    means a shim booted again, and the step fails showing the listing),
    while `bootctl status` is recorded unconditionally as
    `bios/bootctl.txt` (the boot manager's own account of the boot; a
    missing artifact — no bootctl — fails, a nonzero exit that still
    produced it is noted).
24. **collect-custom-keys** (default chain): re-runs the
    `collect-factory-keys` mokutil dump (shared `collect_keys`) into
    `bios/custom_keys/` after the switch, so the factory-vs-custom
    comparison is a diff of the two directories; MOK/MOKX are expected
    empty for lack of a shim.
25. **restore-shim** (default chain, after `check-dbx-max-size`): moves
    `BOOTX64.EFI.back` back over
    `BOOTX64.EFI` so the machine boots with the original shim again once
    the custom-keys work and its checks are done; fails when there is no
    backup (the switch never installed systemd-boot, or it was already
    restored).  The shim is put back *before* `restore-factory-keys` so a
    reboot at any point still boots (the shim + MOK chain boots under any
    key set; systemd-boot only under the custom ones).
26. **check-dbx-max-size** (default chain, after the custom-keys pivot):
    cycles dbx-fill
    `apply <N>`/`verify`/`restore` for N in (3, 7, 15, 31, 63, 127) and
    writes one line per N to `bios/dbx-fill.txt` (`<N> <success|fail
    apply|fail verify>`), signing dbx writes with `/efi/mkosi.{key,crt}`
    (`$KEY`/`$CRT`; `$FWAUDIT_DBX_KEY`/`$FWAUDIT_DBX_CRT` override) — the
    custom KEK the pivot enrolled.
    apply/verify failures are recorded (the file exists to find the
    largest accepted N) and each iteration still restores; a **failed
    restore fails the step** with the restore's exit code and stops the
    loop — the file then ends at the last clean N.  Restore is a
    no-op when the firmware `dbx` already equals the recorded original
    (the rejected-apply case: writing an empty signed dbx to a missing
    variable EIOs on OVMF), so a `fail apply` cycle still restores
    cleanly.  Adapted from dbx-fill's
    `apply | verify | restore` in the same checkout.
27. **collect-factory-keys / restore-factory-keys** (default chain): the
    mokutil listings (`*.txt`) are for humans; the restore needs the raw
    payloads.  `collect-factory-keys` (one step) dumps both into
    `bios/factory_keys/` — the mokutil listings via the shared
    `collect_keys`, and the raw `dbx`/`db`/`KEK`/`PK` payloads as
    `*.esl` (absent database ⇒ empty file) — before the pivot
    mutates them.  `restore-factory-keys` runs after
    `check-dbx-max-size` **and** after `restore-shim` —
    the benchmark must still be able to sign with the custom KEK, and the
    shim must be back first so the machine keeps a bootable path (the
    Microsoft-signed shim + MOK chain boots under any key set, whereas
    systemd-boot only boots under the custom keys) — and
    replaces the four databases **bottom-up** (dbx, db, KEK, PK), signing
    each write with the same pair the benchmark uses
    (`$FWAUDIT_DBX_KEY`/`$FWAUDIT_DBX_CRT` if set, else `$KEY`/`$CRT`,
    else `/efi/mkosi.{key,crt}`): the custom pair is both the KEK and
    the PK, so it signs the
    dbx/db writes as KEK, the KEK write as PK and the PK write as the PK
    itself.  In Setup Mode the writes are raw.  Restores are **replaces,
    never appends**, and a database already equal to its backup is skipped
    — including the empty/empty case, carrying over the dbx-fill fix
    (writing an empty signed dbx to a *missing* variable EIOs on OVMF).
    **Fail-fast**: on a failure the loop stops and the step reports which
    restores worked and which one failed ("dbx: restored; db: FAILED
    (…); not attempted: KEK, PK"), so the rest can be retried with
    `fwaudit next` after fixing the cause.
