# chipsec-check scripts

This directory holds several self-contained tools sharing a single structure:
`ls` lists the tools, each a thin executable entry point whose implementation
lives in a package:

```
scripts/
  fwsetup          # entry -> uefi_policy.cli.main()    (UEFI config policy analysis)
  dbx-fill         # entry -> dbx_fill.cli.main()       (fill/verify/restore UEFI dbx)
  fwaudit          # entry -> fw_audit.cli.main()       (multi-boot firmware audit)
  uefi_policy/     # fwsetup implementation
  uefi_vars/       # efivarfs access, ESL (de)serialization, signing
  dbx_fill/        # dbx-fill implementation
  fw_audit/        # fwaudit implementation, including fw_audit/steps/
                   #   and the bundled config: config/fwaudit-report.yaml
                   #   + config/policy/ (fwaudit.json + fwsetup/)
  DESIGN.md        # fwsetup design notes
  DESIGN.fwaudit.md  # fwaudit design notes
  tests/           # unittest discover -s tests
```

The config files live **inside** the `fw_audit` package
(`fw_audit/config/{fwaudit-report.yaml, policy/}`) and are shipped by
`pip install`, so an installed fwaudit has its defaults at a known fixed
location — the same one a source checkout uses.  `/etc/fwaudit` is purely
an override point: resolution prefers it when `mkosi.extra` (or an
operator) puts files there, and falls back to the pip-shipped copy.

## Building and installing

The suite is a standard Python package (`pyproject.toml`) with **no third-party
Python dependencies** (stdlib only), but it shells out to external binaries
(`sign-efi-sig-list` from efitools, `chattr` from e2fsprogs). Build and install
from this directory:

```
python3 -m pip install .
```

This installs three console commands:

- `fwsetup`  — the UEFI configuration policy analyzer
- `dbx-fill` — fill/verify/restore the UEFI `dbx` (see below)
- `fwaudit`  — multi-boot firmware audit (see below)

The whole suite is also runnable straight from the checkout without installing
(`./fwsetup …`, `./dbx-fill …`, `./fwaudit …`). The examples in this file
assume `fwsetup` is on `PATH`; from the checkout, prefix with `./` (or
`python3`).

## Tests

```
python3 -m unittest discover -s tests -v
```

Run from this directory (`scripts/`), where the packages are importable from
the checkout; no install is needed.

## fwaudit — multi-boot firmware audit

A sequence of steps (some requiring a reboot between them) that collect
hardware/firmware data and results for analysis and error reporting.
Step order: `init` (system identity, layout, manifest),
`collect-system-logs-before` (system state at audit start),
`collect-dmi` (raw dmidecode dumps), `collect-hardware` (OS-visible
hardware reference: lshw/lspci/lsusb/lscpu), `collect-fwupd`
(fwupd devices / HSI / bios-settings), `collect-factory-keys`
(Secure Boot key databases: the mokutil `*.txt` listings plus the raw
`dbx`/`db`/`KEK`/`PK` payloads as `bios/factory_keys/<key>.esl`, the
writable form `restore-factory-keys` needs),
`collect-hp-attributes`
(HP BIOS-settings report; fails on a product-name mismatch),
`collect-efivars` (raw mirror of the runtime EFI variables),
`collect-tpm` (TPM measurement chain: IMA runtime logs,
`evmctl ima_measurement` replay, systemd's `tpm2-measure.log` and
`systemd-pcrlock` PCR view, `identify-tpm2` identity), `collect-chipsec`
(CHIPSEC platform security tests), `dump-firmware` (raw SPI flash image;
Intel `spi dump`, AMD 16/64 MB physical-memory reads), `analyze-firmware`
(FwHunt scans of those images), `collect-fwts` (manual: the Firmware Test
Suite batch tests into `bios/fwts.txt.log`), then the custom-keys pivot —
`prepare-custom-keys-switch` (**reboot**: queues the MOK erasure and arms
the boot — `bootctl reboot-to-firmware` + one-second menu — accept the
shim's MOK erasure in MokManager, password `root`, and boot back without
enrolling), `finish-custom-keys-switch` (**reboot**: verify Setup
Mode + cleared MOK, install systemd-boot, arm the auto-enrollment boot —
`bootctl set-oneshot secure-boot-keys-auto` + one-second menu — and reboot
normally), `check-secure-boot` (`SecureBoot`/`SetupMode`
re-read: Secure Boot must be enforcing — still in Setup Mode, it fails
with the enroll sequence and stops), `check-no-shim` (MOK list empty +
`bootctl status` recorded — after Secure Boot is confirmed, so the
boot-manager record captures a fully ready pivot), `collect-custom-keys`
(the enrolled key databases),
`check-dbx-max-size` (dbx update benchmark: `dbx-fill apply/verify/restore`
for 3–127 KiB, signed with the pivot-enrolled `/efi/mkosi.key`/`.crt`),
`restore-shim` (put the original shim back from `BOOTX64.EFI.back`), then
`restore-factory-keys` (sign and write the keys
`collect-factory-keys` archived — `dbx`, `db`, `KEK`, `PK` bottom-up —
back onto the machine, leaving it as found; the shim is back first, so a
reboot mid-restore still boots and the keys can be reset from the firmware
setup), then `collect-system-logs-after` (system
state at audit end, incl. every boot of the audit).

The opt-in steps are **manual** — never run by `fwaudit run`, only
invoked explicitly:

```
fwaudit run rollback-custom-keys-switch  # between prepare and its reboot:
                                          # cancel the pending MOK erasure
                                          # (mokutil --revoke-import) from the
                                          # running OS; no-op when not armed
fwaudit run collect-fwts                 # before the pivot: Firmware Test Suite
                                          # (slow; bios/fwts.txt.log) under the
                                          # factory keys
```

Full design notes: see `DESIGN.fwaudit.md`.

```
fwaudit init              # scaffolding: machine identity, layout, manifest
fwaudit status            # show where the audit stands on this machine
fwaudit next              # run the next pending step
fwaudit run [STEP]        # run STEP; without an argument, run all pending
                          # steps until a reboot point or an error is reached
fwaudit next|run --auto-reboot[=SECONDS]
                          # after a reboot-requiring step, schedule the reboot
                          # itself; bare flag = 10 s, --auto-reboot=15 = 15 s;
                          # cancel with 'systemctl reboot --when=cancel'
fwaudit skip [STEP]       # add STEP (default: the pending one) to the skip
                          # list; the chain bypasses it until run explicitly
fwaudit report [DIR]      # analyze an audit directory (default: this
                          # machine's, under the output root) and write
                          # fwaudit-results.md at its root
fwaudit report --policy FILE
                          # fwaudit policy file (default: $FWAUDIT_POLICY,
                          # the bundled policy/fwaudit.json, or an
                          # /etc/fwaudit/policy/fwaudit.json when present)
                          # — selects the fwsetup policy the UEFI
                          # configuration section checks against, and holds
                          # the mandatory dbx_min_size (KiB) the Secure
                          # Boot section requires and hsi_level the HSI
                          # section requires
```

The output root defaults to `/srv` and can be overridden with the
`FWAUDIT_ROOT` env var or `--root` (`fwaudit --root DIR init` or
`fwaudit init --root DIR`). The host directory is
`<root>/<system-manufacturer>/<system-product-name>_<system-version>` —
note the **system version**, not the bios version (e.g.
`LENOVO/20UGS45F00_ThinkPad_X13_Gen_1`). The identity is read from the kernel
DMI tree (`/sys/class/dmi/id`: `sys_vendor`, `product_name`,
`product_version`, `bios_version`, `product_uuid` — the same fields
`dmidecode --string` would report for `system-manufacturer`,
`system-product-name`, `system-version`, `bios-version`, `system-uuid`); the
collected *dumps* still come from dmidecode. With:

```
<root>/<manufacturer>/<product>_<system-version>/
  hardware/                 # dmidecode dumps, lshw/lspci/lsusb, …
    dmidecode.txt, dmidecode.bin       # collect-dmi
    lshw.txt, lshw.json                # collect-hardware
    lsusb.txt, lsusb-tv.txt
    lspci.txt, lspci-verbose.txt, lspci-vmm.txt
    lscpu.txt, lscpu.json
  bios/                     # fwupd, keys, efivars, firmware-attributes, …
    fwupd-devices.txt, fwupd-devices.json   # collect-fwupd
    fwupd-hsi.txt, fwupd-hsi.json
    firmware-attributes.txt, firmware-attributes.json
    factory_keys/                           # collect-factory-keys
      pk.txt, kek.txt, db.txt, dbx.txt, mok.txt, mokx.txt   (mokutil -l --<key>)
      summary.txt                           (mokutil -l -a --short)
      pk.esl, kek.esl, db.esl, dbx.esl      #   + raw payloads
                                            #   (what restore-factory-keys writes back)
    HpSetup.txt                             # collect-hp-attributes (HP report)
    efivars/                                # collect-efivars: raw efivarfs mirror
      <Name>-<GUID>, …                      # 4-byte LE attributes + payload
    ima_eventlog.bin, ima_eventlog.txt   # collect-tpm: IMA runtime logs
    tpm2-measure.log    # systemd's per-boot measurements (verbatim copy)
    recompute_ima.txt   # evmctl ima_measurement replay of the IMA log
    systemd-pcrlock.txt, systemd-pcrlock.json   # systemd-pcrlock log --full
    tpm2-unified-cel-log.json  # systemd-pcrlock cel --json=pretty (TPM2 CEL)
    tpm-identity.txt, tpm-identity.json  # systemd-analyze identify-tpm2
    chipsec.json, chipsec.txt             # collect-chipsec (CHIPSEC results)
    spibios_chipsec_v<ver>.bin            # dump-firmware (Intel: spi dump)
    spibios_16MB_v<ver>.bin,              #   (AMD: physical-memory SPI windows,
    spibios_64MB_v<ver>.bin               #    top-of-4GB and 40-bit MMIO hole)
    fwhunt/<image>.txt                    # analyze-firmware: FwHunt scan per image
    fwts.txt.log                          # collect-fwts (manual): Firmware Test Suite results
    mok-short.txt                         # finish-custom-keys-switch: cleared-MOK listing
    bootctl.txt                           # check-no-shim: boot-manager status (bootctl)
    custom_keys/                          # collect-custom-keys: keys after the switch
      pk.txt … summary.txt                #   (same layout as factory_keys/)
    dbx-fill.txt                          # check-dbx-max-size: per-size dbx apply/
                                          #   verify/restore outcome ("4 success" …)
  logs/
    fwaudit.log             # append-only trace of everything printed to the terminal
    steps/<step>.log        # append-only per-step output
    dmesg-before.txt, journal-before.txt   # audit start (collect-system-logs-before)
    dmesg-after.txt,  journal-after.txt    # audit end   (collect-system-logs-after)
    journal-audit.txt, journal-boots.txt   # every boot of the audit in one place
    versions/<tool>.txt    # version of each collection tool that produced the dumps
    fwhunt_rules.txt       # analyze-firmware: sha256 of every FwHunt rule file
                          #   + tree-sha256 (rules-dir provenance snapshot)
  state/
    manifest.json           # machine identity snapshot (dmi + cpu family), written at init;
                            #   'updated' re-stamped by every run/next
    current                 # next step to run ("done" when finished)
    skip                    # steps bypassed by the chain ('fwaudit skip')
    done/<step>             # completion markers
    system-logs.json        # audit-start timestamp (brackets the journal window)
  fwaudit-results.md        # fwaudit report: analyzed summary (regenerated whole)
  fwaudit-results.html      # same report as HTML, when pandoc is available (+ fwaudit-report.yaml)
```

Each step is a registered function; adding one is to drop a module into
`fw_audit/steps/` that decorates its function with `@register(...)` (declare
`first=True` for steps that must run before all others, `manual=True` for
opt-in steps that must never run in a default `fwaudit run` (only
explicitly, via `fwaudit run <step>`), and `reboot_after=True` to stop the
run and require a reboot before continuing).
The runner only executes the pending step (see `status`/`current`),
re-runs require `--force`, and per-step output is appended under
`logs/steps/<step>.log` while collected files land in `hardware/`, `bios/`, …
`fwaudit skip [STEP]` puts a step on the `state/skip` list — the dynamic
counterpart to `manual`: the chain bypasses it until it is run explicitly
(`fwaudit run <step>` lifts the skip).  Without an argument it skips the
pending step.
Every collection step also snapshots the version of each tool it runs into
`logs/versions/<tool>.txt`, so each dump's provenance is on hand.  Data that
isn't a tool version but shapes the output is snapshotted the same way —
`analyze-firmware` records the exact FwHunt rules directory (one sha256 per
file + a `tree-sha256`) as `logs/versions/fwhunt_rules.txt` before scanning, so
a later rules upgrade that changes a scan is detectable.
The terminal is deliberately quiet: one status line per step on stderr, all of
it mirrored (timestamped) to `logs/fwaudit.log`.

### The report (`fwaudit report [DIR]`)

One-shot analysis of an audit directory (the current machine's by default),
written as `fwaudit-results.md` at the root of that directory.  Unlike steps
it keeps no incremental state: every run regenerates the whole document from
the audit data and touches nothing but the report file (and the run's lines
in `logs/fwaudit.log`).  When `pandoc` is on PATH and the
`fwaudit-report.yaml` default-settings file resolves (the copy bundled
inside the package, or an `/etc/fwaudit/fwaudit-report.yaml` present
there), the markdown
is also rendered to `fwaudit-results.html` next to it — without pandoc (or
without the config) the HTML render is skipped in silence, and a failing
pandoc is noted without failing the report.  The document starts with a
summary grouping every
report **section** by status (`INFO`/`SUCCESS`/`WARN`/`FAIL`); the `init`
section is the header with the machine identity from `state/manifest.json`.
Each section renders under a `title` (headings and summary; default: the
dashed module name) — `init` shows as **Audited machine**.  Each section
name in the summary links to its section; every section heading carries its
id as a heading attribute (`## Audited machine — INFO {#init}`,
`secure-boot`, …), which is the link's target.  Each subsection ends with a
`#### References {.unnumbered}` block listing — as comma-separated markdown
links, relative to the report — the audit files that subsection assessed
(`add_references` in `fw_audit/report.py`); only files that exist are
linked.  When a subsection traces back to a single collection step, its
`logs/steps/` log is linked too (e.g. the dump and analysis logs under
`Firmware image`), so each claim can be traced to the record that produced
it.
Two fwaudit versions are shown: ``__version__`` in the document header is
the fwaudit that *generated the report*; the ``init`` section shows the
version recorded in the manifest when the audit ran (they can differ, e.g.
regenerating an older audit's report with a newer fwaudit).
Each section is a module in `fw_audit/sections/` decorated with
`@register` — the same pattern as steps.  The **UEFI configuration**
section runs `fwsetup check` on every collected configuration dump under a
single section heading — the fwupdmgr version
`bios/firmware-attributes.json` (`collect-fwupd`) first, then the HP setup
report `bios/HpSetup.txt` (`collect-hp-attributes`) when present — against
the fwsetup policy selected
by the fwaudit policy file
(`--policy`, default the bundled `policy/fwaudit.json`, overridden by an
`/etc/fwaudit/policy/fwaudit.json` present there, whose `fwsetup_policy`
points at `policy/fwsetup/`).  The `fwsetup` binary is looked up on `PATH`
first, then next to the running `fwaudit` (`sys.argv[0]`'s directory) —
the two are colocated in the `scripts/` checkout and in a pip install's
`bin/` — so `./fwaudit …` works without adding the checkout to `PATH`.
The analyzed file and its format are named in
the report, and violation/unknown options are sorted alphabetically in each
source's block so the two can be compared; when the second source's
violations (or unknowns) are covered by the first's, its listing collapses
to `*same as above*` / `*subset of above*` instead of repeating them.
It fails on policy violations
(each listing the policy-accepted
values worth spelling out — self-evident enable/disable-style booleans like
`Enable`/`Disable`/`Yes`/`No` are skipped), warns on options the
policy does not cover (always listing them in the report, and writing one
`fwsetup-review.json` per source — the
`fwsetup-review-fwupdmgr.json`/`fwsetup-review-hpsetup.json` variants when
both are analyzed).  An existing review file is never clobbered: if it
differs from this run it may hold edits, so the run's fresh copy is saved
as `<review>.new` and the report warns about the conflict.  It also prints
the copy-pastable `fwsetup policy
review`/`update` workflow per source (each source has its own review file).

The **Secure Boot** section shows the enrolled key databases (PK, KEK and
db certificates from `bios/factory_keys/summary.txt`, plus a bare count of
dbx entries — no MOK store) and the custom keys from
`bios/custom_keys/summary.txt`, then checks the machine's Secure Boot
state: under **Factory configuration** HSI reports `UEFI secure boot:
enabled` by default (`fwupd-hsi.json`, else the `.txt`), and the OEM
bootloaders registered in the EFI variables are listed (Title and file
each, from `bios/bootctl.txt`'s `Boot Loaders Listed in EFI Variables:`
section); `bootctl` reports `Secure Boot: enabled (user)` under the
custom keys, and the largest accepted dbx-fill size (`bios/dbx-fill.txt`)
meets the policy's mandatory `dbx_min_size` (KiB).  SUCCESS when all
checks pass; WARN when an input (a key summary, the HSI dump, bootctl,
dbx-fill or the policy) is missing; FAIL when any check fails.

The **CPU** section checks virtualization (the lscpu `Virtualization` line
— fwupd HSI does not report it), that HSI shows IOMMU `enabled` (with the
`lspci -vmm` devices grouped by their `IOMMUGroup:` property as
information), and that every kernel vulnerability reported by lscpu (the
same `/sys/devices/system/cpu/vulnerabilities/*` report as `/proc/cpuinfo`)
is `Not affected` or carries a working `Mitigation; …` — a `Vulnerable`,
`Unknown` or `Mitigation not supported` status fails the section.  SUCCESS
when everything passes; WARN when an input is missing so a check cannot be
made.

The **HSI** section recomputes the fwupd Host Security ID from
`bios/fwupd-hsi.json`: every attribute with a `HsiLevel` must have
`HsiResult` equal to `HsiResultSuccess`, and each mismatch drops the score
to `min(score, level - 1)`.  The score must meet the policy's mandatory
`hsi_level`; FAIL if not.  The score `fwupdmgr security` prints
(`HSI:2!`, ANSI and `!` ignored) is cross-checked against the
recomputation (a disagreement WARNs), and every failed test is listed per
level, as `✘ Name: result (expected …)`, linked to its `Uri`
documentation and separated by a blank line between levels.

The **TPM** section has two subsections.  **TPM properties** reads the
`systemd-analyze identify-tpm2` dump `bios/tpm-identity.json` and requires
a TPM 2.0 of *discrete* nature: the `manufacturer` (the TCG CAP_VID) maps,
through the TCG TPM Vendor ID Registry, to the discrete chips (Infineon,
Nuvoton, ST, Winbond, TI, Atmel) or the firmware TPMs (Intel PTT, Microsoft
Pluton, AMD fTPM) — a firmware nature FAILs the section, an unknown vendor
WARNs.  **PCR logs** checks the measurement chain against the live TPM:
`bios/recompute_ima.txt` is `evmctl ima_measurement` replaying the IMA
event log (`Matched per TPM bank calculated digest(s).` attests PCR 10;
`Failed to match …` FAILs it), and `bios/systemd-pcrlock.json`
(`systemd-pcrlock log --full --json=pretty`) must have
`hashMatchesEventLog` true for every PCR except 10 — the runtime IMA
register that replay does not predict.  SUCCESS when both subsections
pass; WARN when an input is missing/unreadable; FAIL when the TPM is not a
discrete 2.0 or any PCR mismatch appears.

The **Firmware image** section splits into two subsections.  **Firmware
dumps** lists the `dump-firmware` output (`bios/spibios_*.bin` with their
sizes) and checks each was dumped correctly — a 0-byte dump, a dump the
scanner never analyzed, and a scan with no scanner results
(`ERROR check image path`, `No modules were found for scanning`, …) each
WARN.  **Known vulnerabilities (FwHunt)** shows the `fwhunt_scan_analyzer.py`
verdicts from the per-image reports in `bios/fwhunt/*.txt` (the
`analyze-firmware` step), one
`Scanner result …` line per rule: any line carrying the `triggered` verdict
fails the section, and the offending lines are reproduced verbatim.

The **Chipsec** section summarizes CHIPSEC's platform hardening results:
the per-module `bios/chipsec.json` (from the `collect-chipsec` step) yields
the result-bucket counts.
It FAILs when any module FAILed, WARNs when a module warned or failed to
run (the `Error` bucket makes the results incomplete) or when the
transcript (`bios/chipsec.txt`) records
an unsupported platform (`Unknown Platform` / `Platform is not supported`
— module results there are not trustworthy), and succeeds otherwise.

Must be run as root — `dmidecode` reads `/dev/mem` for the dumps, and the
identity's `product_uuid` (`/sys/class/dmi/id/product_uuid`) is root-only
(mode 0400).

## dbx-fill — UEFI dbx filler

Appends dummy SHA-256 entries to the firmware Secure Boot revocation list
(`dbx`), verifies the platform accepted them, then restores the original list.
Use it to check the size of dbx updates the firmware is able to process. State
and the original list are kept under `/var/lib/dbx-fill` (override with
`$STATE`).

```
dbx-fill apply KB | verify | restore
```

- `apply KB` — append `KB` KiB worth of dummy hashes to `dbx`; the original
  list is backed up first (never overwritten on repeated runs).
- `verify` — check all dummy hashes are present in the firmware `dbx`.
- `restore` — bring the firmware `dbx` back to the recorded original and
  remove the state.  When the firmware `dbx` already matches it (e.g. an
  `apply` was rejected and changed nothing), `restore` is a no-op: writing
  an empty signed `dbx` to a *missing* variable is refused by some firmware
  (OVMF returns `EFI_DEVICE_ERROR` → efivarfs `EIO`).

Must run as **root on an EFI-booted machine** (efivarfs mounted rw). In user
mode, export `KEY` and `CRT` (a KEK or PK pair) to sign the update; in setup
mode the write is unsigned (the firmware does not verify). Runtime deps:
`efitools` and `e2fsprogs`.

The `fwaudit` step `check-dbx-max-size` drives this same cycle for 3, 7, 15,
31, 63 and 127 KiB and supplies the audit's signing pair
`/efi/mkosi.key`/`/efi/mkosi.crt` (exported as `$KEY`/`$CRT` automatically).
It runs after the custom-keys pivot, whose enrolled keys are that pair.

## fwsetup — UEFI configuration policy analyzer

Analyze a UEFI configuration dump against a policy database, report
violations, and drive a manual review → merge workflow.

Full design notes: see `DESIGN.md`.

### Overview

```
check         <dumpfile> --policy POLICY [--review REVIEW]
policy review --review REVIEW
policy update --review REVIEW --policy POLICY [--wildcard-all] [--backup]
policy show   --policy POLICY [--show-wildcards last|inline|no]
```

1. `check` parses the configuration dump, evaluates each option against the
   policy, prints a report to stdout. With `--review FILE` it also writes a
   **review file** listing every option the policy doesn't fully cover yet (no
   review file is created unless `--review` is given). (Pipe to `tee report.txt`
   to save the stdout report.)
2. A human edits the review file, moving values into `accept`/`reject` (or set
   `wildcard: true`) for each option. A TUI is available to do this
   interactively `policy review`.
3. `policy update` applies those decisions to the policy database.

### Quick start

Assumes `fwsetup` is on `PATH` (installed, or `./fwsetup` from the checkout).

```
# Dump the configuration (run on the target system)
fwupdmgr get-bios-settings > bios-settings.json

# Analyze against an existing policy
fwsetup check bios-settings.json \
    --policy fw_audit/config/policy/fwsetup/ --review review.json

# Edit review.json: move values into "accept" / "reject",
# or set "wildcard": true to accept any value for that option.
# Either in a text editor, or using the TUI (see below):
fwsetup policy review --review review.json

# Apply the reviewed decisions to the policy.
fwsetup policy update --review review.json --policy fw_audit/config/policy/fwsetup/default.json --backup

# If the previous command shows unreviewed options, repeat the cycle or assume
# they were left unreviewed on purpose because their value doesn't matter and
# promote them to wildcard:
fwsetup policy update --review review.json --policy fw_audit/config/policy/fwsetup/default.json --backup --wildcard-all

# Pretty-print the policy (grouped values per option; wildcards last)
fwsetup policy show --policy fw_audit/config/policy/fwsetup/

# Omit wildcard-only entries, or keep them inline, respectively:
fwsetup policy show --policy fw_audit/config/policy/fwsetup/ --show-wildcards no
fwsetup policy show --policy fw_audit/config/policy/fwsetup/ --show-wildcards inline

# Also write the policy as JSON (ordered per --show-wildcards):
fwsetup policy show --policy fw_audit/config/policy/fwsetup/ --json out.json
```

### Reviewing interactively

`fwsetup policy review --review review.json` opens a full-screen editor:

- `n` / `p` move between the options to review. Within an option, `j`/`k` (or
  arrows) move the highlight across its alphabetically-sorted values. The
  header shows your position (`i/N`).
- `+` accepts the highlighted value, `-` rejects it, `Space` moves it to the
  undecided set, and `*` accepts it exclusively (every other value is rejected).
- `Esc` resets the current option to its on-disk state.
- `q` saves and quits; `x` discards changes (after confirmation).
- Your last-visited option is recorded under a `progress` key in the review
  file; the next session jumps straight there (defaulting to the first option).

**Warning**: there is no command in the TUI to ignore an option (ie. accept all
its current and possible future values); `*` is **not** wildcard, but "make
this option the only accepted choice". Instead, the recommended workflow is to
leave such options as undecided during review (ie. don't accept or reject any
choice), and use the `--wildcard-all` flag when applying the policy with
`policy update`.

`--policy` (on `check` and `policy show`) may be a single file, a comma-separated
list of files, a directory (all `*.json` inside, non-recursively, sorted), or be
repeated. Entries are merged; a given option key must appear in at most one
source, otherwise loading fails with a conflict error. (`policy update` requires
a single policy file, which it updates in place.)

### Input formats

The analyzer can read three kinds of input (auto-detected, or force with
`--format`):

- **fwupd JSON** (`fwupd-json`) — structured output from fwupd's
  `get-bios-settings` (`fwupdmgr get-bios-settings`). A `{"BiosSettings": [...]}`
  list; options with a `BiosSettingPossibleValues` are `enumeration`, the rest
  `string`. Recommended source.
- **Sysfs directory** (`sysfs-dir`) — pass a `/sys/class/firmware-attributes`
  directory (or a copy of it). The parser descends `<vendor>/attributes/*` and
  reads each option's attribute files. Typing and canonical keys are identical
  to the fwupd JSON parser, so the two reconcile.
- **HP Setup report** (`hp-setup`) — an `HPSetup.txt`-style host report: option
  name lines followed by tab-indented value lines. In an enumeration the
  applied value is marked with `*`; scalar options list a single value; ordered
  lists list all elements. Options are namespaced `hp-bioscfg/<name>` to share
  policy keys with the fwupd model. UTF-16/CRLF files are handled automatically.

All formats reconcile to the same policy keys: HP names options with `/` (e.g.
`Save/Restore GPT`), while the fwupd/sysfs names escape `/` as `!` for FAT32
compatibility (`Save!Restore GPT`); the parsers canonicalize that back to `/`
so a single policy works across sources.

### Policy database (`fw_audit/config/policy/fwsetup/`)

A JSON object keyed by normalized option path (the Linux `/attributes/` class
segment is stripped, so `hp-bioscfg/attributes/Secure Boot` is keyed
`hp-bioscfg/Secure Boot`). Each entry holds accepted (`accept`) and/or rejected
(`reject`) values, or a `wildcard` flag meaning "don't care" (any value OK).

```json
{
  "version": 1,
  "policy": {
    "hp-bioscfg/Secure Boot": { "accept": ["Enable"] },
    "hp-bioscfg/Bluetooth":    { "reject": ["Enable"] },
    "hp-bioscfg/TPM Device":   { "wildcard": true }
  }
}
```

Rules:
- An option may list accepted (`accept`) *and/or* rejected (`reject`) values;
  for an enumeration you typically map every value to one of the two.
- A value must not appear in both `accept` and `reject`.
- Values in the dump not in either list are **unknown** → flagged for review.
- An option absent from the policy entirely is **unknown** → flagged for review.

### Evaluation statuses

- `OK`            — current value is explicitly accepted (or option is wildcard).
- `VIOLATION`     — current value is explicitly rejected (or nothing is accepted).
- `DENIED`        — an attribute file couldn't be read (e.g. `/sys` permission
                   denied), so the value is absent and uncheckable.
- `UNKNOWN_OPTION`— option not present in the policy.
- `UNKNOWN_VALUE` — option is present but some value isn't covered yet.
- `IGNORED`       — not a real option (no `type`, e.g. a metadata row).

An option can carry several statuses at once (e.g. `VIOLATION` + `UNKNOWN_VALUE`)
when the current value is rejected while other values remain unreviewed.

### Review workflow

The review file mirrors the policy format: a `review` object keyed by option
path, where each entry is an option dict with `accept`, `reject`, `wildcard`,
plus `current` (the observed value) and `unknown` (values not yet decided). The
reviewer just moves values between `accept`/`reject` (or sets `wildcard: true`
for "don't care") — exactly as they would in the policy file.

```json
{
  "version": 1,
  "review": {
    "hp-bioscfg/Secure Boot": {
      "accept":  ["Enable"],
      "current": "Enable",
      "unknown": ["Disable"]
    },
    "hp-bioscfg/Bluetooth": {
      "reject":  ["Enable"],
      "current": "Enable",
      "unknown": ["Disable"]
    },
    "hp-bioscfg/TPM Device": {
      "wildcard": true,
      "current":  "Enable",
      "unknown":  ["Disable", "Enable"]
    }
  }
}
```

Only options still needing a decision appear. `unknown` lists every enumerated
value (or the current value, for a scalar) not yet covered by `accept`/`reject`
— not just the currently-selected value — so a value is only "retired" once you
explicitly move it into `accept` or `reject` (or wildcard the option). `policy update`
applies each option's final `accept`/`reject` lists (or `wildcard`) to the
policy — the reviewed lists **replace** any prior policy entry, they don't
merge.

An option the reviewer leaves fully undecided (empty `accept`/`reject` and no
`wildcard`) is **skipped silently** (no policy entry is created/changed), and
`policy update` reports how many were skipped. With `--wildcard-all`, every
undecided option is instead promoted to a wildcard — handy since wildcard is
the common case.

`policy update` creates new policy rows for options previously unknown, so accepting a
value for a brand-new option bootstraps it into the policy.

