# Validation environment for hardware security requirements

This repository contains tools and documentation for validating the
hardware configuration of an x86 platform, and especially its security.

The goal is to facilitate security requirements verification, for example when
ordering PC platforms for the French administration.

The requirements themselves are published in a [separate
document](https://www.ssi.gouv.fr/en/guide/hardware-security-requirements-for-x86-platforms/)
(in [French](https://www.ssi.gouv.fr/guide/exigences-de-securite-materielles/)
as well).

Provided tools can be used to build a bootable USB key. This key contains
a Fedora live distribution including many tools which can be used to check the
platform configuration registers, analyze the SPI flash content and collect
information about the hardware. A `fwaudit` script drives the collection and
analysis. It also tests _SecureBoot_ behavior, including the installation of
custom _SecureBoot_ keys.

## French Cybersecurity Agency (ANSSI)
<img src="https://www.sgdsn.gouv.fr/files/styles/ds_image_paragraphe/public/files/Notre_Organisation/logo_anssi.png" alt="ANSSI logo" width="30%">

![badge_repo](https://img.shields.io/badge/ANSSI--FR-chipsec--check-white)
[![category_badge_external](https://img.shields.io/badge/category-external-%23b556b6)](https://github.com/ANSSI-FR#types-de-projets)
[![openness_badge_C](https://img.shields.io/badge/code.gouv.fr-published-orange)](https://documentation.ouvert.numerique.gouv.fr/les-parcours-de-documentation/ouvrir-un-projet-num%C3%A9rique/#niveau-ouverture)

*This project is managed by [ANSSI](https://cyber.gouv.fr/). To find out more, you can go to the [page](https://cyber.gouv.fr/open-source-lanssi) dedicated to the ANSSI open-source strategy. You can also click on the badges to learn more about their meaning*

## Cloning the repository

**BEWARE: this repository uses submodules!**

```
git clone --recurse-submodules https://github.com/ANSSI-FR/chipsec-check.git
```

See third-party/README.md for more tips working with submodules.

## Build requirements

- Fedora 44 or above is recommended, but any distribution with a recent-enough version of [systemd](https://github.com/systemd/systemd) and [mkosi](https://github.com/systemd/mkosi) should work.
- `dnf install mkosi distribution-gpg-keys`

## Build and copy the image to USB key

```bash
# Generate Secure Boot keys - this is required only once
mkosi genkey --genkey-common-name="chipsec-check ($USER)"
# Optional: make a copy of fwaudit policies to maintain
# your own rules over time.
cp -r scripts/fw_audit/config/ custom_config
# Build the image (--extra-tree only if you did the optional step)
mkosi -i build --extra-tree=custom_config:/etc/fwaudit
# Test the image in qemu
mkosi qemu
# Find the /dev device for the USB key
lsblk
# Burn the image to USB key /dev/sdX
# THIS WILL ERASE THE CONTENT OF YOUR KEY
mkosi burn /dev/sdX
# Or manually with dd:
sudo dd if=chipsec_check_*.raw of=/dev/sdX bs=4M status=progress
```

The USB key needs to be at least 8GB large.

## Usage

[screenshots of each step under QEMU](images/qemu-audit.md)

1. In the UEFI configuration menu (skip if using `mkosi qemu`):
    - Backup settings to USB key before changing anything (if available)
    - Boot: always on the USB key (disable `FastBoot` and tweak `Boot Order`)
    - Secure Boot: enable Microsoft UEFI third-party key (`Microsoft UEFI CA 2023`)
    - Save and reboot
2. The shim shows an error: "Verification failed: (0x1A) Security Violation".
   This is because systemd signed with our own keys, and we need to enroll
   them. Press OK, then Enter again within 8 seconds to enroll a key.
3. Select "Enroll key from disk" > "EFI" > "mkosi.der" > "Continue" > "Yes" > "Reboot".
4. In systemd-boot menu, press Enter to load the first Fedora entry. You end up automatically in a root shell.
5. Start the audit: `fwaudit init` then `fwaudit next` multiple times to run each step in turn.
    - Once you get more used to the tool, you can also use `fwaudit run` to run all the steps at once.
    - If a step fails (eg. `collect-fwupd` in QEMU), you can use `fwaudit skip` to skip it, then `fwaudit run` again.
    - Some steps can be slow, go grab a coffee.
6. After the step `prepare-custom-keys-switch`, you need to `reboot` and follow the instructions carefully:
    1. You are first taken into UEFI configuration menu where you need to select "Import Custom Keys" (or a similar option to get into Setup Mode)
        - In QEMU, "EFI Firmware Setup" > "Device Manager" > "Secure Boot Configuration" > "Secure Boot Mode: Custom Mode", then "Custom Secure Boot Options" > "PK Options" > "Y".
    2. You are then taken to the MOK Manager to reset the MOK: you need to press a key within 8 seconds, and then "Reset MOK" > "Yes" > "Password: root" > "Reboot".
7. Once you land again into the Fedora root shell, `fwaudit run`. The step `finish-custom-keys-switch` will ask you to `reboot`.
8. Upon reboot, do *not* press any key during the 15-second countdown; let systemd-boot enroll the Secure Boot keys automatically.
    - (There is no countdown if you use QEMU.)
9. Upon yet another (automatic) reboot you land in the systemd-boot menu:
    - Test that "UEFI Shell (unsigned)" **fails** to load.
    - Then load the first Fedora entry.
10. Once you reach the Fedora root shell, finish the audit with `fwaudit run`.
11. Generate a report: `fwaudit report` and `poweroff` to shutdown.
12. Plug the key in another computer and analyse the results stored in the `/SRV` FAT-32 partition.
    - You can also regenerate the report offline with `scripts/fwaudit report /run/media/${USER}/SRV --policy custom_config/policy/fwaudit.json`

## Tips

- Sometimes, mkosi builds get in a confused state and it helps to restart from a clean state. If you want to erase every build artifact and restart from scratch (**including the Secure Boot keys**), run: `git clean -ffdx`.
- To debug build issues: `mkosi -i --debug --debug-shell build`
- Do not run `mkosi build` as root, it will probably break the build.

From the chipsec-check live distribution:
- To load a US QWERTY keyboard: `localectl set-keymap us`, or `loadkeys us` if using fbcon/recovery shell (defaults to French)
- If you feel confident after performing the audit sequence several times, you can `fwaudit run --auto-reboot` to issue reboots automatically. You still need to perform the manual actions to enable Setup Mode and Reset MOK.
- If you have trouble during Linux boot, try the `(tty9 debug)` boot entry, and switch to virtual console 9 for a root shell.
- Kernel messages in the console are disabled automatically by `/root/.profile`. If you want them back, `dmesg -E`.
