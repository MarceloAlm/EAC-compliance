# Arch Linux Guide: Secure Boot, TPM 2.0, and CachyOS Signed Kernel for EAC Linux v2

[![Arch Linux](https://img.shields.io/badge/Arch%20Linux-Kernel%206.x%2F7.x-1793d1?logo=arch-linux&logoColor=white)](https://archlinux.org/)
[![CachyOS EAC](https://img.shields.io/badge/CachyOS-linux--cachyos--eac-00a896?logo=linux&logoColor=white)](https://wiki.cachyos.org/configuration/easy_anti_cheat/)
[![Secure Boot](https://img.shields.io/badge/UEFI-Secure%20Boot%20Enabled-success?logo=linux&logoColor=white)](https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot)
[![Lockdown](https://img.shields.io/badge/Kernel%20Lockdown-integrity-blue)](https://docs.kernel.org/admin-guide/module-signing.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> [!NOTE]
> Read this document in Portuguese: **[Português (Brasil)](README.pt-BR.md)**  
> Also check out the companion security guide: **[Hardening & CIS Benchmark Guide](HARDENING.md)**

This document records the configurations, official references, and complete step-by-step instructions to deploy and maintain an **Arch Linux** system in full compliance with the strict requirements of **Easy Anti-Cheat (EAC) Linux v2** using the official pre-signed CachyOS kernel (**`linux-cachyos-eac`**) and signed **`systemd-boot`**, while keeping the standard Arch kernel (`linux`) intact for daily use (hibernation, VirtualBox/DKMS, and productivity).

> [!IMPORTANT]
> **Why `linux-cachyos-eac` instead of local MOK keys?**
> To prevent cheats from signing malicious modules with self-generated keys, Epic Games maintains a **closed list of recognized public keys** (*Well-Known Key List*) and **does not accept locally user-generated MOK keys**. CachyOS maintains an official Certificate Authority (`CachyOS EAC CA`) recognized by EAC Linux v2 and distributes the `linux-cachyos-eac` kernel + pre-compiled modules (`linux-cachyos-eac-nvidia-open`) + `systemd-boot-cachyos-signed` directly in its `[cachyos]` repository.

---

## Table of Contents

- [1. Easy Anti-Cheat Linux v2 Technical Requirements](#1-easy-anti-cheat-linux-v2-technical-requirements)
  - [1.1. Defense Vector Matrix & Practical System Restrictions](#11-defense-vector-matrix--practical-system-restrictions)
- [2. Dual-Boot Architecture on Arch Linux (Daily Use vs. EAC v2)](#2-dual-boot-architecture-on-arch-linux-daily-use-vs-eac-v2)
- [3. Manual Step-by-Step Implementation (Without `eac-setup`)](#3-manual-step-by-step-implementation-without-eac-setup)
  - [Phase 0: Compatibility Pre-Check (Read-Only)](#phase-0-compatibility-pre-check-read-only)
  - [Phase 1: Base Secure Boot with `sbctl` (Default UKI Only)](#phase-1-base-secure-boot-with-sbctl-default-uki-only)
  - [Phase 2: Add Only the `[cachyos]` Repository on Arch Linux](#phase-2-add-only-the-cachyos-repository-on-arch-linux)
  - [Phase 3: Install EAC Kernel, Signed Bootloader, and NVIDIA Driver](#phase-3-install-eac-kernel-signed-bootloader-and-nvidia-driver)
  - [Phase 4: Manually Configure the EAC Entry and Protect Signatures](#phase-4-manually-configure-the-eac-entry-and-protect-signatures)
  - [Phase 5: Enroll `CachyOS EAC CA` in UEFI and Ensure Secure Boot is Active](#phase-5-enroll-cachyos-eac-ca-in-uefi-and-ensure-secure-boot-is-active)
  - [Optional Alternative: Automation with `cachyos-settings` (`eac-setup`)](#optional-alternative-automation-with-cachyos-settings-eac-setup)
- [4. Automated Direct Kernel Auditor (`check-eac-compliance.sh`)](#4-automated-direct-kernel-auditor-check-eac-compliancesh)
- [5. Post-Boot Verification Guide](#5-post-boot-verification-guide)
- [6. Maintenance and Updates](#6-maintenance-and-updates)
- [7. Official References](#7-official-references)
- [License](#license)

---

## 1. Easy Anti-Cheat Linux v2 Technical Requirements

EAC Linux v2 replaces invasive ring-0 drivers with an on-demand **`systemd`** service coupled with **`eBPF`** programs, requiring a strict chain of trust across the operating system:

1. **UEFI [Secure Boot](https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot) Enabled** in User Mode (`SetupMode = 0`) with recognized keys (`CachyOS EAC CA` + Microsoft).
2. **TPM 2.0 & Measured Boot** operational with an active SHA-256 bank.
3. **Cryptographically Signed Kernel, Bootloader, and Modules** (`module.sig_enforce=1`).
4. **Kernel Lockdown in `integrity` Mode** (`/sys/kernel/security/lockdown` set to `[integrity]`), blocking kernel-space modifications even by the `root` user.
5. **`kexec` Disabled** (`kernel.kexec_load_disabled = 1`), preventing injection of unverified kernels via RAM.
6. **IOMMU Enabled** (Intel VT-d with `intel_iommu=on iommu.passthrough=0`, or AMD-Vi equivalent), blocking DMA attacks from physical peripherals.
7. **LSM BPF Enabled** (`lsm=landlock,lockdown,yama,integrity,bpf`), allowing the anti-cheat integrity probes to be audited via the Security Module.

### 1.1. Defense Vector Matrix & Practical System Restrictions

| # | Technical Requirement | EAC Defense Vector | Practical System Consequence |
| :--- | :--- | :--- | :--- |
| **1** | **UEFI Secure Boot** (`SetupMode = 0`) | Prevents loading tampered bootloaders, kernels, or EFI binaries before the OS starts. | **Unsigned binaries fail to boot.** Live USBs without a recognized signature trigger `Security Violation`. |
| **2** | **TPM 2.0 & Measured Boot** (PCRs) | Audits changes to firmware, BIOS, bootloader, and `cmdline`. | **TPM-bound LUKS is sensitive:** BIOS updates or `cmdline` changes alter PCRs. |
| **3** | **Module Signing** (`module.sig_enforce=1`) | Blocks injection of unsigned drivers into Ring-0. | **DKMS does not work on the EAC kernel.** Use the pre-compiled packages (`linux-cachyos-eac-nvidia-open`); keep VirtualBox/DKMS on the standard `linux` kernel. |
| **4** | **Kernel Lockdown** (`[integrity]`) | Isolates kernel memory from user space (even `root`). | **Hibernation blocked** in the EAC boot; MSR writes blocked (prevents software undervolting); `debugfs` restricted. |
| **5** | **`kexec` Disabled** (`kexec_load_disabled = 1`) | Prevents hot-jumping between kernels in RAM without going through UEFI. | **`systemctl kexec` disabled.** Kernel switches require a full hardware reboot. |
| **6** | **IOMMU Isolation** (`intel_iommu=on iommu.passthrough=0`) | Mitigates DMA attacks via PCIe / Thunderbolt hardware. | DMA traffic is filtered by IOMMU hardware. |
| **7** | **LSM BPF Enabled** (`bpf`) | Allows EAC to inspect and veto syscalls via eBPF. | Memory debuggers (GDB, Cheat Engine via Proton) are blocked when inspecting the game. |

---

## 2. Dual-Boot Architecture on Arch Linux (Daily Use vs. EAC v2)

By keeping both kernels side by side, you avoid all Lockdown restrictions in day-to-day usage:

| Profile | Boot Entry | Kernel | NVIDIA Driver | Features |
| :--- | :--- | :--- | :--- | :--- |
| **Desktop / Work (Default)** | `/boot/EFI/Linux/arch-linux.efi` (UKI signed by `sbctl`) | `linux` (official Arch) | `nvidia-open` | Hibernation (`resume=`), VirtualBox (`virtualbox-host-dkms`), undervolting |
| **Gaming / EAC Linux v2** | `/boot/loader/entries/cachyos-eac.conf` | `linux-cachyos-eac` (signed by CachyOS) | `linux-cachyos-eac-nvidia-open` | `lockdown=integrity`, `module.sig_enforce=1`, `CachyOS EAC CA`, 100% EAC v2 compliant |

---

## 3. Manual Step-by-Step Implementation (Without `eac-setup`)

> [!NOTE]
> **Bootloader Scope (UKI + `systemd-boot`):** This guide is specifically written and tested for setups using a **Unified Kernel Image (UKI)** (`/boot/EFI/Linux/arch-linux.efi`) for the standard Arch kernel and **`systemd-boot`** as the boot manager (with the ESP mounted at `/boot`). Other bootloaders such as **GRUB** or **rEFInd** have not been tested and are not covered by this walkthrough.

### Phase 0: Compatibility Pre-Check (Read-Only)

Before modifying any files or packages on the system, run the read-only block below to confirm this installation meets all prerequisites through the end of the guide:

```bash
echo "=== 1. UEFI ==="
[ -d /sys/firmware/efi/efivars ] && echo "OK: UEFI active" || echo "BLOCKER: System is in Legacy/BIOS mode"

echo "=== 2. TPM 2.0 ==="
tpm_ver=$(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null || echo "missing")
[ "$tpm_ver" = "2" ] && echo "OK: TPM 2.0 detected" || echo "BLOCKER: TPM 2.0 not detected (value: $tpm_ver)"

echo "=== 3. ESP and Free Space on /boot ==="
esp=$(bootctl --print-esp-path 2>/dev/null || echo "not detected")
echo "ESP: $esp (expected: /boot)"
df -h /boot

echo "=== 4. Default UKI ==="
ls -lh /boot/EFI/Linux/arch-linux.efi 2>/dev/null || echo "WARNING: Default UKI not found (configure before Phase 1)"

echo "=== 5. NTP Clock ==="
timedatectl status | grep -E "System clock|NTP"

echo "=== 6. IOMMU (VT-d / AMD-Vi) ==="
ls /sys/kernel/iommu_groups 2>/dev/null | head -n 5
echo "Total IOMMU groups: $(ls /sys/kernel/iommu_groups 2>/dev/null | wc -l)"

echo "=== 7. sbctl / Secure Boot Status ==="
sudo sbctl status 2>/dev/null || echo "INFO: sbctl not installed yet (will be installed in Phase 1)"

echo "=== 8. GPU and NVIDIA/DKMS Packages ==="
lspci | grep -iE "VGA|3D"
pacman -Q linux nvidia-open 2>/dev/null || true
pacman -Qsq 'nvidia.*dkms' || echo "No NVIDIA DKMS package installed"
```

**How to interpret before proceeding:**
- **Hard blockers (stop and fix in BIOS/install first):** missing `UEFI` (Legacy/BIOS) or missing/disabled `TPM 2.0` in BIOS.
- **Checks before Phases 1/3/4:** if `ESP` is not `/boot`, adjust Phase 4 paths; if `Total IOMMU groups` is `0`, enable **VT-d** (Intel) or **AMD-Vi / IOMMU** (AMD) in BIOS (or confirm they appear once Phase 4 kernel parameters are active); if `/boot` has less than ~200 MiB free, free up space before Phase 3.
- **Phase 5 shortcut:** if `sudo sbctl status` already shows `Secure Boot: ✓ Enabled` and `Installed: ✓`, you can use **Option A** (without *Setup Mode*).

---

### Phase 1: Base Secure Boot with `sbctl` (Default UKI Only)

Refer to the official [ArchWiki: sbctl](https://wiki.archlinux.org/title/Sbctl) guide:

1. **Install `sbctl` and create your local keys** (if you haven't already):
   ```bash
   sudo pacman -S sbctl
   sudo sbctl create-keys
   ```

2. **Sign only your default UKI (`/boot/EFI/Linux/arch-linux.efi`) with `sbctl`:**
   *(Prerequisite: confirm `/boot/EFI/Linux/arch-linux.efi` exists via `ls -la /boot/EFI/Linux/arch-linux.efi`. On fresh Arch installs not yet using UKI, configure `default_uki="/boot/EFI/Linux/arch-linux.efi"` in `/etc/mkinitcpio.d/linux.preset` + `/etc/kernel/cmdline` and run `sudo mkinitcpio -P` per [ArchWiki: Unified Kernel Image](https://wiki.archlinux.org/title/Unified_kernel_image) before signing).*
   ```bash
   sudo sbctl sign -s /boot/EFI/Linux/arch-linux.efi
   ```
   > [!IMPORTANT]
   > **Do not** add `/boot/EFI/systemd/systemd-bootx64.efi`, `/boot/EFI/BOOT/BOOTX64.EFI`, or `/boot/vmlinuz-linux-cachyos-eac` to the `sbctl` database. Those files will use the official **CachyOS EAC CA** signature (installed in Phase 3). If `sbctl` re-signs them with your local key, EAC verification will fail.

---

### Phase 2: Add Only the `[cachyos]` Repository on Arch Linux

To keep your system **pure Arch Linux** (without adding `*-v3`/`*-v4` repositories and without replacing base Arch packages with CachyOS builds), **manually** install the GPG key, mirrorlist, and `[cachyos]` block at the end of `/etc/pacman.conf`:

1. **Import and locally sign the official CachyOS GPG key (and verify before continuing):**
   *(On a fresh Arch install, ensure your clock is synced with `timedatectl status` and that `sudo pacman-key --init && sudo pacman-key --populate archlinux` has already been run).*
   ```bash
   sudo pacman-key --recv-keys F3B607488DB35A47 --keyserver hkps://keyserver.ubuntu.com
   sudo pacman-key --lsign-key F3B607488DB35A47
   sudo pacman-key --list-keys F3B607488DB35A47
   ```
   > [!NOTE]
   > Confirm in the `--list-keys` output that `F3B607488DB35A47` shows a trusted level (`[  full  ]` or `[ultimate]`). If `hkps://keyserver.ubuntu.com` fails, try `hkps://keys.openpgp.org`.

2. **Resolve the current versioned filenames, validate the files, and install only `cachyos-keyring` and `cachyos-mirrorlist`:**
   > [!WARNING]
   > Do **not** use the automated `cachyos-repo.sh` script (it adds `*-v3`/`*-v4` repositories and replaces base Arch packages). Also do **not** pass unversioned URLs (`*-any.pkg.tar.zst`): `mirror.cachyos.org` returns an HTTP 200 HTML page for nonexistent paths, causing `pacman -U` to fail with a signature/corrupted package error.

   Run the block below (safe both for a clean run and for anyone who tried earlier and hit the signature error):
   ```bash
   # Remove any leftover HTML files from older unversioned attempts (harmless if absent)
   sudo rm -f /var/cache/pacman/pkg/cachyos-keyring-any.pkg.tar.zst* \
              /var/cache/pacman/pkg/cachyos-mirrorlist-any.pkg.tar.zst*

   REPO_URL="https://mirror.cachyos.org/repo/x86_64/cachyos"
   INDEX=$(curl -fsSL "$REPO_URL/")
   KEYRING_PKG=$(printf '%s\n' "$INDEX" | grep -oE 'cachyos-keyring-[^"<> ]+-any\.pkg\.tar\.zst' | head -n1)
   MIRROR_PKG=$(printf '%s\n' "$INDEX" | grep -oE 'cachyos-mirrorlist-[^"<> ]+-any\.pkg\.tar\.zst' | head -n1)

   OK=1
   for pkg in "$KEYRING_PKG" "$MIRROR_PKG"; do
     if [ -z "$pkg" ]; then
       echo "ERROR: package not found in index"; OK=0; break
     fi
     for ext in "" ".sig"; do
       ctype=$(curl -fsSIL "$REPO_URL/$pkg$ext" | awk 'tolower($1)=="content-type:" {ct=tolower($2)} END {print ct}' | tr -d '\r')
       if [ -z "$ctype" ] || [ "$ctype" = "text/html" ]; then
         echo "ERROR: $pkg$ext invalid on server (content-type: ${ctype:-empty})"; OK=0; break 2
       fi
     done
     echo "OK: $pkg and $pkg.sig validated"
   done

   if [ "$OK" -eq 1 ]; then
     sudo pacman -U --needed "$REPO_URL/$KEYRING_PKG" "$REPO_URL/$MIRROR_PKG"
   fi
   ```

3. **Add only `[cachyos]` at the end of `/etc/pacman.conf` (`sudo nano /etc/pacman.conf` or `sudo vim /etc/pacman.conf`), below `[core]`, `[extra]`, and `[multilib]`:**
   ```ini
   [cachyos]
   Include = /etc/pacman.d/cachyos-mirrorlist
   ```

4. **Sync and update the package database:**
   ```bash
   sudo pacman -Syu
   ```

---

### Phase 3: Install EAC Kernel, Signed Bootloader, and NVIDIA Driver

1. **Check NVIDIA/DKMS packages and the standard kernel with `pacman` (for NVIDIA GPUs only):**
   ```bash
   pacman -Q linux nvidia-open 2>/dev/null || true
   pacman -Qsq 'nvidia.*dkms' || true
   ```
   - **DKMS conflict (`NVIDIA-MODULE`):** if the second command lists `nvidia-open-dkms`, `nvidia-dkms`, or `nvidia-580xx-dkms`, remove the DKMS package before proceeding (see details in [Section 6](#6-maintenance-and-updates)).
   - **Driver on the standard `linux` kernel:** if `linux` is installed and `nvidia-open` is not, add `nvidia-open` to the next step **only** if you also need the NVIDIA driver on the standard `linux` kernel.

2. **Install the required packages from Arch and `[cachyos]`:**
   ```bash
   sudo pacman -S sbsigntools tpm2-tools efibootmgr \
     cachyos-eac-signing-key linux-cachyos-eac systemd-boot-cachyos-signed \
     linux-cachyos-eac-nvidia-open
   ```
   *(For Turing or newer NVIDIA GPUs — GTX 16xx / RTX 20xx+ — use `linux-cachyos-eac-nvidia-open`. For Maxwell/Pascal/Volta, use `linux-cachyos-eac-nvidia-580xx`. On **AMD or Intel** GPUs, omit the NVIDIA packages).*

---

### Phase 4: Manually Configure the EAC Entry and Protect Signatures

> [!IMPORTANT]
> **ESP path prerequisite:** The commands below assume the EFI System Partition (ESP) is mounted at `/boot`. Confirm beforehand with `bootctl --print-esp-path` — if it returns `/efi` or `/boot/efi`, adjust `/boot/EFI/...` and `/boot/loader/...` paths accordingly.

1. **Initialize `systemd-boot` on the ESP and ensure `sbctl` does not manage CachyOS-signed binaries:**
   Run `bootctl install` first so `/boot/EFI/systemd/`, `/boot/EFI/BOOT/`, and `/boot/loader/entries/` are guaranteed to exist (including on fresh installs or migrations from another bootloader), remove any old `sbctl` tracking, and ensure both EFI binaries on the ESP carry the official CachyOS signature:
   ```bash
   sudo bootctl install
   sudo sbctl remove-file /boot/EFI/BOOT/BOOTX64.EFI 2>/dev/null || true
   sudo sbctl remove-file /boot/EFI/systemd/systemd-bootx64.efi 2>/dev/null || true
   sudo sbctl remove-file /boot/vmlinuz-linux-cachyos-eac 2>/dev/null || true

   sudo cp -f /usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed /boot/EFI/systemd/systemd-bootx64.efi
   sudo cp -f /usr/lib/systemd/boot/efi/systemd-bootx64.efi.signed /boot/EFI/BOOT/BOOTX64.EFI
   ```

2. **Check the current `cmdline`, the root partition `PARTUUID`, and create `/boot/loader/entries/cachyos-eac.conf`:**
   Before creating the EAC entry, inspect the parameters already used by your default kernel (such as `root=`, `rootfstype=`, `rootflags=` for Btrfs, etc.) and the GPT identifier of your root partition (`/`):
   ```bash
   cat /proc/cmdline
   cat /etc/kernel/cmdline 2>/dev/null || true
   cat /etc/cmdline.d/*.conf 2>/dev/null || true
   lsblk -o NAME,FSTYPE,LABEL,PARTUUID,MOUNTPOINTS
   ```
   > [!TIP]
   > **Concatenation strategy (same approach as `eac-setup`):** copy the base line obtained above (removing `initrd=...`, if present, and hibernation parameters `resume=` / `resume_offset=`) and **append** the EAC parameter block for your CPU at the end:
   > - **Intel CPU:** `lockdown=integrity lsm=landlock,lockdown,yama,integrity,bpf iommu.passthrough=0 intel_iommu=on module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1`
   > - **AMD CPU:** `lockdown=integrity lsm=landlock,lockdown,yama,integrity,bpf iommu.passthrough=0 amd_iommu=on module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1`
   >
   > In the Linux kernel, when conflicting parameters appear on the command line, **the last occurrence wins**, ensuring EAC requirements override any earlier settings from your base `cmdline`.

   Create `/boot/loader/entries/cachyos-eac.conf` preferably using the **concatenation above** (preserving Btrfs `rootflags=subvol=@`, LUKS `cryptdevice=`/`rd.luks.name=`, etc.). The templates below are only a reference for **unencrypted ext4** (replace `<YOUR-ROOT-PARTUUID>` with the actual value from `lsblk` and adjust `rootfstype=`/`rootflags=` if using `btrfs` or another filesystem):

   - **NVIDIA** *(Intel CPU; replace `intel_iommu=on` with `amd_iommu=on` on AMD CPUs)*:
     ```bash
     cat << 'EOF' | sudo tee /boot/loader/entries/cachyos-eac.conf
     title   CachyOS (EAC)
     linux   /vmlinuz-linux-cachyos-eac
     initrd  /initramfs-linux-cachyos-eac.img
     options root=PARTUUID=<YOUR-ROOT-PARTUUID> rw rootfstype=ext4 zswap.enabled=0 quiet splash nvidia_drm.modeset=1 lockdown=integrity lsm=landlock,lockdown,yama,integrity,bpf iommu.passthrough=0 intel_iommu=on module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1
     EOF
     ```

   - **AMD** *(AMD CPU/GPU; replace `amd_iommu=on` with `intel_iommu=on` on Intel CPUs)*:
     ```bash
     cat << 'EOF' | sudo tee /boot/loader/entries/cachyos-eac.conf
     title   CachyOS (EAC)
     linux   /vmlinuz-linux-cachyos-eac
     initrd  /initramfs-linux-cachyos-eac.img
     options root=PARTUUID=<YOUR-ROOT-PARTUUID> rw rootfstype=ext4 zswap.enabled=0 quiet splash lockdown=integrity lsm=landlock,lockdown,yama,integrity,bpf iommu.passthrough=0 amd_iommu=on module.sig_enforce=1 sysctl.kernel.kexec_load_disabled=1
     EOF
     ```

3. **Verify the official signatures on the kernel and ESP bootloaders:**
   ```bash
   sudo sbverify --list /boot/vmlinuz-linux-cachyos-eac
   sudo sbverify --list /boot/EFI/systemd/systemd-bootx64.efi
   sudo sbverify --list /boot/EFI/BOOT/BOOTX64.EFI
   ```
   *(All three should display `subject: /CN=CachyOS EAC Signing ...` issued by `issuer: /CN=CachyOS EAC CA/O=CachyOS`).*

#### Summary of EAC Options and Precedence (*Last-Wins*)

When appended to the end of the `cmdline`, the EAC parameters **override or invalidate** earlier options from your default boot (for details on defense vectors and practical system restrictions, see [Section 1.1](#11-defense-vector-matrix--practical-system-restrictions)):

| EAC Option (appended) | What it overrides / invalidates |
|---|---|
| `iommu.passthrough=0` | `iommu=pt` (`iommu.passthrough=1`) |
| `intel_iommu=on` / `amd_iommu=on` | `intel_iommu=off` / `amd_iommu=off` |
| `lsm=landlock,lockdown,yama,integrity,bpf` | Any earlier `lsm=` list |
| `lockdown=integrity` | `lockdown=none` and hibernation parameters (`resume=` / `resume_offset=`) |
| `module.sig_enforce=1` | `module.sig_enforce=0` (unsigned/DKMS modules) |
| `sysctl.kernel.kexec_load_disabled=1` | Default allowing `systemctl kexec` |

---

### Phase 5: Enroll `CachyOS EAC CA` in UEFI and Ensure Secure Boot is Active

Choose **one** of the two options below depending on your system's current state:

#### Option A: Secure Boot already active with `sbctl` keys (without *Setup Mode*)

If you **already have Secure Boot enabled and working on Arch with `sbctl`** (`Secure Boot: ✓ Enabled`, `Setup Mode: ✗ Disabled`, and `Installed: ✓` in `sudo sbctl status`), you do not need to clear keys in BIOS or enter *Setup Mode*. Since you own the `sbctl` **`KEK`** private key, you can append (`-a`) the `CachyOS EAC CA` certificate directly to the UEFI `db` database:

> [!NOTE]
> This option only works if `sbctl`'s own `KEK` is already enrolled in UEFI. If Secure Boot is currently active using only factory/Microsoft keys, follow **Option B**.

```bash
sudo pacman -S --needed efitools
WORK_DIR=$(mktemp -d)
GUID=$(sudo cat /var/lib/sbctl/GUID)
sudo cert-to-efi-sig-list -g "$GUID" \
  /usr/share/cachyos-eac/cachyos-eac-ca.crt \
  "$WORK_DIR/cachyos-eac-ca.esl"
sudo sign-efi-sig-list -a \
  -g "$GUID" \
  -k /var/lib/sbctl/keys/KEK/KEK.key \
  -c /var/lib/sbctl/keys/KEK/KEK.pem \
  db "$WORK_DIR/cachyos-eac-ca.esl" "$WORK_DIR/cachyos-eac-ca.auth"
sudo efi-updatevar -a -f "$WORK_DIR/cachyos-eac-ca.auth" db
rm -rf "$WORK_DIR"
```

Then skip straight to **Step 3** below to confirm `CachyOS EAC CA` appears in `DB`.

#### Option B: Fresh install or no `sbctl` `KEK` enrolled yet (via *Setup Mode*)

1. **Put the BIOS/UEFI into *Setup Mode*:**
   Reboot directly into firmware setup:
   ```bash
   systemctl reboot --firmware-setup
   ```
   In BIOS/UEFI, go to **Security → Secure Boot**, select the option to clear/reset keys (*Reset to Setup Mode* / *Clear Secure Boot Keys*), save, and boot into Arch Linux.

2. **Confirm `Installed: ✓`, `Setup Mode: Enabled`, and enroll keys:**
   ```bash
   sudo sbctl status
   sudo ls -la /var/lib/sbctl/keys/custom/db/
   sudo sbctl enroll-keys --microsoft --custom
   ```
   *(If `Installed` shows `✗`, run `sudo sbctl create-keys` from Phase 1 before enrolling; if `/var/lib/sbctl/keys/custom/db/` does not exist, confirm `cachyos-eac-signing-key` was installed in Phase 3).*
   - `--microsoft`: **mandatory** for GPU Option ROMs (NVIDIA/laptops) and Windows dual-boot.
   - `--custom`: boolean flag that automatically reads extra certificates from `/var/lib/sbctl/keys/custom/db/` (where the `cachyos-eac-signing-key` package places the `CachyOS EAC CA` certificate, alongside `/usr/share/cachyos-eac/cachyos-eac-ca.crt`) and enrolls them into the UEFI `db` database together with your `sbctl` keys (`/var/lib/sbctl/keys/{PK,KEK,db}/`).

---

3. **Verify that the keys were loaded into UEFI (applies to Option A and B):**
   ```bash
   sudo sbctl list-enrolled-keys
   ```
   Confirm that `DB:` lists your `Database Key`, Microsoft certificates, and **`CachyOS EAC CA`**. Alternatives without `sbctl`: `mokutil --db` or `efi-readvar -v db`. *(Duplicate entries in `DB` do not break validation; you only need to clear keys in BIOS and re-enroll once if your motherboard reports a *Secure Boot Violation*).*

4. **Enable Secure Boot in BIOS/UEFI (only if you followed Option B):**
   Reboot into BIOS/UEFI again (`systemctl reboot --firmware-setup`), set **Secure Boot → Enabled**, save, and exit.

---

### Optional Alternative: Automation with `cachyos-settings` (`eac-setup`)

If you prefer to automate Phases 4 and 5 instead of creating `/boot/loader/entries/cachyos-eac.conf` manually, CachyOS provides the `eac-setup` and `eac-status` utilities in the **optional** `cachyos-settings` package:

```bash
sudo pacman -S cachyos-settings
sudo eac-setup
```

> [!NOTE]
> The `cachyos-settings` package installs and enables additional services (`ananicy-cpp`, `systemd-oomd`, `cachyos-iw-set-regdomain`) and CachyOS-specific sysctls. Once setup is complete, you can disable those services or even remove `cachyos-settings` (`sudo pacman -Rns cachyos-settings`) while keeping `/boot/loader/entries/cachyos-eac.conf` working normally.

---

## 4. Automated Direct Kernel Auditor (`check-eac-compliance.sh`)

After booting into the **`CachyOS (EAC)`** entry, run the auditor script included in this repository ([`check-eac-compliance.sh`](check-eac-compliance.sh)) to directly verify kernel interfaces and signatures:

```bash
chmod +x check-eac-compliance.sh
sudo ./check-eac-compliance.sh
```

### Audited Interfaces and Signatures:

| Target | Source / Interface | Pass Criterion |
|---|---|---|
| **Secure Boot** | `/sys/firmware/efi/efivars/SecureBoot-*` | 5th byte == `0x01` |
| **Setup Mode** | `/sys/firmware/efi/efivars/SetupMode-*` | 5th byte == `0x00` (User Mode active) |
| **TPM 2.0** | `/sys/class/tpm/tpm0/tpm_version_major` | Reports version `2` |
| **Measured Boot** | `/sys/kernel/security/tpm0/binary_bios_measurements` | Event log > 0 bytes |
| **Kernel Lockdown** | `/sys/kernel/security/lockdown` | Contains `[integrity]` |
| **kexec Lock** | `/proc/sys/kernel/kexec_load_disabled` | Equal to `1` |
| **IOMMU Groups** | `/sys/kernel/iommu_groups` | Group count > 0 |
| **LSM BPF** | `/sys/kernel/security/lsm` | Contains `bpf` |
| **EFI Signature** | `sbverify --list` (`/boot/vmlinuz-linux-cachyos-eac` & `systemd-bootx64.efi`) | Signed by `CachyOS EAC CA` |
| **module.sig_enforce** | `/sys/module/module/parameters/sig_enforce` | Equal to `Y` |
| **Kernel Keys** | `/proc/keys` | Asymmetric keys active in kernel |
| **Loaded Modules** | `/proc/modules` + `modinfo` | 100% of loaded modules signed |
| **Kernel Taint** | `/proc/sys/kernel/tainted` | Bit 13 (`8192` - Unsigned) is `0`; Bit 12 (`4096` - OOT) allowed |
| **Active Cmdline** | `/proc/cmdline` | Contains `lockdown=integrity` and `intel_iommu=on` |

---

## 5. Post-Boot Verification Guide

To reboot directly into the EAC entry from the terminal (without holding **Spacebar** at boot):

```bash
sudo bootctl set-oneshot cachyos-eac.conf && systemctl reboot
```

Inside the EAC session, you can run targeted checks:

| Metric | Direct Audit Command | Expected Output |
|---|---|---|
| **Full Auditor** | `sudo ./check-eac-compliance.sh` | `100% PASS` (`0 FAIL`, `0 WARN`) |
| **Optional CachyOS Validator** | `sudo eac-status` *(if `cachyos-settings` installed)* | All `[ OK ]` |
| **Lockdown Status** | `cat /sys/kernel/security/lockdown` | `none [integrity] confidentiality` |
| **kexec Disabled** | `cat /proc/sys/kernel/kexec_load_disabled` | `1` |
| **Module Signing** | `modinfo -F signer nvidia` *(or `drm`)* | `Build time autogenerated kernel key` |
| **EFI Signatures** | `sbverify --list /boot/vmlinuz-linux-cachyos-eac` | Signed by `CachyOS EAC Signing ...` / `CachyOS EAC CA` |
| **UEFI Keys (`db`)** | `sudo sbctl list-enrolled-keys` | Contains `Database Key`, Microsoft, and `CachyOS EAC CA` |
| **Kernel Keys** | `sudo cat /proc/keys` | Asymmetric keys active in kernel keyring (`.platform` / `.builtin_trusted_keys`) |
| **Kernel Taint** | `cat /proc/sys/kernel/tainted` | `4096` (out-of-tree open module) or `0` (clean) |
| **NVIDIA 3D Driver** | `nvidia-smi` | GPU operational on Wayland/X11 |

---

## 6. Maintenance and Updates

1. **Normal updates (`sudo pacman -Syu`):**
   - When `linux` or `mkinitcpio` updates, the default UKI `/boot/EFI/Linux/arch-linux.efi` is automatically rebuilt and signed by the `sbctl` hook.
   - When `linux-cachyos-eac` or `systemd-boot-cachyos-signed` updates, the packages' own hooks update `initramfs-linux-cachyos-eac.img` and the signed `systemd-boot` without manual intervention.
2. **NVIDIA driver synchronization and conflicts (`nvidia-open` / DKMS / `580xx`):**
   - **Version synchronization:** `nvidia-open` (Arch `extra`) and `linux-cachyos-eac-nvidia-open` (`cachyos`) share the same userspace `nvidia-utils`. If one repository publishes a new driver version before the other, wait for them to sync before running `pacman -Syu`.
   - **DKMS package conflicts (`NVIDIA-MODULE`):** `linux-cachyos-eac-nvidia-open` and `linux-cachyos-eac-nvidia-580xx` declare `Provides: NVIDIA-MODULE`, whereas DKMS packages (`nvidia-open-dkms` and `nvidia-580xx-dkms`) declare `Conflicts: NVIDIA-MODULE`. Therefore, do **not** install `nvidia-open-dkms` or `nvidia-580xx-dkms` alongside the EAC driver:
     - For modern GPUs (`nvidia-open`): keep the pre-built `extra/nvidia-open` package for the standard `linux` kernel (it only conflicts with `nvidia`, not `NVIDIA-MODULE`).
     - For legacy GPUs (`580xx`, e.g., GTX 10xx): since there is no pre-built `nvidia-580xx` package for the standard Arch `linux` kernel, either create a second boot entry for `linux-cachyos-eac` **without** the EAC parameters (`lockdown=integrity`, `module.sig_enforce=1`, etc.) for daily use, or install `linux-cachyos` + `linux-cachyos-nvidia-580xx` (both pre-built).
3. **Never run `sbctl sign-all` including EAC binaries:**
   Because `/boot/vmlinuz-linux-cachyos-eac`, `/boot/EFI/systemd/systemd-bootx64.efi`, and `/boot/EFI/BOOT/BOOTX64.EFI` are **not** registered in `/var/lib/sbctl/files.json`, the `zz-sbctl.hook` leaves them untouched.

---

## 7. Official References

* [CachyOS Wiki: Easy Anti-Cheat (Linux v2)](https://wiki.cachyos.org/configuration/easy_anti_cheat/)
* [CachyOS Wiki: Optimized Repositories](https://wiki.cachyos.org/configuration/optimized_repositories/)
* [GitHub: CachyOS Linux Kernel (`linux-cachyos-eac`)](https://github.com/CachyOS/linux-cachyos)
* [GitHub: CachyOS-Settings (`eac-setup` / `eac-status`)](https://github.com/CachyOS/CachyOS-Settings)
* [Introducing Easy Anti-Cheat Linux v2 - Epic Online Services](https://onlineservices.epicgames.com/news/introducing-easy-anti-cheat-linux-v2)
* [ArchWiki: Unified Extensible Firmware Interface/Secure Boot](https://wiki.archlinux.org/title/Unified_Extensible_Firmware_Interface/Secure_Boot)
* [ArchWiki: sbctl](https://wiki.archlinux.org/title/Sbctl)
* [ArchWiki: Unified Kernel Image (UKI)](https://wiki.archlinux.org/title/Unified_kernel_image)
* [ArchWiki: systemd-boot](https://wiki.archlinux.org/title/Systemd-boot)
* [Linux Kernel Module Signing Documentation](https://docs.kernel.org/admin-guide/module-signing.html)

---

## License

Released under the [MIT License](LICENSE).
