# magma_os — Architecture

**Status:** Locked baseline (Steps 1–30)
**Goal:** A lean, controller-first Linux gaming console appliance running a native Rust/`wgpu` shell fullscreen over a minimal system stack, with custom userspace storage (`mgfs`) on `/data`.

## 1. Explicit Non-Goals (Banned Until Step 30 Completes)

- Custom bare-metal kernels or custom bootloaders.
- Custom Wayland compositors.
- Traditional desktop environments (GNOME, KDE, XFCE, etc.).
- Linux From Scratch (LFS) or Buildroot pipelines.
- Cloud-streaming game backends.
- Live networked storefront backend for Shop (v1 reads a local catalog manifest).

## 2. Four-Layer Stack

| Layer | Component | Responsibility |
| :--- | :--- | :--- |
| **1. OS Base & Storage** | Minimal Debian/Ubuntu base, Linux kernel, `ext4`/`squashfs` on `/`, `mgfs` via `fuser` on `/data` | Hardware drivers (Intel Mesa/Vulkan), boot/init, process isolation, and custom crash-safe game/data volume |
| **2. Display & Kiosk** | `greetd` + `cage` (Wayland kiosk compositor) | Autologin directly into fullscreen `magma-shell` with zero desktop chrome; hands fullscreen cleanly to launched apps |
| **3. System Services** | Standard Linux daemons via `zbus` (`PipeWire`/WirePlumber, `NetworkManager`, `BlueZ`, `systemd-logind`, `UPower`, `udisks2`) | Audio routing/volume, Wi-Fi, Bluetooth controllers, sleep/reboot/shutdown, battery telemetry, and USB drive detection |
| **4. Console Shell & Apps** | `magma-shell` (`winit` + `wgpu`) + `magma-launcher` + native games/emulators | 10-foot UI, theming (`.mth`), unified gamepad/keyboard navigation, profiles, and fullscreen child app launching |

## 3. Storage & Partition Layout

Target SSD layout (Phase 6) and local dev testing equivalents:

| Partition / Mount | Filesystem | Purpose |
| :--- | :--- | :--- |
| EFI System Partition | FAT32 | UEFI bootloader (`systemd-boot` / GRUB) |
| `/` (Root OS) | `ext4` or `squashfs` | Minimal Linux system, drivers, `cage`, `greetd`, `magma-shell` binary; hardened for minimal writes |
| `/data` (User & Games) | `mgfs` v1 (FUSE via `mgfs-fuse`) | `/data/apps/` (`.toml` manifests & artwork), `/data/profiles/`, `/data/themes/` (`.mth`), games/ROMs |

On the Ubuntu dev laptop, `/data` is tested using an unprivileged loopback image (`test_data.img`) mounted with `fusermount3`.

## 4. Workspace Crates (9 Crates)

| Crate | Role | Key Boundary / Constraint |
| :--- | :--- | :--- |
| `mgfs-core` | On-disk codec, bitmaps, inodes, extents, directories, WAL replay | Pure storage logic over `BlockDevice` trait; zero `unsafe` struct transmuting; CRC32C + little-endian |
| `mgfs-cli` | `mkfs.mgfs`, `fsck.mgfs`, `dump.mgfs` utilities | Uses `mgfs-core` directly for formatting, offline checks, and header inspection |
| `mgfs-fuse` | Userspace FUSE driver (`fuser::Filesystem`) | Adds in-memory `HashMap<(parent_ino, name), ino>` dentry cache; mounts `/data` |
| `magma-core` | Shared state, screen router, `.toml` manifests, user config, events | Pure domain logic (`Boot`, `Login`, `Home`, `Drawer`, `Settings`, `Profiles`, `Shop`, `Osk`) |
| `magma-theme` | `.mth` theme loader, tokens, asset resolver | Compiled-in fallback theme guarantees startup never crashes on corrupt/missing `.mth` |
| `magma-input` | Unified input pipeline (`NavAction`) | Merges `winit` keyboard fallback and `gilrs` gamepad polling with deadzones and key repeat |
| `magma-sys` | Hardware & OS control abstraction | Trait boundary around `zbus` daemons + `--mock-sys` default backend for safe dev runs |
| `magma-launcher` | Child process & app lifecycle manager | Scans `/data/apps/*.toml`, spawns native apps/emulators, pauses shell rendering, reaps exit status |
| `magma-shell` | Main console binary (`winit` + `wgpu`) | UI primitives, screens, OSK, focus engine, live `.mth` hot-reload; zero direct D-Bus imports |

`tools/theme_studio/` (Python backend + web UI) lives **outside** the Cargo workspace and exports `.mth` packs consumed by `magma-theme`.

## 5. Key Runtime Flows

- **Input:** `winit` / `gilrs` → `magma-input` → `NavAction` → `magma-shell` active screen/modal focus engine.
- **Launch:** `magma-shell` → `magma-launcher` spawns child from `/data/apps/*.toml` → shell suspends rendering while child holds fullscreen → child exits → shell resumes focus and displays toast on non-zero exit code.
- **System Controls:** `magma-shell` → `magma-sys` trait → `--mock-sys` (dev laptop) or live `zbus` daemon calls (console mode / integration test).
- **Storage Reliability:** `mgfs-fuse` replays committed WAL transactions idempotently on mount, keeps metadata writes ordered behind synced data writes, and validates cleanly via `fsck.mgfs`.

## 6. Dev vs. Target Hardware

| Environment | Hardware | Runtime Mode |
| :--- | :--- | :--- |
| **Development (Steps 1–25)** | HP 250 G7 (Ubuntu Linux, `rustc 1.100.1`, `fuse3 3.18.2`) | Windowed `magma-shell`, `--mock-sys` default, loopback `mgfs` image |
| **Target Appliance (Steps 26–30)** | HP 250 G6 bare motherboard (Intel Core i3-6006U, Intel HD 520, PS3 fan) | `greetd` → `cage` → fullscreen `magma-shell`, live `zbus`, real SSD `mgfs` `/data` |

## 7. Resilience & Recovery Strategy

- `systemd` unit mounts `/data` via `mgfs-fuse` with WAL replay on boot and clean unmount on shutdown.
- `systemd` restart watchdog relaunches `magma-shell` on unexpected exit.
- Safe fallback path if `/data` fails to mount or an active `.mth` file is invalid (compiled-in theme + clear recovery UI).
- Minimal-write root `/` hardening and a simple shell binary update/rollback script (Step 29).