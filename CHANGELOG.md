# Changelog

All notable changes to `passmyworld-cli` are documented here.

## v1.2.1 — Compatibility, Data-Safety & Polish (2027-01-02)

### Fixed
- **Azure Blob idempotent retry (`ZBH-060`):** `push_server_to_cloud` now accepts `HTTP 409 BlobAlreadyExists` alongside S3 `HTTP 412` when retrying after a failed `mark-synced`, keeping strict manifest digest verification (`#20`).
- **P2P Cluster Owner leave guard (`ZBH-061`):** Prevented the Cluster Owner in P2P mode from leaving while another peer hosts without transferring ownership first (`mcserver owner transfer <node_id>` or `--force-abandon`) (`#21`).
- **Differential backup empty directories (`ZBH-062`):** Preserved newly created empty directories (e.g. `world/datapacks`) across differential backup & restore while continuing to prune directories emptied by file deletions (`#22`).
- **Forge / NeoForge 1.17+ launch script (`ZBH-063`):** `setup_wizard._ensure_launch_script` no longer shadows `run.sh` / `run.bat` with a generated `start.sh` / `start.bat` when no JAR is present (`#23`).
- **RAM validation & peer removal warning (`ZBH-059`):** Printed Worker `warning` messages on `remove-peer`, enforced `[GMK]` suffixes with proper `K`-unit math, and validated `min_ram <= max_ram` during join setup (`#19`).

### Added
- **Expanded Java server JAR support (`#24`):** Consistent detection & updater/uninstaller guards across Vanilla, Paper, Purpur, Folia, Spigot, Pufferfish, Leaves, Leaf, Fabric, Quilt, Forge, NeoForge, Mohist, Arclight, CatServer, Magma, Banner, and Sponge (plus `user_jvm_args.txt`).
- **Broader Linux distro support (`#24`):** Added `yum`, `zypper`, and `apk` fallbacks alongside `dnf`, `apt-get`, and `pacman` in `linux/install-linux.sh`.
- **Windows Java 25 guidance (`#24`):** Keeps Java 21–24 intact while noting that Minecraft 26.1+ requires Java 25.
- **Live multi-server compatibility verification:** Tested real Vanilla `1.20.4` (Java 17), Vanilla `26.4.1` (Java 25), Paper `26.4.1` (Java 25), and NeoForge `26.3.0.122` (`run.sh`, Java 25) end-to-end on Linux (`#23`, `#24`).
- **Hygiene:** Added `.pytest_cache/`, `.ruff_cache/`, `.mypy_cache/`, and `*.bak` to `.gitignore`; refreshed `README.md`, `SECURITY.md`, and `CHANGELOG.md`.

## v1.2.0 — Smart Wake-on-Join, Idle Auto-Off & Security Hardening (2027-01-02)

- Opt-in loopback-only **Wake-on-Join** (`mcserver wake on`) with status-ping vs login detection, auto-connect TCP relay to active peer, and **Simple Voice Chat** UDP forwarding.
- **Idle Auto-Off** (default 5 min, configurable or disableable via `mcserver idle`).
- **Shutdown Guard** (`systemd-inhibit` / Windows shutdown window) to stop & owner-checked cloud-sync before laptop shutdown/sleep.
- Pre-restore safety backups, presigned URL refresh on slow uploads/downloads/cleanup, and `register-peer` spoof fix (`ZBH-057`, `#16`–`#18`).
- Full Zero-Bug Hunt audit wave (`ZBH-001`–`ZBH-058`) and cross-platform CI on Node 22.

## v1.1.0 — Security Hardening & Cloud Presign Mode (2027-01-01)

- Per-node Ed25519 identity pinning, HMAC-SHA256 replay protection, and Worker-issued short-lived presigned storage URLs.
- Improved TUI menu navigation, profile isolation, and updater safety checks.

## v1.0.0 — 1-Click Installers & Public Release (2026-12-31)

- One-file Windows (`passmyworld-windows.bat`) and Linux (`passmyworld-linux.sh`) installers & updaters.
- Multi-host Minecraft Java Edition hosting with Tailscale P2P, Playit.gg relay, Cloudflare Worker + Durable Object lock, and delta sync.
