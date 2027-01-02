# Changelog

All notable changes to `passmyworld-cli` are documented here.

## v1.3.2 — Wake-on-Join Provider Selection & Start Logging (2027-01-02)

### Added
- **Configurable Wake-on-Join providers (`wake_providers`):** Choose which crossplay providers (`playit`, `tailscale`, `azure`, or any combination) auto-start on Minecraft Join via **Settings → Wake & Auto-Off → Wake Providers** or `mcserver wake on --mode crossplay --providers <list>`.
- **Wake-start diagnostic log (`wake-start.log`):** Detached wake launches now write unbuffered stdout/stderr (`PYTHONUNBUFFERED=1`) to `wake-start.log` (1 MiB auto-rotate) instead of `DEVNULL`, with the log path shown in `mcserver wake status` and `/v1/local/wake/status`.

### Fixed
- **Fail-closed typo handling for `wake_providers`:** Manual config typos emit a one-shot warning and fall back to private `tailscale` instead of silently opening public `playit` (unset/empty config still defaults to `playit,tailscale`).
- **Missing Azure relay warning:** Selecting `azure` without local `providers.relay_ssh` (`host`/`key_path`) now warns immediately in `mcserver wake on`, `mcserver wake status`, and the `Wake & Auto-Off` menu.
- **Clearer wake status message:** Trigger message now reports `Start triggered ... — see wake-start.log` instead of implying the async start already succeeded.

## v1.3.1 — Phase 22 Security Hardening & Contract Parity Fixes (2027-01-02)

### Security
- **Worker request body & state hardening (`ZBH-025`, `ZBH-026`, `ZBH-028`):** Reject non-GET/POST (`405`), malformed `Content-Length` (`400`), expired timestamps & bad hex sigs pre-stream (`401`), >2 MiB streams (`413`), and bound DO state fields & admin-supplied Ed25519 keys. Normalized `trusted_manifests` once before presign delete loop.
- **Cluster-bound Ed25519 v2 client signing (`ZBH-018`):** Added `sig_version=2` (`X-MC-Ed-Sig-Ver: 2`) to `sign_worker_headers()` and eager `GET capabilities` negotiation before the first mutating POST in a new process. (`REQUIRE_CLUSTER_BOUND_ED25519` remains unset/off by default until all peers upgrade.)
- **Cloud & P2P redirect/auth guards (`ZBH-094`, `ZBH-019`):** Enforced `allow_redirects=False` across all direct Azure/presign calls in `utils/cloud_sync.py`; dropped out-of-prefix keys in `_presign_list_objects()`; blocked Cluster Owner `peer-leave` (`403`); required active handover for `/v1/cluster/sync/file` (`403`); preserved monotonic `last_policy_revision` on `perms-sync`; validated `new_secret` max length.
- **Worker handover & reserve strictness (`ZBH-022`, `ZBH-024`):** Allowlisted reserve phases (including `pulling_cloud`), capped `handover` lease TTL to `300s`, enforced non-empty `manifest_sha256` & `transfer_grant` on dirty `commit-transfer`, and prevented self-transfer from marking `synced`.

### Fixed
- **Client/Worker contract parity:** Added `pulling_cloud` to Worker `allowedPhases` and replaced erroneous `can_kick` with `can_backup` in Worker `allowedPermKeys` and P2P `cluster_api.py` (now sourced directly from `DEFAULT_MEMBER_PERMS`).
- **Offline `kick` revocation persistence (`pending_revocations`):** Both admin `cmd_kick` and peer `rotate-secret` now record `pending_revocations` so failed Cloud `remove-peer` calls survive subsequent Cloud syncs until confirmed, while still allowing Cloud-confirmed re-invites to un-revoke cleanly.
- **Agent shutdown & partial fixes (`ZBH-015`, `ZBH-033`, `ZBH-035`, `ZBH-036`, `ZBH-037`):** Safe `AgentHTTPServer` drain & `503` guard; `sync_manifest` manifest cross-checks & parent/leaf symlink checks; `backup_manager` numeric `_10 > _2` sort, ZIP symlink rejection & path hardening; `process_guard` symlink/`cwd`/CSV fixes; `mc_cli` local API path/port/`trust_env=False` & `_wait_for_agent_stop`.
- **Handover, Cloud & Scripts:** Fail-closed Cloud check & error handling on `handle_handover_commit`; `abort_stuck_handover` checks `pending_handover_commit`; break-glass recover avoids marking un-uploaded manifests `synced`; `cmd_pre_resume` rollback; `voicechat_port: 0` in non-TUI `_print_addresses`; `secrets.randbelow` DNS txid; `linux/install-linux.sh` systemd stop + atomic swap; `windows/install-windows.ps1`, `windows/mcserver.ps1`, `update.bat`, and `update.sh` hardening; removed duplicate `.lower()` in `utils/handover.py`.

## v1.3.0 — Extreme QA & Adversarial Audit Remediation Wave (2027-01-02)

### Security
- **Bind `transfer_grant` to `manifest_sha256` (`ZBH-085`):** `handover.py` now falls back to `own["last_manifest_sha256"]` when signing a `transfer_grant`, and `worker.js` `commit-transfer` rejects empty `manifest_sha256` grants whenever `body.manifest_sha256` is supplied (`403`). **Live Worker redeployed.**
- **P2P `peer-leave` privilege-reset & Ed25519 enforcement (`ZBH-084`):** Departing members can no longer wipe their own `member_permissions` restrictions by leaving and rejoining, and `peer-leave` now requires pinned Ed25519 signatures whenever cluster roles are active.
- **S3 / presigned credential redirect guard (`ZBH-094`):** Disabled automatic HTTP redirects (`allow_redirects=False`) across all `utils/s3_client.py` requests to prevent leaking Authorization headers or presigned URLs.
- **Revoked `transfer-owner` & empty-owner guards (`ZBH-094`):** `worker.js` blocks `transfer-owner` to `revoked_peers`, refuses overwriting `admins` when `cluster_owner` is already set, and `cmd_owner` verifies the target has a pinned Ed25519 key locally.
- **Updater `--branch` validation (`ZBH-089`):** `update.sh` and `update.bat` now strictly validate `--branch` (`^[A-Za-z0-9._/-]+$`, no `..`, no leading `-`) before GitHub zip downloads or `git pull --ff-only --`.

### Fixed
- **`abort_stuck_handover()` Cloud `TypeError` (`ZBH-082`):** Removed invalid `timeout=5.0` kwarg passed to `fetch_cloud_state(cfg)`.
- **Wake-on-Join & Idle Auto-Off profile isolation (`ZBH-083`):** Detached `mc_cli.py on/off` subprocesses now pin `MC_CLUSTER_STATE_DIR` and strip inherited `MC_SERVER_PROFILE` / `MC_BASE_STATE_DIR` / `MC_AGENT_PINNED_PROFILE`.
- **Windows installer `Write-Err` undefined (`ZBH-086`):** Added missing `Write-Err` helper and switched Playit.gg download to atomic `.tmp` rename (`ZBH-095`).
- **Windows launcher window title (`ZBH-087`):** Fixed broken quote escaping in `windows/passmyworld-launch.cmd` `:set_title` `for /f` loop so `PassMyWorld v<version>` displays properly.
- **Setup wizard validation & rollback (`ZBH-088`):** Rejected `0G`/`0M`/`0K` RAM specs and invalid `--role` values, and preserved migrated `active_profile.txt` if setup fails after legacy root migration.
- **Cloud lock rollback hygiene (`ZBH-090`):** Removed redundant unconditional `release_cloud_reservation` in `cmd_win_on` and triggered `_rollback_failed_cloud_start` if local ownership persistence fails after `acquire_cloud_lock`.
- **Cloud `revoked_peers` sync (`ZBH-091`):** `_sync_peers_from_cloud_state` now merges `state["revoked_peers"]` and prunes revoked peers/admins locally.
- **Disabled `voicechat_port: 0` handling (`ZBH-092`):** `providers_win.py` and `tui.py` now treat explicit `0` as disabled instead of defaulting to `24454` or printing `:0 (UDP)`.
- **Cloud sync & peer port robustness (`ZBH-093`):** Guarded `pending_cloud_sync` writes to the owning host and used `_safe_int` for peer ports in `merge_remote_peers`.
- **Updater & systemd hardening (`ZBH-095`):** `update.sh` traps `INT`/`TERM`, restores `passmyworld-launch` on rollback, and preserves `$REPO_INSTALL` when `git pull --ff-only` fails; `update.bat` guards `git rev-parse`, uses `IndexOf` instead of `-like`, and copies to `Join-Path $repoNew $_.Name`; `linux/install-linux.sh` escapes `$` and `\` in systemd units.

## v1.2.6 — Uninitialized Cloud Lock, Server JAR Priority, Cloud Pin Retention & Admin Rejoin Fixes (2027-01-02)

### Fixed
- **Cloud lock cleared on abort-start in uninitialized cluster (`ZBH-078`):** When a brand-new cluster had no cloud manifest yet and the running owner crashed, re-acquired, and failed to start, `abort-start` previously cleared `owner_id` and set `sync_state = "uninitialized"`, allowing another host to create a split-brain world. `worker.js` now tracks `reacquired_running` so `abort-start` keeps ownership `dirty` (`409` fail-closed for others). **Live Worker redeployed.**
- **Explicit `server_jar` priority over stale Forge/NeoForge libs (`ZBH-079`):** `ServerController.start()` now prioritizes a configured `server_jar` that actually exists on disk ahead of leftover `libraries/net/{neoforged/neoforge,minecraftforge/forge}/*/` args files.
- **Cloud pin retention in `cleanup_cloud_storage()` (`ZBH-080`):** Pinned manifests no longer consume the newest-`keep_n` retention slots; cleanup now preserves `active_blob` ∪ `trusted_manifests` ∪ newest `keep_n`.
- **Admin rejoin after `leave` / `peer-remove` (`ZBH-081`):** `/v1/cluster/peer-leave` and `cmd_peer_remove` now clear departing non-owner members from `admins` and `member_permissions`, allowing them to re-pair with the same node ID in P2P mode.

## v1.2.5 — Forge/NeoForge Direct Launch, Safe Cloud Restore & Sync Hardening (2027-01-02)

### Fixed
- **Forge / NeoForge 1.17+ start after sync (`ZBH-074`):** `ServerController.start()` now launches directly from the synced `libraries/net/neoforged/neoforge/*/unix_args.txt` (Windows: `win_args.txt`) or `libraries/net/minecraftforge/forge/*/` before checking `run.sh`/`run.bat`, with `@user_jvm_args.txt` (if present) and `nogui`. Fails closed if multiple versions exist under `libraries/`. Zero sync-manifest changes — 100% mixed-version safe.
- **No false full Cloud Restore on missing `server_jar` (`ZBH-077`):** `utils/cli_cluster.py` now triggers a full Cloud Restore when the same owner is `synced` **only** if the primary world directory is missing — preventing Forge/NeoForge setups or manually updated Paper/Fabric JARs from wiping offline mods and `server.properties` on `mcserver on`.
- **Preserve local `eula=false` during sync (`ZBH-075`):** Sync keeps `eula.txt` in the manifest for mixed-version compatibility, while refusing to overwrite an explicit local `eula=false` and skipping its post-apply size/hash check.
- **Malformed `pair-join` JSON token (`ZBH-076`):** `cmd_pair_join` checks `isinstance(payload, dict)` so tokens like `MCHOST-PAIR-v1:W10=` print a clean `[FAIL]` message instead of `AttributeError`.

## v1.2.4 — Critical Worker Lock Data-Safety & Explicit EULA Enforcement (2027-01-02)

### Fixed
- **CRITICAL — Worker `pre_start` rollback data-loss bug (`ZBH-072`):** When a host crashed while `running`/`dirty`, rebooted, re-acquired the lock (`sameRunningOwner === true`), and failed to start, `abort-start` previously reverted the lock to the *pre-crash* owner's `synced` state — allowing a friend to acquire the lock with an outdated world. Re-acquiring as the same running owner now clears `state.pre_start = null` so `abort-start` keeps ownership `dirty` (fail-closed `409`). **Requires Cloudflare Worker redeploy.**
- **Explicit EULA required on server start (`ZBH-073`):** `ServerController.start()` no longer silently creates `eula.txt` with `eula=true` when missing (including after non-interactive setup). Users must explicitly accept the Minecraft EULA.

## v1.2.3 — Mixed-Version Sync Compatibility Hotfix (2027-01-02)

### Fixed
- **Mixed-version `run.sh` / `run.bat` compatibility (`ZBH-071`):** Re-added `run.sh` and `run.bat` to `SYNC_EXCLUDE_FILES` and guarded `compute_sync_plan` so they are never placed in `to_delete`. This prevents `v1.2.2` hosts from breaking older (`<= v1.2.1`) peers with `Excluded path cannot be synced`, and prevents `v1.2.2` peers from deleting local Forge/NeoForge run scripts when pulling from older hosts.
- **Note on Java selection (`ZBH-068`):** When both older (17/21) and newer (25) JDKs are installed and an older modpack requires a specific version, pin `java_bin` in cluster config.

## v1.2.2 — Startup, EULA, Forge/NeoForge Sync & Java Selection Fixes (2027-01-02)

### Fixed
- **EULA refusal honored (`ZBH-064`):** Answering "No" to the EULA prompt in `setup_wizard` now explicitly writes `eula=false` so `ServerController.start()` refuses instead of auto-creating `eula=true`.
- **Forge / NeoForge run scripts synced (`ZBH-065`):** Removed `run.sh` and `run.bat` from `SYNC_EXCLUDE_FILES` so friends receive them automatically (`start.sh`/`start.bat` remain host-local).
- **Join script no longer shadows Forge/NeoForge (`ZBH-066`):** Fresh join setup skips generating `start.sh`/`start.bat` before server files exist, and stale PassMyWorld-managed launch scripts fall through to `run.sh`/`run.bat`.
- **Stale JAR in managed launch scripts (`ZBH-067`):** When a PassMyWorld-managed `start.sh`/`start.bat` references a JAR that no longer exists after an update/sync, `ServerController.start()` falls through to `run.sh`/`run.bat` or the resolved current JAR (custom scripts remain untouched).
- **Highest Java version selected (`ZBH-068`):** `_discover_java_binary()` now scans all candidates and selects the highest major version (e.g. Java 25 over Java 21) instead of returning the first `>= 21`.
- **Installer JARs filtered (`ZBH-069`):** `_discover_server_jars` and `_resolve_server_jar` ignore `*-installer.jar` files during auto-discovery.
- **Headless `nogui` for run scripts (`ZBH-070`):** `ServerController.start()` now passes `nogui` to both `run.sh` and `run.bat`.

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
