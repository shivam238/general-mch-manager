# `passmyworld-cli` — Complete User & Technical Guide
*(Multi-Host Minecraft Java Edition Hosting Manager — `mcserver` CLI)*

Cross-platform (**Linux + Windows 10/11**) multi-host Minecraft server manager (`mcserver` CLI). Built so **2, 3, or any number of trusted friends** can co-host the exact same Minecraft Java/Fabric/Paper/Forge/Cardboard server safely — with **single-active-host locking**, **verified delta sync**, **instant delta pre-sync backups**, **background offline mod auto-sync**, and **one-command restores**.

---

## 1. How It Works (Architecture Overview)

Only **one PC** can run Minecraft for a cluster at any moment (enforced via HMAC-SHA256 signed peer heartbeats, local mutexes, and—when configured—an atomic **Cloudflare Durable Object** lock).

```mermaid
flowchart LR
    CLI["mcserver CLI (mc_cli.py)"] --> Agent["mc_agent.py Daemon (:7842)"]
    Agent --> MC["Minecraft Java Process + Providers (Tailscale / Playit.gg)"]
    Agent --> Watcher["OfflineAutoSyncWatcher (30s idle scandir)"]
    Agent <-->|"HMAC P2P Sync & Status"| Peer["Other Friends' mc_agent.py (:7842)"]
    Agent <-->|"Atomic Lock & Epoch"| CF["Cloudflare Worker + Durable Object"]
    Agent <-->|"Verified Delta Blobs"| S3["Backblaze B2 / R2 (S3) / Azure Blob"]
```

### Two Sync & Hosting Modes

| Mode | Requirements | When Other PCs Are OFF | How World/Mod Changes Sync |
|---|---|---|---|
| **P2P Direct via Tailscale** | Tailscale on each host (free) | Current owner's PC must be online for handover | Direct encrypted delta transfer (`mc_agent` → `mc_agent`) |
| **Always-On Cloud** | Tailscale + Cloudflare Worker + Backblaze B2 / R2 (S3) or Azure Blob | Any friend can host even if **all other PCs are OFF** | Delta blobs pushed on `mcserver off`, `sync-push`, pause expiry, or auto-synced in background |

---

## 2. Quick Installation & Cluster Setup

### Primary Host (First Setup)

1. **Install on your OS:**
   - **Linux:**
     ```bash
     git clone https://github.com/shivam238/passmyworld-cli.git
     cd passmyworld-cli
     bash setup.sh
     ```
   - **Windows 10/11:** Download/clone repo and run `setup.bat` (**Run as administrator** so firewall rules & Scheduled Task configure cleanly).
2. The installer sets up Python, `requests`, `psutil`, Java, Tailscale, `playit` binary (where supported), `mcserver` on `PATH`, and starts the **`mc_agent.py`** background daemon on port `7842`.
3. Follow **`mcserver wizard`** (auto-launched):
   - Choose **`[1] Create a NEW shared Minecraft server cluster`**.
   - Point it to your existing Minecraft server folder (auto-detects JARs, `server.properties` ports, RAM).
   - Pick **P2P Direct** or **Always-On Cloud**.
   - Copy the generated invite command:
     ```bash
     mcserver pair-join "MCHOST-PAIR-v1:..."
     ```

### Adding Friends (2nd, 3rd, 4th+ Hosts)

1. Send your friend the invite token from `mcserver pair-init --invite` (or `--append` to add additional hosts cleanly without re-creating the cluster).
2. Friend runs installer (`setup.sh` or `setup.bat`) and either pastes the token into `mcserver wizard` (`[2] Join an EXISTING friend's cluster`) or runs:
   ```bash
   mcserver pair-join "MCHOST-PAIR-v1:..."
   ```
3. Run `mcserver status` to verify both peers see each other, then start hosting with `mcserver on`.

---

## 3. Daily Usage Walkthrough

### Starting the Server (`mcserver on`)
- **Interactive Box Menu:** Run `mcserver on` → choose **Local** or **Crossplay** → pick providers (`Tailscale` is pre-selected by default; toggle `Playit.gg` or `Azure / SSH Relay` with `Space`, confirm with `Enter`).
- **One-liners (no menu):**
  - `mcserver on local` — Host for `localhost` & home LAN only.
  - `mcserver on crossplay tailscale` — Friends join via Tailscale IP + UDP Voice Chat (`24454` by default).
  - `mcserver on public` — Starts both **Playit.gg** (public address) and **Tailscale**.
  - `mcserver on local --no-backup` (or any `on` variant with `--no-backup`) — Skip pre-sync safety backup for fastest startup.
- **What happens automatically during `mcserver on`:**
  1. Checks Cloud lock & online peers.
  2. If another friend is still running Minecraft, triggers **live P2P handover** (gracefully stops them, pulls only changed files, transfers lock).
  3. If the previous owner's PC is ON with unpushed offline mod/config edits (`local_offline_changes`), pulls those latest changes live via P2P.
  4. Otherwise pulls changed delta objects from Cloud (even when all friends' PCs are OFF).
  5. Creates a fast **Delta Pre-Sync Backup** (`pre-sync-delta-*.tar.gz`) of overwritten/deleted files, verifies all destination SHA-256 hashes, acquires the exclusive lock, and boots Java + selected providers.

### Stopping the Server (`mcserver off` / `mcserver stop`)
1. Sends graceful `save-all` + `stop` to Minecraft.
2. Stops temporary providers (`Playit.gg` / relay) while **preserving your personal Tailscale connection**.
3. Prompts whether to create a local full verified `.tar.gz` backup (`[Y/N]`, default `N` under 1h uptime, `Y` after 1h+).
4. Uploads changed objects + verified manifest to Cloud (using stat cache so unchanged files are skipped in milliseconds) and releases lock (`stopped | synced`).
5. Running `mcserver stop` when Minecraft is already stopped cleanly verifies providers and reports `Already stopped`.

---

## 4. Complete Command Reference

### A. Server Lifecycle
| Command | Description |
|---|---|
| `mcserver menu` | Interactive arrow-key launcher & dashboard (adaptive layout down to narrow terminals, `↑/↓`, `→/←`, `1–9`, `Enter`, dynamic options for Stopped / Running / Paused, plus Admin sub-menu). |
| `mcserver setup` / `mcserver wizard` | Run interactive Setup Wizard (auto-falls back cleanly if piped without TTY; supports `--non-interactive`, `--role`, `--cluster`, `--my-name`, `--my-id`, `--server-path`, `--jar`, `--mc-port`, `--voicechat-port`, `--cloud-url`, `--cloud-storage`, `--s3-*`, `--cloud-sas`, `--duckdns-domain`, `--duckdns-token`, `--token`, `--allow-friends-console`). |
| `mcserver on` / `mcserver start` | Open interactive mode + provider selection UI and start server (`server-ip` binds in `server.properties` are probed properly). |
| `mcserver on local [--no-backup]` | Start locally (`localhost` + LAN IP only). |
| `mcserver on crossplay [providers...]` | Start crossplay with `playit`, `tailscale`, `azure`/`relay`, or `full`. |
| `mcserver on public [--no-backup]` | Start with `Playit.gg` + `Tailscale`. |
| `mcserver pause [--force]` | Stop Minecraft cleanly while keeping Tailscale / Playit.gg / Azure Relay running so backups, restores, or file edits work safely. Providers auto-stop & sync after 15 minutes (`MC_PAUSE_TIMEOUT_SECONDS`) unless `--force` is passed. |
| `mcserver resume` | Resume a paused server preserving active providers and remaining lock ownership. |
| `mcserver off` / `stop` / `shutdown` | Gracefully stop server (or clean up a paused session), stop providers, optional backup prompt, and push delta to Cloud. |
| `mcserver restart` | Stop and restart Minecraft preserving current providers. |
| `mcserver full restart` | Full stop + clean restart preserving current providers (skips backup prompt). |
| `mcserver update [--branch <name>] [--source <path>] [--no-restart]` / `uninstall` | Update `passmyworld-cli` cleanly from GitHub (refusing when local MC is running/paused) or cleanly uninstall services/CLI while keeping worlds safe. |

> Flag aliases: `--no-backup` and `--skip-backup` both skip creating a pre-sync backup during `on` / `pre-start`.
>
> **Windows PowerShell tip (`&` in `--cloud-sas` URLs):** PowerShell strips quotes around URLs without spaces before calling `mcserver.cmd`, so `cmd.exe` splits `&sig=...`. Either paste SAS URLs interactively inside `mcserver wizard`, run the command in `cmd.exe`, or invoke `& "$env:LOCALAPPDATA\mc-host-manager\scripts\mcserver.ps1" setup --cloud-sas "..."` (or `mcserver --% setup --cloud-sas "..."`).

### B. Monitoring & Live Console
| Command | Description |
|---|---|
| `mcserver status` | Boxed dashboard showing local host, full `Server Dir` (auto-wrapped cleanly), active owner + epoch, port bindings, providers, Cloud state, and every peer's live agent status (`Agent ONLINE/OFFLINE`, `MC=running/stopped`). |
| `mcserver console` | Attach to live Minecraft server console to view logs and send commands. Use `Ctrl+C` or `.detach` to exit without stopping Minecraft. Disabled when `allow_console` is `false` (default on friend/Windows joins). |
| `mcserver help` (or `mcserver`) | Boxed categorized command reference (`console` automatically hidden if disabled). |

### C. Backups, Restores & Cloud Sync
| Command | Description |
|---|---|
| `mcserver backup [all]` | Creates a verified changes-only **Differential** backup (`diff-backup-*.tar.gz`) since the last Full backup (auto-creates a Full baseline if none exists; skips cleanly if nothing changed). Pass `all` (`mcserver backup all`) to create a complete Full snapshot (`minecraft-server-*.tar.gz`). |
| `mcserver restore [archive\|index]` | List and restore any verified **`[Full]`** (`minecraft-server-*.tar.gz`), **`[Diff]`** (`diff-backup-*.tar.gz` + base), or **`[Delta Pre-Sync]`** (`pre-sync-delta-*.tar.gz`) backup safely via atomic staging + rollback protection. Pass `--force` when restoring an older backup onto a fresh PC/setup (different `server_uid`). |
| `mcserver handover` | Explicitly transfer ownership and sync latest state from the current host to this PC (`mcserver on` does this automatically too). |
| `mcserver sync-push [--force-seed]` | Push stopped local server manifest/delta to Cloud and mark `synced`. Use `--force-seed` only when intentionally seeding/overwriting another host's older Cloud state. |
| `mcserver cloud-cleanup [--keep 5] [--dry-run]` | Prune old S3/R2/B2 or Azure Blob snapshots and unreferenced objects beyond the latest `N` manifests (`--dry-run` previews freed space; supports presign mode or `--admin-key`/`--admin-secret`). |
| `mcserver cloud-pin [list\|add <sha>\|remove <sha>]` | Owner-only: pin or unpin trusted recovery manifests so `cloud-cleanup` never deletes their objects. |
| `mcserver admin [list\|add <id>\|remove <id>]` | Manage Cluster Admins (Ed25519-verified; owner controls admin membership). |
| `mcserver owner [show\|transfer <id>]` | View or transfer Cluster Ownership to another pinned member. |
| `mcserver perms [show\|set <id> ...]` | View or configure per-member RBAC flags (`can_host`, `can_backup`, `can_cleanup`, `can_invite`, `can_recover`). |
| `mcserver history` | Inspect recent cluster audit history entries. |

### D. Multi-Host Cluster & Background Agent
| Command | Description |
|---|---|
| `mcserver pair-init [--invite \| --append \| --reset]` | Generate a **single-use** Ed25519-signed invite token (expires in **24h** — generate a fresh invite for each friend; defaults to append mode if already paired; pass `--reset` only to reset cluster keys/peers). |
| `mcserver pair-join "<token>"` | Join a cluster using an invite token (auto-creates a new isolated profile + `~/Games/minecraft/<slug>` folder if you already host another cluster, and refuses overlapping folders). |
| `mcserver set-path <server_dir> [--yes]` | Safely relink `server_dir` / `backups_dir` if you moved/renamed your Minecraft folder (auto-detection also triggers on startup). |
| `mcserver domain [set <name.duckdns.org> <token> \| off]` | Auto-update a custom DuckDNS hostname to your active Tailscale IPv4 when hosting crossplay. |
| `mcserver servers` / `mcserver profiles` | List all configured server profiles on this PC, active marker, ports, MC & agent status. |
| `mcserver use <profile>` / `mcserver switch <profile>` | Switch active default server profile cleanly (or run any command one-off with `--server <profile>` / `-s <profile>`). |
| `mcserver server-remove <profile>` | Remove a saved server profile cleanly (never deletes Minecraft world/server files on disk). |
| `mcserver peers` | List all configured hosts, IDs, OS, endpoints, and Ed25519 key pinning status (plus your own key & fingerprint). |
| `mcserver trust-owner [<node_id>] <pubkey> [--replace]` | Explicitly pin the Cluster Owner's Ed25519 public key locally (use when upgrading a legacy cluster). |
| `mcserver trust-key <node_id> <pubkey> [--replace]` | Explicitly pin any member's Ed25519 public key locally after verifying it out-of-band. |
| `mcserver peer-add --id <id> --ip <ip> [--name <name>] [--port 7842]` | Manually add or update a peer's IP/endpoint. |
| `mcserver peer-remove <node_id>` | Remove a peer entry locally (without rotating the cluster secret). |
| `mcserver kick <node_id> [--force]` | Permanently revoke a member's access, remove them from peer lists, **and rotate `cluster_secret`** across remaining online hosts. |
| `mcserver leave [--force-abandon]` | Leave the cluster cleanly and notify online peers (`--force-abandon` cleans local cluster state even if unreachable/owner). |
| `mcserver handover-abort [--force]` | Safely clear an interrupted `transferring` handover lock after checking Cloud & peer ownership. |
| `mcserver recover --confirm-peer-offline` | Break-glass ownership recovery when the previous owner suffered permanent hardware loss and is verified OFF (syncs newer Cloud snapshot first if available). |
| `mcserver agent [start\|stop\|status]` | Start, stop, or check whether `mc_agent.py` is running on port `7842` (or configured `agent_port`). |
| `mcserver wake [status\|on [--mode local\|crossplay] [--providers LIST] [--cooldown SEC] [--no-auto-connect] [--no-notify]\|off]` | Opt-in **loopback-only** (`127.0.0.1:<mc_port>`) Smart Wake-on-Join proxy: status pings show live MOTD (including friend's real MOTD/player count when auto-connecting, or live startup stage when booting), Login auto-connects directly to an active friend host (TCP + loopback UDP Voice Chat relay) or starts `mcserver on <mode> [providers...]` on this PC with a desktop notification when ready and logs background output to `wake-start.log`. Does not wake across Tailscale/LAN/Playit. |
| `mcserver idle [status\|on [--minutes N]\|<minutes>\|off]` | Idle Auto-Off watcher (**default ON, 5 min**): pings the running server on loopback and runs graceful `mcserver off` (save + stop + cloud sync) after continuous `players.online == 0`. Use `mcserver idle off` to disable or `mcserver idle 10` to adjust. |

**Shutdown Guard (best-effort):** While Minecraft is running, `mc_agent.py` holds an OS shutdown/sleep inhibitor (`systemd-inhibit` on Linux, `ShutdownBlockReasonCreate` on Windows) and attempts a graceful stop + Cloud sync on agent shutdown (`TimeoutStopSec=150` on Linux). No lock is held when idle. Forced power-off, dead batteries, or clicking *"Shut down anyway"* cannot be blocked by software — always prefer `mcserver off` before shutting down.

---

## 5. Sync, Caching & Backup Internals

### What Gets Synced vs. Excluded (`utils/sync_manifest.py`)
Every sync hashes the entire persistent `server_dir` — **not just `world/`**:
- **Synced:** `world/`, `world_nether/`, `world_the_end/`, `mods/`, `plugins/`, `config/`, `server.properties`, `whitelist.json`, `ops.json`, server `.jar`, etc.
- **Excluded (machine-local / ephemeral):**
  - Directories: `backups`, `client-pack`, `logs`, `crash-reports`, `cache`, `.fabric`, `.paper`, `.mc-sync-staging*`, `.mc-sync-rollback*`, `.mc-host-shared`, `.git`, `__pycache__`
  - Files: `start.sh`, `start.bat`, `run.sh`, `run.bat`, `session.lock`, `.mc_project_key`, `.remote_console.json`, `.mc-runner.pid`, `.mc-runner.log`, `.mc-runner.lock`

### Fast Stat Manifest Cache & Background Auto-Sync
- **Stat Cache (`.mc-manifest-stat-cache.json`):** Stores each file's `(size, mtime_ns, sha256)`. Unchanged files skip re-hashing on subsequent `mcserver off` / `handover` / `sync-push` runs; only new or modified files are read from disk.
- **Background Auto-Sync (`OfflineAutoSyncWatcher` in `mc_agent.py`):** Every `30s` (configurable via `MC_AUTO_SYNC_INTERVAL`), when this PC holds ownership and Minecraft is stopped, runs a single-syscall `os.scandir` check (~`150ms` for ~21k files, ~`0.5%` CPU / ~`44 MB` RAM). If you add/remove mods or edit configs offline, waits one settle cycle and pushes the delta to Cloud automatically.
- **Online Peer Dirty Check on `mcserver on`:** If the previous Cloud owner's PC is online and has unpushed local changes (`local_offline_changes=true`), `mcserver on` syncs via live P2P handover instead of pulling stale Cloud data.

### Delta Pre-Sync, Differential, and Full Backups
- **Delta Pre-Sync (`pre-sync-delta-YYYY-MM-DD_HH-MM-SS.tar.gz`):** Created before `mcserver on` applies incoming sync changes. Archives **only files overwritten or deleted** + records newly-added files in `.mc-delta-manifest.json` inside the archive. Takes ~`1–3s` (typically KB–few MB instead of GBs). Restoring it via `mcserver restore` reverts only those synced changes while leaving untouched mods/files alone.
- **Differential Backup (`diff-backup-YYYY-MM-DD_HH-MM-SS.tar.gz`):** Default output of `mcserver backup` and the `mcserver off` backup prompt. Compares the server tree against the newest verified Full backup (`minecraft-server-*.tar.gz`) and archives **only changed/new files + deleted-file metadata** in `.mc-diff-manifest.json`. If no verified Full backup exists yet, creates a Full baseline automatically; if nothing changed since the last Full backup, skips creating a duplicate archive. Pruning (`backup_retention`, default `10`) automatically protects any Base Full archive still referenced by surviving Differential backups, and `mcserver restore` verifies & combines Base Full + Diff atomically.
- **Full Verified Backup (`minecraft-server-YYYY-MM-DD_HH-MM-SS.tar.gz`):** Created by `mcserver backup all` (or automatically on the first `mcserver backup`). Packs the complete server folder (excluding `logs`, `cache`, `libraries`, `versions`, etc.) with `.sha256` verification and an embedded file index.

---

## 6. Multi-Server Management (Multiple Worlds / Groups on One PC)

You can manage **multiple independent Minecraft servers** from the same PC without mixing worlds, ports, agents, or Cloud data:

1. **Adding a second server (`--new-profile`):**
   - Run `mcserver setup` (and choose new profile / pass `--new-profile --profile skyblock`).
   - Or run `mcserver pair-join "<token>"` for a different cluster — `mcserver` detects your existing setup, automatically migrates legacy root configs into `profiles/<cluster_id>/`, allocates the next free `agent_port` (`7843+`), and sets an isolated `cloud_prefix = clusters/<cluster_id>/` if you reuse the same Azure Blob container.
2. **Switching or targeting servers:**
   - `mcserver servers` — lists all profiles, active `*` marker, `cluster_id`, MC state, agent status, game port, and `server_dir`.
   - `mcserver use <profile>` — switches the default active server profile.
   - `mcserver --server <profile> <command>` (or `-s <profile>`) — runs any single command (`on`, `off`, `status`, `pair-init`, `backup`, etc.) against a specific profile without changing your default.
3. **Safety guards:**
   - Starting a second profile on an `mc_port` already bound by another running server aborts cleanly **before** acquiring a Cloud lock or touching peer ownership.
   - `mcserver server-remove <profile>` refuses to remove a profile while Minecraft is running on it, cleanly stops its idle agent, and **never deletes your Minecraft world or server files on disk**.

---

## 7. Security, Roles & Permissions Model

- **Authenticated P2P & Coordinator API:** All cluster HTTP endpoints verify HMAC-SHA256 request signatures (`X-MC-Cluster-TS`, `X-MC-Cluster-Nonce`, `X-MC-Cluster-Sig`) using `cluster_secret` with replay/timestamp skew rejection (`±180s`), paired with per-node **Ed25519** signatures (`node_ed25519.json`, `0600`) pinned on join.
- **Worker-Issued Presigned Cloud Credentials (`cloud_auth_mode: "presign"`):** When storage secrets reside on the Cloudflare Worker (`POST /v1/cluster/:id/presign`), the Worker verifies HMAC + replay + pinned Ed25519 identity + cluster namespace + active DO lease (`pushing` for `PUT`/multipart, `cloud_cleanup` for `DELETE`), enforces `<= 300s` URL expiry, and omits S3/Azure secrets from `MCHOST-PAIR-v1:` invites. In `"presign"` mode there is **no silent downgrade** to legacy credentials on authorization failures. Remaining risk: an already-minted presigned URL stays valid until its `<= 300s` expiry, and `"legacy"` mode still shares long-lived credentials across hosts until migrated and rotated on the storage provider. Error messages and `last_cloud_sync_error` redact SAS signatures, `X-Amz-*` tokens, and XML key leaks.
- **Console Lockout Policy (`allow_console`):** By default on Linux creator setups `allow_console` is `true`, while friend joins / Windows default to `false` (blocking `mcserver console` and `/v1/local/console/*` with HTTP `403`). Creators can override per invite with `--allow-friends-console`.
- **What Trusted Peers vs. Storage Owner Control:**
  - **Role-Based Permissions (`admins`, `cluster_owner`, `member_permissions`):** Actions are gated by per-member permissions (`can_host`, `can_backup`, `can_cleanup`, `can_invite`, `can_recover`) verified by pinned Ed25519 keys on both the Cloudflare Worker and P2P peers. Note that `recover` **actively probes the current owner (and Cloud state/reachable peers) first and refuses** if a host is still online or running without `--confirm-peer-offline`.
  - **Cloud deletion (`mcserver cloud-cleanup`):** Requires `can_cleanup` permission in Worker presign mode (and owner-pinned manifests are always protected from deletion). In legacy mode, deleting blobs requires admin credentials (`MC_S3_ADMIN_KEY`/`MC_S3_ADMIN_SECRET`, `--admin-key`/`--admin-secret`, or Azure CLI) typically held only by the storage owner.
  - **Master Cloud & Network Control:** Only the Cloudflare/Azure/Tailscale account owner can rotate `CLUSTER_SECRET` on the Worker, replace the Azure container SAS URL, or unshare a machine in Tailscale Admin (`mcserver kick <node_id>` automates local peer removal + online secret rotation and prints the exact Worker/Azure steps if Cloud Mode is active).

### Upgrading an Existing Cluster (Ed25519 Key Pinning)
If your cluster was created before per-node Ed25519 pinning, hosts will fail closed (`HTTP 403`) on handover, secret rotation, admin/owner changes, and permission updates until each member's key is pinned:

1. Update PassMyWorld on every host in the group.
2. On the Cluster Owner's PC (and each member's PC), run `mcserver peers` and copy the printed **`Ed25519 key`** (verify the 16-char `fp` fingerprint out-of-band over Discord/chat).
3. On any host that shows `[key: UNPINNED]`, run:
   ```bash
   mcserver trust-owner <owner_ed25519_public_key>
   mcserver trust-key <member_node_id> <member_ed25519_public_key>
   ```
   *(Alternatively, generate a fresh invite on the owner with `mcserver pair-init --invite` and re-run `mcserver pair-join "<token>"` on the friend's PC.)*
4. If using Cloud mode, re-deploy `cloudflare_worker/worker.js` and verify with `mcserver status`.

---

## 8. Crash & Mid-Session Laptop-Close Recovery

- **If a host closes their laptop lid or loses power while Minecraft is running:**
  The lock stays `running` / `dirty` on the Coordinator, so other friends get a **fail-closed** stop preventing world divergence.
  - **Normal recovery:** When that host boots back up, `mc_agent.py` starts automatically; either `mcserver on` on a friend's PC syncs via live P2P handover (if MC stopped cleanly) or the host runs `mcserver off` / `mcserver sync-push`.
  - **Hardware failure recovery:** After physically confirming the old PC is powered OFF, run `mcserver recover --confirm-peer-offline` to advance the epoch and recover hosting (note: unsynced changes made strictly after the last Cloud/P2P sync stay on the unreachable disk).
- **If network disconnects mid-download (`mcserver on` / `handover`):**
  Files write to `.mc-sync-staging/<transfer_id>/` as `.part` files and swap into your server directory **only after 100% SHA-256 verification** (with rollback staging protection). Re-running `mcserver on` resumes cleanly from already verified files.

---

## 9. Configuration Reference (`cluster_config.json`)

Stored under `%LOCALAPPDATA%\mc-host-manager\` (Windows) or `~/.local/state/mc-host-manager/` (Linux). Single-server installs use root `cluster_config.json`; multi-server setups store isolated configs in `profiles/<profile>/cluster_config.json` (plus `active_profile.txt`), auto-assigning separate `agent_port` (`7842`, `7843`, ...) and isolated Azure `cloud_prefix` (`clusters/<cluster_id>`) when sharing a container.

| Key | Default / Notes |
|---|---|
| `enabled` | `true` once joined/initialized as multi-host cluster |
| `profile_name` | Profile slug name (when using multiple server profiles) |
| `cluster_id` / `cluster_secret` | Unique cluster name and shared 256-bit hex HMAC secret |
| `cloud_prefix` | Optional S3 / Azure Blob path prefix (`clusters/<id>`) auto-set if sharing one bucket/container across servers |
| `cloud_storage_type` | `"presign"` (Worker-issued URLs), `"s3"` (B2 / R2), or `"azure"` |
| `cloud_auth_mode` | `"presign"` (recommended — no storage secrets on hosts), `"legacy"`, or `""` (auto) |
| `cloud_s3_endpoint` / `cloud_s3_bucket` / `cloud_s3_region` | S3-compatible endpoint, bucket name, and region |
| `cloud_s3_access_key` / `cloud_s3_secret_key` | S3 access credentials (`MC_S3_ADMIN_KEY` / `MC_S3_ADMIN_SECRET` env vars supported for `cloud-cleanup`) |
| `duckdns_domain` / `duckdns_token` | Optional custom DuckDNS hostname + token updated on Tailscale crossplay start |
| `node_id` / `node_name` | Unique host ID (`<host>-<os>-<4hex>`) and display name |
| `server_dir` / `backups_dir` | Local Minecraft server directory and `.tar.gz` backups directory |
| `server_jar` | Startup server JAR filename (e.g. `fabric-server-launch.jar`) |
| `mc_port` / `voicechat_port` | Game TCP port (`25565`) and Simple Voice Chat UDP port (`24454`) |
| `agent_port` | Background `mc_agent.py` port (`7842`) |
| `min_ram` / `max_ram` | JVM heap bounds (`-Xms` / `-Xmx`, e.g. `1536M` / `3584M`) |
| `startup_timeout_seconds` | Max startup readiness wait (`180`, env `MC_STARTUP_TIMEOUT_SECONDS`, minimum `30`) |
| `backup_retention` | Max verified archives kept per backup type (`10`) |
| `pre_sync_backup` | `"delta"` (default — fast changes-only), `"full"`, or `"off"` |
| `auto_sync_offline_changes` | `true` (default) — auto-push stopped offline mod/config edits to Cloud |
| `allow_console` | `true` (creator host default) / `false` (invited friend default) |

---

## 10. Troubleshooting & Clean Uninstall

- **401 HMAC / Timestamp skew on dual-boot Windows:**
  Sync Windows clock to UTC internet time: run `w32tm /resync /force` as Administrator (or click **Sync now** in Windows Settings → Date & time).
- **Java Native Memory (`mmap`) / OOM crash on Windows startup:**
  Lower `min_ram` / `max_ram` in `cluster_config.json` (or `start.bat`) so JVM `-Xmx` fits comfortably inside available free RAM/pagefile (e.g. `1536M` / `3584M`).
- **Fail-closed error ("previous host unreachable" / crashed PC):**
  Wait for the previous host PC to come back online (`mcserver on` auto-resumes), **or** if their PC died/is confirmed permanently offline, run:
  ```bash
  mcserver recover --confirm-peer-offline
  ```
- **Cleanly Uninstall Everything:**
  - Stop Minecraft first (`mcserver off`), optionally leave the cluster (`mcserver leave`).
  - **Linux:** run `bash uninstall.sh` (or `linux/uninstall-mch-manager.sh`)
  - **Windows:** run `uninstall.bat`
  - Removes agent service/task, firewall rules, `PATH` wrapper, and state config (never deletes your Minecraft world unless you explicitly type the `DELETE-WORLD` confirmation).
