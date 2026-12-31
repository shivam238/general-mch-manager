<p align="center">
  <img src="assets/icon.png" alt="PassMyWorld Logo" width="144" />
</p>

# `passmyworld-cli` — Shared Multi-Host Minecraft Server Manager

Cross-platform (**Linux + Windows 10/11**) multi-host Minecraft Java Edition hosting manager (`mcserver` CLI) with **single-active-host locking**, **verified delta synchronization**, **multi-server profiles**, **fast changes-only pre-sync backups**, and a guided **Setup Wizard**.

Built so **2, 3, or any number of trusted friends** (mixing Linux and Windows) can share and co-host the **exact same Minecraft server**—Vanilla, Paper, Purpur, Fabric, Cardboard, Forge, or NeoForge—using simple commands (`mcserver on`, `mcserver off`, `mcserver status`, `mcserver backup`, `mcserver restore`) without ever running two copies at once or corrupting world saves.

---

## Why Use This?

- **No 24/7 paid hosting needed:** Whoever wants to play starts the server on their own PC.
- **No world corruption / split-brain:** Only **one host** can hold the active lock at any time (fail-closed).
- **Zero manual ZIPping or file copying:** World saves, `mods/`, `plugins/`, `config/`, `server.properties`, and JARs sync incrementally by SHA-256 hash—unchanged files are skipped in milliseconds.
- **Play even if your friend's PC is OFF (Cloud Mode):** When enabled with Cloudflare Worker + **Free S3 Storage (Backblaze B2 / Cloudflare R2)** or Azure Blob Storage, the latest snapshot stays in Cloud so anyone in the group can boot the server anytime.
- **Run multiple independent servers on one PC:** Keep separate profiles (`alpha-smp`, `skyblock-smp`, etc.) with isolated configs, ports, and Cloud prefixes.

---

## How It Works

Every host runs a lightweight local background daemon (`mc_agent.py` on port `7842+`). When you run `mcserver on` or `mcserver off`, the CLI coordinates with peers and (when configured) your Cloudflare Durable Object lock + S3 / Azure Blob storage:

```mermaid
flowchart LR
    CLI["mcserver CLI (mc_cli.py)"] --> Agent["mc_agent.py Daemon (:7842+)"]
    Agent --> MC["Minecraft Java + Tailscale / Playit.gg"]
    Agent --> Watcher["OfflineAutoSyncWatcher (30s idle check)"]
    Agent <-->|"HMAC-SHA256 P2P Sync"| Peer["Friends' mc_agent.py"]
    Agent <-->|"Atomic Epoch Lock"| CF["Cloudflare Worker + Durable Object"]
    Agent <-->|"Delta Objects & Manifests"| S3["Backblaze B2 / R2 / Azure Blob"]
```

### Step-by-Step Lifecycle

1. **`mcserver on` (Starting on your PC):**
   - Checks local `mc_port` conflicts **before** touching any cluster lock.
   - Checks Cloudflare DO lock & reachable peers in parallel (`query_peers_parallel`).
   - If another friend is still running Minecraft (or is online with unpushed offline mod edits), triggers a **live P2P handover**: gracefully saves & stops their server, pulls only changed files into a temporary staging folder, verifies every SHA-256 checksum, creates a fast **Delta Pre-Sync Backup** (`pre-sync-delta-*.tar.gz`) of overwritten/deleted files, and transfers exclusive ownership (`epoch + 1`).
   - If the previous host's PC is **OFF** and Cloud Mode is synced, pulls only changed objects from Azure Blob (`24` parallel download threads) and acquires the Cloud lock.
   - Launches Java + chosen networking providers (`Tailscale`, `Playit.gg`, or `Azure / SSH Relay`).
2. **While Stopped (`OfflineAutoSyncWatcher`):**
   - If the current owner adds/edits mods or configs while Minecraft is stopped, the lightweight `mc_agent.py` watcher detects the settled change via fast `os.scandir` + `(size, mtime_ns)` stat cache and pushes the delta to Cloud automatically.
3. **`mcserver off` / `mcserver stop` (Finishing your session):**
   - Sends `save-all` + `stop` to Minecraft, cleans up Playit/relay while **preserving your personal Tailscale connection**, optionally creates a full verified backup, pushes updated files to Cloud, and marks the cluster `stopped | synced`.

### Crash / Mid-Session Laptop-Close Protection (Fail-Closed)

- **Mid-transfer cut / Wi-Fi drop:** Incoming files download into `.mc-sync-staging/` as `.part` files and only swap into your server directory once **100%** of SHA-256 hashes verify. Re-running `mcserver on` resumes cleanly from verified staged files.
- **Previous host shut lid without `mcserver off`:** The cluster refuses to let another host start un-synced (preventing split-brain) until the previous host comes back online or runs `mcserver sync-push`. If a PC suffered permanent hardware loss and is physically confirmed OFF, `mcserver recover --confirm-peer-offline` provides break-glass recovery.

---

## Key Features

- **Cross-Platform Installer (`setup.sh` & `setup.bat`):** Sets up Python `3.10+`, dependencies (`requests`, `psutil`), Java check, signed `playit` binary auto-download, Tailscale guidance/checks, firewall rules, background service (`systemd --user` on Linux / Scheduled Task on Windows), Windows dual-boot UTC clock check (`w32tm`), and `mcserver` on `PATH`.
- **Two Coordination Modes:**
  1. **P2P Direct via Tailscale** *(100% free, zero cloud accounts required)*
  2. **Always-On Cloud Mode** *(Cloudflare Worker Durable Object + Backblaze B2 / Cloudflare R2 S3 or Azure Blob Storage — host anytime even when friends are offline)*
- **Multi-Server Profile Support:** `mcserver setup --new-profile`, `mcserver servers`, `mcserver use <profile>`, and `--server <name>` / `-s <name>`. Auto-migrates single-server configs, allocates unique `agent_port`s, and isolates shared Azure containers / S3 buckets with `cloud_prefix = clusters/<cluster_id>/`.
- **Fast Verified Backups & Restores:**
  - Instant **Delta Pre-Sync Backups** (`pre-sync-delta-*.tar.gz`) before incoming syncs (`--no-backup` to skip)
  - Differential changes-only snapshots via `mcserver backup` & full `.tar.gz` + `.sha256` snapshots via `mcserver backup all`
  - Atomic rollback restore via `mcserver restore` (supports Full, Differential, and Pre-Sync Delta backups)
  - Safe manifest-aware Azure cleanup via `mcserver cloud-cleanup --keep N --dry-run`
- **Security & Moderation:**
  - All P2P & Cloud HTTP requests use HMAC-SHA256 signatures + real timestamp/nonce replay protection (`±120s`, deduplicated per nonce until window expiry).
  - Local agent control routes (`/v1/local/*`) require a user-only local token (`X-MC-Local-Token`), reject browser `Origin` headers, and validate loopback `Host` headers to prevent browser CSRF and DNS rebinding attacks.
  - Invited Windows friends have `mcserver console` disabled by default (`allow_console: false`) unless explicitly enabled (`--allow-friends-console`).
  - `mcserver kick <node_id>` revokes peer access and rotates `cluster_secret` across remaining online peers; `mcserver leave` cleanly disconnects a host without deleting local worlds.
  - **Treat Invite Tokens Like Passwords:** `MCHOST-PAIR-v1:...` tokens contain your shared `cluster_secret` (and Azure Blob SAS link if Cloud Mode is enabled). Anyone with the token can join and access cluster files—share only over private DM and never post publicly. If leaked, run `mcserver rotate-secret` (or `mcserver kick <id>` to revoke a member) and rotate your Cloud SAS/secret.
  - **Only invite people you fully trust:** Synced `mods/` and `plugins/` contain executable JVM code run automatically on every host that starts the server.

---

## Quick Start (1-File Download — Install + Auto-Update)

You don't need to clone or extract the whole repository. Just download **one file** for your OS — the **same file** handles first-time installation **and** all future updates (while keeping your tokens, profiles, worlds, and backups intact):

- **Windows 10 / 11:**
  1. Download **[`passmyworld-windows.bat`](https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-windows.bat)** *(no `git` required)*.
  2. Double-click it *(if Windows SmartScreen shows "Windows protected your PC", click **More info → Run anyway**)*.
  3. Keep it anywhere (e.g. Desktop) — double-click the same file anytime to update later!

- **Linux (Fedora, Ubuntu, Debian, Arch, etc.):**
  ```bash
  curl -fsSL https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-linux.sh -o passmyworld-linux.sh
  bash passmyworld-linux.sh
  ```
  Run `bash passmyworld-linux.sh` (or `bash ~/.local/share/mc-host-manager/repo/update.sh`) anytime later to update without re-running the wizard.

<details>
<summary>Alternative: Manual git clone / ZIP install</summary>

1. Clone or extract:
   ```bash
   git clone https://github.com/shivam238/passmyworld-cli.git
   cd passmyworld-cli
   ```
2. Run `bash setup.sh` (Linux) or `setup.bat` (Windows), and `bash update.sh` / `update.bat` to update later.

</details>

### Next: Create or Join a Cluster

- **Primary Host:** Pick **`[1] Create a NEW shared Minecraft server cluster`** in `mcserver wizard`, confirm your server directory/JAR/ports, and send the generated command **via private DM only** *(the token holds your cluster secret & Cloud SAS URL — treat it like a password)*:
  ```bash
  mcserver pair-join "MCHOST-PAIR-v1:..."
  ```
- **Friends (`2nd`, `3rd`, `4th+` hosts):** Run the installer on their PC, choose **`[2] Join an EXISTING friend's cluster`** (or run `mcserver pair-join "<token>"`), then verify connectivity with `mcserver status`.

---

## Essential Commands

| Command | Purpose |
|---|---|
| `mcserver wizard` / `setup` | Run interactive Setup Wizard (new cluster or friend join) |
| `mcserver on` | Interactive mode & provider selector menu |
| `mcserver on local [--no-backup]` | Start locally (`localhost` + LAN IP only) |
| `mcserver on crossplay [providers...]` | Start with `tailscale`, `playit`, `azure`/`relay`, or `full` |
| `mcserver on public [--no-backup]` | Start with Playit.gg + Tailscale together |
| `mcserver off` / `stop` | Graceful save + stop, clean up providers, optional backup, & Cloud push |
| `mcserver restart` / `full restart` | Restart server preserving active providers |
| `mcserver status` | Boxed status dashboard (host, lock, ports, Cloud state, online peers) |
| `mcserver backup [all]` / `restore [index]` | Create changes-only diff backup (`all` for full) or restore Full / Diff / Delta |
| `mcserver servers` / `use <profile>` | List server profiles or switch active server (`--server <name>` for one-shot) |
| `mcserver server-remove <profile>` | Remove a saved profile (preserves Minecraft world files on disk) |
| `mcserver pair-init [--invite\|--append]` | Generate a multi-host invite token |
| `mcserver pair-join "<token>"` | Join a cluster (auto-creates a separate profile if you already host another) |
| `mcserver peers` / `peer-add` / `peer-remove` | Inspect or edit cluster peer list |
| `mcserver kick <id>` / `rotate-secret` / `leave` | Revoke peer + rotate secret, rotate leaked token secret, or leave cleanly |
| `mcserver sync-push` / `cloud-cleanup` | Manually push stopped state or prune old Azure snapshots (`--dry-run` ok) |
| `mcserver recover --confirm-peer-offline` | Break-glass ownership recovery if previous owner hardware died |
| `mcserver help` | Show categorized in-terminal command reference |

---

## Documentation & License

- **Complete User Manual & Technical Reference:** [GUIDE.md](GUIDE.md)
- **Cloudflare Worker + Azure Blob Setup Guide:** [SETUP.md](SETUP.md)
- **Cloudflare Worker Source:** [cloudflare_worker/worker.js](cloudflare_worker/worker.js)
- **License:** MIT ([LICENSE.md](LICENSE.md))
