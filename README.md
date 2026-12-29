# General MC Host Manager

Cross-platform (**Linux + Windows**) shared multi-host Minecraft server manager with single-active-host locking, safe verified delta synchronization, automated backups/restores, and a guided **Setup Wizard**.

Built so **2, 3, or any number of trusted friends** (on Linux or Windows) can safely host the **same** Minecraft Java/modded/Paper/Fabric/Forge world using familiar terminal commands (`mcserver on`, `mcserver off`, `mcserver status`, `mcserver backup`, `mcserver restore`) without ever running two copies at once or corrupting world files.

---

## Features

- **Interactive Friendly Setup Wizard (`mcserver wizard` / `mcserver setup`):**
  - Guides you step-by-step to **create a new cluster** (auto-detecting existing server folders, `.jar` files, `server.properties` ports, RAM, and `start.sh`/`start.bat`) or **join a friend's cluster** with a single invite token.
- **True Cross-Platform CLI (`Linux` + `Windows 10/11`):**
  - Same `mcserver` commands on Bash, PowerShell, and CMD.
  - Background `mc_agent.py` runs via `systemd --user` on Linux or Scheduled Task on Windows.
- **Single-Active-Host Safety (Fail-Closed):**
  - Guarantees two friends cannot start the same server simultaneously.
  - Uses local OS locks + HMAC-SHA256 signed peer heartbeats + epoch fences (and optional atomic Cloudflare Durable Object lock in Cloud Mode).
  - Never assumes an unreachable host is stopped.
- **Two Coordination Modes:**
  1. **P2P Direct Sync via Tailscale (100% Free, zero cloud accounts):** When Friend B runs `mcserver on`, Friend A gracefully stops, creates a verified `.tar.gz` + `.sha256` backup, transfers only changed files with SHA-256 verification, and transfers exclusive ownership.
  2. **Always-On Cloud Mode (Cloudflare Worker + Azure Blob Storage):** Any friend can host even when all other friends' PCs are **turned OFF**. `mcserver off` pushes verified file deltas to Azure Blob and updates the Cloudflare Durable Object lock; the next host pulls only changed chunks and acquires the lock. Includes safe manifest-aware `mcserver cloud-cleanup`.
- **Multi-Host Mesh (`2, 3, 4+` friends):**
  - Universal invite tokens (`mcserver pair-init --invite`) + automatic peer endpoint discovery (`mcserver peers`, `mcserver peer-add`, `mcserver peer-remove`).
- **One-Click Clean Uninstall:**
  - `uninstall.sh` (Linux) / `uninstall.bat` (Windows) removes services, firewall rules, PATH entries, and config safely (with a running-server safety guard and optional `DELETE-WORLD` prompt).

---

## Quick Start

### 1. Clone / Download

```bash
git clone https://github.com/shivam238/general-mch-manager.git
cd general-mch-manager
```

### 2. Run Setup + Friendly Wizard

**On Linux (Fedora, Ubuntu, Debian, Arch, etc.):**
```bash
bash setup.sh
```

**On Windows 10 / 11:**
Right-click `setup.bat` -> **Run as administrator** *(or run in PowerShell: `powershell -ExecutionPolicy Bypass -File windows\install-windows.ps1`)*.

The installer automatically checks/installs Python 3.10+, `requests`, Java 21+, **Tailscale**, firewall rules, `mcserver` on PATH, the background agent service, and starts **`mcserver wizard`**.

---

## Common Commands

| Command | Purpose |
|---|---|
| `mcserver wizard` | Interactive Setup Wizard (reconfigure anytime) |
| `mcserver on` | Interactive startup mode/provider menu |
| `mcserver on local` | Start server locally (`localhost` + LAN) |
| `mcserver on crossplay [playit\|tailscale\|relay\|full]` | Start with public / Tailscale connectivity |
| `mcserver off` | Graceful stop + backup prompt + Cloud sync (if configured) |
| `mcserver restart` / `mcserver full restart` | Restart server preserving active providers |
| `mcserver status` | Show local server, Cloud lock, ports, & all peers |
| `mcserver backup` | Create verified `.tar.gz` + `.sha256` backup |
| `mcserver restore [archive\|index]` | Verify & restore any local `.tar.gz` backup |
| `mcserver console` | Attach to live console (respects `allow_console` policy) |
| `mcserver pair-init [--invite\|--append]` | Generate a multi-host invite token |
| `mcserver pair-join "<token>"` | Join a cluster with an invite token |
| `mcserver peers` / `peer-add` / `peer-remove` | Inspect or manage multi-host peers |
| `mcserver sync-push` | Push stopped local state to Cloud |
| `mcserver cloud-cleanup [--keep 5] [--dry-run]` | Prune stale cloud snapshots beyond latest N |
| `mcserver recover --confirm-peer-offline` | Break-glass recovery if a host died permanently |

---

## Documentation & License

- Complete User & Technical Reference: [GUIDE.md](GUIDE.md)
- Detailed setup & Cloud deployment guide: [SETUP.md](SETUP.md)
- Cloudflare Worker + Durable Object source: [cloudflare_worker/worker.js](cloudflare_worker/worker.js)
- License: MIT ([LICENSE.md](LICENSE.md))
