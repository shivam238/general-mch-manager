<div align="center">
  <img src="assets/icon.png" alt="PassMyWorld logo" width="144" />
  <h1>PassMyWorld</h1>
  <p><strong>One world. Many hosts. No 24/7 server.</strong><br>
  Co-host a Minecraft Java server with your friends across Linux and Windows.<br>
  Whoever wants to play hosts it — and the latest world follows them.</p>
  <p>
    <a href="https://github.com/shivam238/passmyworld-cli/releases/latest"><img src="https://img.shields.io/github/v/release/shivam238/passmyworld-cli?style=flat-square&color=0ea5e9&label=Release" alt="Latest Release" /></a>
    <a href="https://github.com/shivam238/passmyworld-cli/actions/workflows/ci.yml"><img src="https://github.com/shivam238/passmyworld-cli/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/shivam238/passmyworld-cli/actions/workflows/cross-platform-ci.yml"><img src="https://github.com/shivam238/passmyworld-cli/actions/workflows/cross-platform-ci.yml/badge.svg" alt="Cross-Platform CI" /></a>
    <img src="https://img.shields.io/badge/Linux%20%7C%20Windows-2d333b?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Python-3.10%2B-2d333b?style=flat-square" alt="Python" />
    <img src="https://img.shields.io/badge/Java-21%2B%20%7C%2025-2d333b?style=flat-square" alt="Java" />
    <a href="LICENSE.md"><img src="https://img.shields.io/badge/License-MIT-2d333b?style=flat-square" alt="License" /></a>
  </p>
  <p>
    <a href="#-get-started">Get started</a> ·
    <a href="#-compatibility">Compatibility</a> ·
    <a href="#-commands">Commands</a> ·
    <a href="#-how-it-works">How it works</a> ·
    <a href="#-security">Security</a> ·
    <a href="CHANGELOG.md">Changelog</a> ·
    <a href="GUIDE.md">Full guide</a>
  </p>
</div>

<br>

Your group has one world, but it lives on one friend's PC. When they're offline, nobody plays. **PassMyWorld** lets the next person pick it up right where the last one left off.

```bash
mcserver on    # pull the latest world and start hosting
mcserver off   # save, stop, and sync it for the next friend
```

<p align="center">
  <img src="assets/screenshot-menu.png" alt="PassMyWorld interactive terminal dashboard" width="100%" />
</p>

<details>
<summary><b>Preview: <code>mcserver status</code></b></summary>
<br>
<p align="center">
  <img src="assets/screenshot-status.png" alt="PassMyWorld live cluster status" width="100%" />
</p>
</details>

<br>

## ✦ Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>🔒 One host at a time</strong><br>
      A cluster lock stops two people from running the world simultaneously.
    </td>
    <td width="50%" valign="top">
      <strong>⚡ Delta sync</strong><br>
      Only changed files move, each verified end-to-end with SHA-256.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <strong>☁️ Always-On Cloud mode</strong><br>
      Play even when the last host's PC is off using Cloudflare Worker + R2, B2, or Azure Blob (presigned URLs).
    </td>
    <td valign="top">
      <strong>🛟 Backups & safe rollback</strong><br>
      Full, differential (with empty dirs), and pre-restore safety backups so you never lose progress.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <strong>🚀 Smart Wake-on-Join</strong><br>
      Opt-in loopback listener wakes your server on <code>localhost</code> Join, or relays you to a friend who's already hosting (with Simple Voice Chat UDP support).
    </td>
    <td valign="top">
      <strong>🌙 Idle Auto-Off & Shutdown Guard</strong><br>
      Auto-stops empty servers after 5 min (configurable/off), and holds PC shutdown/sleep until stop & owner-checked cloud sync finish.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <strong>🧩 Any Java server software</strong><br>
      Vanilla, Paper, Purpur, Folia, Spigot, Pufferfish, Leaves, Leaf, Fabric, Quilt, Forge, NeoForge, Mohist, Arclight, CatServer, Magma, Banner, Sponge and more.
    </td>
    <td valign="top">
      <strong>🖥️ Interactive dashboard</strong><br>
      A clean arrow-key menu for friends who prefer not to memorize commands.
    </td>
  </tr>
</table>

---

## ✦ Get started

### 1. Install *(the same file also updates it later)*

| System | Do this |
|---|---|
| **Windows 10 / 11** | Download [`passmyworld-windows.bat`](https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-windows.bat) and double-click it |
| **Linux** | Run the two commands below |

```bash
curl -fsSL https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-linux.sh -o passmyworld-linux.sh
bash passmyworld-linux.sh
```

### 2. Create the group *(first host only)*

```bash
mcserver wizard   # choose "Create a NEW shared cluster"
```

Send the invite token to your friends in a **private message**.

### 3. Join *(everyone else)*

```bash
mcserver pair-join "MCHOST-PAIR-v1:..."
mcserver status
```

### 4. Play

```bash
mcserver on
```

---

## ✦ Compatibility

| Category | Supported | Notes |
|---|---|---|
| **Operating Systems** | **Windows 10/11**, **Linux** (`dnf`, `yum`, `apt`, `pacman`, `zypper`, `apk`) | Mixed Linux + Windows clusters supported. macOS/Android/consoles are not officially supported. |
| **Server Software** | **Vanilla**, **Paper**, **Purpur**, **Folia**, **Spigot**, **Pufferfish**, **Leaves**, **Leaf**, **Fabric**, **Quilt**, **Forge**, **NeoForge**, **Mohist**, **Arclight**, **CatServer**, **Magma**, **Banner**, **Sponge** | Forge/NeoForge 1.17+ launch directly via `run.sh` / `run.bat` (RAM in `user_jvm_args.txt`). Custom `start.sh` / `start.bat` are preserved. |
| **Minecraft Versions** | **26.1+** (Java 25), **1.20.5–1.21.x** (Java 21+), **1.18–1.20.4** (Java 17 via `java_bin`), **≤1.16.5** (Java 8 via `java_bin`) | No hardcoded protocol limit. Bedrock dedicated servers aren't supported (use Geyser plugin on Paper/Fabric for Bedrock players). |
| **Network & Storage** | **Tailscale P2P**, **Cloudflare Worker + R2 / B2 / Azure Blob**, **Playit.gg**, **DuckDNS**, **Simple Voice Chat** | Lightweight Python 3.10+ (`requests`, `psutil`) + pure-Python stdlib networking. |

> **Live-verified on Linux:** Vanilla `1.20.4` (Java 17), Vanilla `26.4.1` (Java 25), Paper `26.4.1` (Java 25), NeoForge `26.3.0.122` (`run.sh`, Java 25), and Fabric + Cloudflare Worker (`mc-host-coordinator`). Native Windows runtime, live Azure/R2/B2 buckets, and 2-PC real-world handover should still be validated on a test world before migrating an irreplaceable SMP.

---

## ✦ Commands

| Command | What it does |
|---|---|
| `mcserver menu` | Open the interactive dashboard |
| `mcserver on` · `off` | Start or stop hosting (syncs automatically) |
| `mcserver pause` · `resume` | Stop Minecraft briefly, keep tunnel/network up |
| `mcserver wake on [--mode crossplay --providers playit,tailscale]` · `off` | Auto-start on `localhost:<port>` Join (opt-in, loopback-only) |
| `mcserver idle` · `idle off` | Auto-stop empty server after 5 min (default ON; change/disable anytime) |
| `mcserver status --watch` | Live view of host, lock, cloud state, and peers |

<details>
<summary><b>Backups, profiles, ownership and members</b></summary>
<br>

| Command | What it does |
|---|---|
| `mcserver backup [all]` | Back up changes (differential), or everything (full) |
| `mcserver restore` | Roll back safely (creates a pre-restore backup first) |
| `mcserver servers` · `use <profile>` | List or switch server profiles |
| `mcserver owner transfer <id>` | Hand over the Cluster Owner role |
| `mcserver kick <id>` | Remove a member and rotate the secret |
| `mcserver rotate-secret` | Invalidate a leaked invite |
| `mcserver update` | Update in place, keeping worlds and configs |

Run `mcserver help` for the full list.

</details>

---

## ✦ How it works

```mermaid
flowchart LR
  A["Host 1"] <-->|"on: get · off: save"| W["Latest world"]
  W <-->|"on: get · off: save"| B["Host 2"]
```

<sub>In cloud mode the latest world sits in object storage. In peer-to-peer mode it moves directly between PCs.</sub>

### Architecture

Each host runs a lightweight background agent that handles the server, the lock, Wake-on-Join, Shutdown Guard, and sync.

```mermaid
flowchart LR
  CLI["mcserver CLI"] --> Agent["mc_agent.py<br>port 7842+"]
  Agent --> MC["Minecraft server<br>Tailscale / Playit.gg"]
  Agent --> Watcher["Idle auto-stop &<br>shutdown guard"]
  Agent <-->|"HMAC + Ed25519 P2P sync"| Peer["Friend's agent"]
  Agent <-->|"DO lock & presign"| CF["Cloudflare Worker<br>Durable Object"]
  Agent <-->|"delta objects"| S3["B2 / R2 / Azure Blob"]
```

| Mode | Needs | Play while the last host is offline? |
|---|---|---|
| **Peer-to-peer** | Tailscale | No, their PC must be reachable |
| **Cloud** | Cloudflare Worker + B2, R2 or Azure Blob | Yes, once the latest world is uploaded |

Cloud setup is covered in [SETUP.md](SETUP.md).

> [!IMPORTANT]
> End every session with `mcserver off`. If a laptop is shut mid-session, others are blocked from starting an old copy until that PC syncs or you run a recovery command (see [GUIDE.md](GUIDE.md)).

---

## ✦ Security

PassMyWorld is designed for small friend groups who trust each other.

> [!WARNING]
> - **Every member is trusted.** Hosts share `cluster_secret` and verify peer/Worker actions with per-node Ed25519 keys.
> - **Mods and plugins are code.** Synced JARs run on every host's PC.
> - **Invite tokens are sensitive.** In **Presigned Cloud mode** (`cloud_auth_mode: "presign"`), invite tokens omit S3/Azure/DuckDNS secrets and the Cloudflare Worker issues short-lived (`<= 300s`), path- and lease-scoped URLs; in **Legacy Cloud mode**, invite tokens include shared storage credentials.
> - **Use Tailscale for peer-to-peer.** Direct sync is plain HTTP, so don't expose it publicly.

Requests are HMAC-signed with replay protection, cluster/Worker actions require pinned per-node Ed25519 signatures when roles are enabled, handover manifests are signed with the request nonce, and local control routes require a private `0600` token. See [SECURITY.md](SECURITY.md) for full threat-model details and disclosure instructions.

---

## ✦ Documentation

- [GUIDE.md](GUIDE.md) — Full manual and recovery steps
- [SETUP.md](SETUP.md) — Cloudflare Worker and storage setup
- [SECURITY.md](SECURITY.md) — Security model and vulnerability reporting
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v1.0.0` – `v1.2.1`)
- [cloudflare_worker/worker.js](cloudflare_worker/worker.js) — Lock coordinator source

<sub>To export a clean source bundle without caches, run <code>git archive -o passmyworld.zip HEAD</code>.</sub>

<br>

<div align="center">
  <a href="LICENSE.md">MIT License</a> · © 2026–2027 Shivam238 and contributors
</div>
