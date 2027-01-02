<div align="center">
  <img src="assets/icon.png" alt="PassMyWorld logo" width="150" />
  <h1>PassMyWorld</h1>
  <p><strong>One world. Many hosts. No 24/7 server.</strong><br>
  Co-host a Minecraft Java server with your friends on Linux and Windows.<br>
  Whoever wants to play hosts it, and the world follows them.</p>
  <p>
    <a href="https://github.com/shivam238/passmyworld-cli/actions/workflows/ci.yml"><img src="https://github.com/shivam238/passmyworld-cli/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <img src="https://img.shields.io/badge/Linux%20%7C%20Windows-2d333b?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Python-3.10%2B-2d333b?style=flat-square" alt="Python" />
    <img src="https://img.shields.io/badge/Java-21%2B-2d333b?style=flat-square" alt="Java" />
    <a href="LICENSE.md"><img src="https://img.shields.io/badge/License-MIT-2d333b?style=flat-square" alt="License" /></a>
  </p>
  <p>
    <a href="#-get-started">Get started</a> ·
    <a href="#-commands">Commands</a> ·
    <a href="#-how-it-works">How it works</a> ·
    <a href="#-security">Security</a> ·
    <a href="GUIDE.md">Full guide</a>
  </p>
</div>

<br>

Your group has one world, but it lives on one person's PC. When they're offline, nobody plays. **PassMyWorld** lets the next person pick it up where the last one left off.

```bash
mcserver on    # get the latest world and start hosting
mcserver off   # save, stop, and hand it on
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
      A cluster lock stops two people running the world at once.
    </td>
    <td width="50%" valign="top">
      <strong>⚡ Delta sync</strong><br>
      Only changed files move, each verified with SHA-256.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <strong>☁️ Cloud mode</strong><br>
      Keep playing even when the last host's PC is off.
    </td>
    <td valign="top">
      <strong>🛟 Backups and rollback</strong><br>
      Full, differential and pre-sync backups you can restore.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <strong>🧩 Your server, your way</strong><br>
      Vanilla, Paper, Purpur, Folia, Spigot, Pufferfish, Leaves, Leaf, Fabric, Quilt, Forge, NeoForge, Mohist, Arclight, CatServer, Magma, Banner, Sponge and more.
    </td>
    <td valign="top">
      <strong>🖥️ Terminal dashboard</strong><br>
      An arrow-key menu for friends who don't like commands.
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

## ✦ Commands

| Command | What it does |
|---|---|
| `mcserver menu` | Open the dashboard |
| `mcserver on` · `off` | Start or stop hosting |
| `mcserver pause` · `resume` | Stop Minecraft briefly, keep the network up |
| `mcserver wake on` · `off` | Auto-start on `localhost:<port>` Join (opt-in, loopback-only) |
| `mcserver idle` · `idle off` | Auto-stop empty server after 5 min (default ON; change/disable anytime) |
| `mcserver status --watch` | Live view of host, lock and peers |

<details>
<summary><b>Backups, profiles and members</b></summary>
<br>

| Command | What it does |
|---|---|
| `mcserver backup [all]` | Back up changes, or everything |
| `mcserver restore` | Roll back to a backup |
| `mcserver servers` · `use <profile>` | List or switch servers |
| `mcserver kick <id>` | Remove a member and rotate the secret |
| `mcserver rotate-secret` | Invalidate a leaked invite |
| `mcserver update` | Update, keeping worlds and configs |

Run `mcserver help` for the full list.

</details>

---

## ✦ How it works

```mermaid
flowchart LR
  A["Host 1"] <-->|"on: get · off: save"| W["Latest world"]
  W <-->|"on: get · off: save"| B["Host 2"]
```

<sub>In cloud mode the latest world sits in storage. In peer-to-peer mode it moves directly between PCs.</sub>

### Architecture

Each host runs a small background agent that handles the server, the lock and the sync.

```mermaid
flowchart LR
  CLI["mcserver CLI"] --> Agent["mc_agent.py<br>port 7842+"]
  Agent --> MC["Minecraft server<br>Tailscale / Playit.gg"]
  Agent --> Watcher["Offline auto-sync<br>watcher"]
  Agent <-->|"HMAC-signed P2P sync"| Peer["Friend's agent"]
  Agent <-->|"lock"| CF["Cloudflare Worker<br>Durable Object"]
  Agent <-->|"changed files"| S3["B2 / R2 / Azure Blob"]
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

PassMyWorld is made for small groups who trust each other.

> [!WARNING]
> - **Every member is trusted.** Hosts share `cluster_secret` and verify peer/Worker actions with per-node Ed25519 keys.
> - **Mods and plugins are code.** Synced JARs run on every host's PC.
> - **Invite tokens are sensitive.** In **Presigned Cloud mode** (`cloud_auth_mode: "presign"`), invite tokens omit S3/Azure/DuckDNS secrets and the Cloudflare Worker issues short-lived (`<= 300s`), path- and lease-scoped URLs; in **Legacy Cloud mode**, invite tokens include shared storage credentials.
> - **Use Tailscale for peer-to-peer.** Direct sync is plain HTTP, so don't expose it publicly.

Requests are HMAC-signed with replay protection, cluster/Worker actions (including handover and lock routes) require pinned per-node Ed25519 signatures when roles are enabled, handover manifests are signed with the request nonce, and local control routes require a private token. Upgrading an older cluster? See the Ed25519 key-pinning steps (`mcserver trust-owner` / `mcserver trust-key`) in [GUIDE.md](GUIDE.md#upgrading-an-existing-cluster-ed25519-key-pinning).

---

## ✦ Documentation

- [GUIDE.md](GUIDE.md) — Full manual and recovery steps
- [SETUP.md](SETUP.md) — Cloudflare Worker and storage setup
- [cloudflare_worker/worker.js](cloudflare_worker/worker.js) — Lock coordinator source

<br>

<div align="center">
  <a href="LICENSE.md">MIT License</a> · © 2026 Shivam238 and contributors
</div>
