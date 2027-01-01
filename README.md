<div align="center">
  <img src="assets/icon.png" alt="PassMyWorld logo" width="128" />
  <h1>PassMyWorld</h1>
  <p><strong>One Minecraft world. Many hosts. No 24/7 server.</strong><br/>
  Whoever wants to play hosts it, and the world follows them.</p>
  <p>
    <a href="https://github.com/shivam238/passmyworld-cli/actions/workflows/ci.yml"><img src="https://github.com/shivam238/passmyworld-cli/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows-444" alt="Platform" />
    <img src="https://img.shields.io/badge/python-3.10%2B-444" alt="Python" />
    <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-444" alt="License" /></a>
  </p>
  <p>
    <a href="#quick-start">Quick start</a> ·
    <a href="#commands">Commands</a> ·
    <a href="#how-it-works">How it works</a> ·
    <a href="#security">Security</a> ·
    <a href="GUIDE.md">Guide</a>
  </p>
</div>

---

## The problem

Your friend group has one world, but it lives on one person's PC. When they're offline, nobody plays. Passing ZIP files around ends in lost builds and two different copies of the same world.

**PassMyWorld** lets trusted friends take turns hosting the same server, with one active host at a time.

```bash
mcserver on    # get the latest world and start hosting
mcserver off   # save, stop, and hand it on
```

---

## Features

- **Single active host:** A cluster lock stops two people running the world at once.
- **Delta sync:** Only changed files move, each verified with SHA-256.
- **Safe handover:** Files are staged and checked before they replace yours.
- **Backups:** Full, differential, and pre-sync backups, with atomic rollback restore.
- **Cloud mode:** Play even when the last host's PC is off (Cloudflare Worker + S3 B2/R2 or Azure Blob).
- **Any server type:** Vanilla, Paper, Purpur, Fabric, Cardboard, Forge, NeoForge, and more.
- **Multiple profiles:** Keep several independent servers on one PC.
- **Terminal menu:** Arrow-key dashboard (`mcserver menu`) for everyone who'd rather not type commands.

---

## Quick start

You need **Java 21+** (25 recommended) and **Python 3.10+**. The installer checks for both.

### Windows 10 / 11

Download [`passmyworld-windows.bat`](https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-windows.bat) and double-click it.

### Linux

```bash
curl -fsSL https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-linux.sh -o passmyworld-linux.sh
bash passmyworld-linux.sh
```

Run the same file again (or `mcserver update`) whenever you want to update.

### Set up your group

1. **First host:** Run `mcserver wizard`, choose **Create a NEW shared cluster**, and send the invite token to your friends in a **private DM**.
2. **Friends:** Install PassMyWorld, then run:
   ```bash
   mcserver pair-join "MCHOST-PAIR-v1:..."
   ```
3. **Everyone:** Verify connectivity with `mcserver status`, then start hosting with `mcserver on`.

---

## Commands

| Command | What it does |
|---|---|
| `mcserver menu` | Open the interactive arrow-key dashboard |
| `mcserver on` / `off` | Start or gracefully stop hosting |
| `mcserver pause` / `resume` | Stop Minecraft briefly, keep Tailscale/Playit up |
| `mcserver status --watch` | Live view of host, lock, pause timer, and peers |
| `mcserver backup [all]` | Back up changes, or create a full `.tar.gz` snapshot |
| `mcserver restore` | Roll back to a verified backup |
| `mcserver servers` / `use <profile>` | List or switch server profiles |
| `mcserver kick <id>` | Remove a member and rotate the cluster secret |
| `mcserver update` | Update PassMyWorld, keeping worlds and configs |

Run `mcserver help` for the full list.

---

## How it works

```mermaid
flowchart LR
  A["Your PC"] <-->|"signed P2P sync"| B["Friend's PC"]
  A <-->|"lock"| C["Cloudflare Worker"]
  A <-->|"files"| D["B2 / R2 / Azure"]
```

| Mode | Needs | Host while others are offline? |
|---|---|---|
| **P2P** | Tailscale | Only if the last host synced and is reachable |
| **Cloud** | Cloudflare Worker + S3-compatible (B2/R2) or Azure Blob | Yes, once the latest world is synced |

Setup for cloud mode is in [SETUP.md](SETUP.md).

> [!IMPORTANT]
> Finish every session with `mcserver off`. If a laptop is closed mid-session, others are blocked from starting an old copy until that PC syncs or you run `mcserver recover --confirm-peer-offline`.

---

## Security

PassMyWorld is built for small groups who trust each other:

- **Every member is effectively an admin.** All hosts share one `cluster_secret` (including `kick` / `rotate-secret` capability).
- **Mods and plugins are code.** Synced JARs run on every host's PC.
- **Invite tokens are passwords.** They contain the cluster secret, and cloud credentials if cloud mode is on—share only via private DM.
- **Use Tailscale for peer-to-peer.** Direct sync uses plain HTTP, so avoid public networks and exposed ports.
- **Signed requests and handover manifests:** Peer requests are HMAC-SHA256 signed with replay protection, handover manifest responses are HMAC-bound to the request nonce, and local control routes (`/v1/local/*`) require a private token + loopback `Host`/`Origin` validation. If a token leaks, run `mcserver rotate-secret` and replace your cloud keys.

---

## Documentation

- [GUIDE.md](GUIDE.md) — Full manual, profiles, pause/resume, and recovery steps
- [SETUP.md](SETUP.md) — Cloudflare Worker and B2 / R2 / Azure storage setup
- [cloudflare_worker/worker.js](cloudflare_worker/worker.js) — Coordinator Durable Object source

## License

[MIT](LICENSE.md) © 2026 Shivam238 and contributors
