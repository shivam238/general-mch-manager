# Setup Guide — `mcjehm-cli` (Minecraft Java Edition Hosting Manager - CLI)

## 1. Install on Primary Host (Server Creator)

### Linux
```bash
bash setup.sh
```

### Windows 10 / 11
Right-click **`setup.bat`** -> **Run as administrator** (allows automatic Windows Firewall rules for TCP `25565`, UDP `24454`, and agent TCP `7842`).

At the end of installation, **`mcserver wizard`** launches automatically:
1. Choose **`[1] Create a NEW shared Minecraft server cluster`**.
2. Enter your SMP/cluster name, display name, and point to your existing Minecraft server folder (or a new folder path). The wizard detects `.jar` files (`server.jar`, `paper.jar`, `fabric-server-launch.jar`, `forge`, etc.) and `server.properties` ports automatically.
3. Choose whether invited friends can access `mcserver console` (`y/N`).
4. Choose coordination mode:
   - **`[1] P2P Direct via Tailscale`** (100% free, no cloud setup needed; the current host PC stays online when another friend switches hosting).
   - **`[2] Always-On Cloud (Cloudflare Worker + Azure Blob)`** (host even when friends' PCs are OFF).
5. Copy the printed **`MCHOST-PAIR-v1:...`** invite token and share it **privately** (DM) with trusted friends.

> **Security Note:** Treat `MCHOST-PAIR-v1:...` tokens and `cluster_secret` like passwords — anyone with the token can download and host your world.

---

## 2. Install on Friends' PCs (2nd, 3rd, 4th+ Hosts)

1. Share this repository (or the downloaded archive) + the private `MCHOST-PAIR-v1:...` invite token with your friend.
2. Friend runs **`bash setup.sh`** (Linux) or **`setup.bat`** (Windows).
3. In the wizard, choose **`[2] Join an EXISTING friend's cluster`**, paste the token, pick their local save path and RAM, and wait for setup completion.
4. Ensure **Tailscale** is signed in and connected (if sharing across different Tailscale accounts, approve the Tailscale machine share and ensure Tailscale ACL allows TCP `7842`).
5. When ready to play, run **`mcserver on crossplay`** (for public/Playit hosting, run `playit` once to claim their free Playit tunnel agent).
6. When finished playing, always run **`mcserver off`** and let it finish cleanly.

---

## 3. Optional Always-On Cloud Setup (Cloudflare Worker + Azure Blob)

If you want friends to host even while your PC is shut down:

1. **Deploy the Cloudflare Worker Lock (`cloudflare_worker/`):**
   ```bash
   cd cloudflare_worker
   npx wrangler login
   npx wrangler deploy
   ```
   Copy your deployed Worker URL (e.g. `https://mc-host-coordinator.<subdomain>.workers.dev`) and set the same `cluster_secret` (shown after `mcserver wizard`, or stored in `cluster_config.json`) on Cloudflare:
   ```bash
   npx wrangler secret put CLUSTER_SECRET
   ```
2. **Create an Azure Blob Storage Container:**
   - Create a StorageV2 `Standard_LRS` account and a private container (e.g. `my-smp`).
   - Generate a container SAS URL with permissions **`rcwl`** (Read, Create, Write, List — omit `d`/Delete from shared friend tokens so friends cannot delete cloud history).
3. **Seed World & Cleanup:**
   - Paste the Worker URL + SAS URL during `mcserver wizard` (or update `cluster_config.json`), then run `mcserver sync-push` to upload the initial server state.
   - Periodically run `mcserver cloud-cleanup --keep 5` on the storage owner's machine (with Azure CLI logged in) to prune old overwritten chunk blobs while keeping the latest 5 snapshots intact.

---

## 4. Non-Interactive / Headless Usage

Both `setup.sh` / `linux/install-linux.sh` and `windows/install-windows.ps1` support unattended flags, and `mcserver wizard` supports CLI flags:

```bash
mcserver wizard --role host --cluster "My SMP" --server-path ~/Games/minecraft/my_smp --jar paper.jar --non-interactive
mcserver wizard --role join --token "MCHOST-PAIR-v1:..." --server-path ~/Games/minecraft/my_smp --non-interactive
```

---

## 5. Uninstall

- **Linux:** `bash uninstall.sh`
- **Windows:** Double-click `uninstall.bat` (or Run as administrator to also remove Windows Firewall rules)

By default, your Minecraft world & backups folder is preserved unless you explicitly type `DELETE-WORLD`.
