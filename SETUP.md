# Setup Guide — `passmyworld-cli` (Linux & Windows)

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
   - **`[2] Always-On Cloud (Cloudflare Worker + Backblaze B2 / R2 / Azure Blob)`** (host even when friends' PCs are OFF).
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

## 3. Optional Always-On Cloud Setup (Cloudflare Worker + Backblaze B2 / R2 / Azure Blob)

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
2. **Choose One Free Object Storage Provider:**
   - **Option A — Backblaze B2 (Recommended Free, 10 GB Free, No Credit Card) or Cloudflare R2 (10 GB Free):**
     1. Create a private bucket (e.g. `my-smp`) and note the S3 Endpoint URL (e.g. `https://s3.us-west-004.backblazeb2.com` for B2, or `https://<account_id>.r2.cloudflarestorage.com` for R2).
     2. **Backblaze B2 Lifecycle Rule (Recovery vs Space):**
        - Set **Custom Lifecycle Rule** to keep hidden/prior file versions for **30 days** (`daysFromHidingToDeleting: 30`, `daysFromUploadingToHiding: null`). This lets you recover overwritten/hidden files for 30 days, after which space is freed automatically. (If you want immediate space reclaim after `cloud-cleanup` with zero retention window, choose *"Keep only the last version of the file"*, knowing hidden files purge right away.)
     3. **Application Keys & Trust Model:**
        - **Important:** In both B2 (`writeFiles`) and R2 (Object Read & Write), any key with **write** permission can overwrite or hide an object by name (in B2, omitting `deleteFiles` only blocks permanent version-ID purges; it does *not* stop hiding files by name). Share cloud credentials only with trusted friends.
        - Optional B2 CLI command to create a bucket-scoped key without `deleteFiles` (blocks permanent version deletes, requires B2 CLI):
          `b2 key create --bucket my-smp mc-shared listBuckets,listFiles,readFiles,writeFiles`
        - If you keep a separate Admin key for `mcserver cloud-cleanup`, prefer environment variables so secrets stay out of shell history:
          `MC_S3_ADMIN_KEY=... MC_S3_ADMIN_SECRET=... mcserver cloud-cleanup --keep 5`
   - **Option B — Azure Blob Storage:**
     - Create a StorageV2 `Standard_LRS` account and a private container (e.g. `my-smp`).
     - Generate a container SAS URL with permissions **`rcwl`** (Read, Create, Write, List — omit `d`/Delete from shared friend tokens so friends cannot delete cloud history).
3. **Seed World & Cleanup:**
   - Choose S3 (`[2]`) or Azure Blob (`[1]`) during `mcserver wizard`, then run `mcserver sync-push` to upload the initial server state.
   - Periodically prune old overwritten chunk blobs while keeping the latest 5 snapshots intact:
     - **S3 (B2 / R2):** `mcserver cloud-cleanup --keep 5` (or set `MC_S3_ADMIN_KEY` / `MC_S3_ADMIN_SECRET` env vars — `--admin-key` / `--admin-secret` flags also work)
     - **Azure Blob:** `mcserver cloud-cleanup --keep 5` on the storage owner's machine (with Azure CLI logged in)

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
