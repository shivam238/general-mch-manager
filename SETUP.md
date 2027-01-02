# Setup Guide — `passmyworld-cli` (Linux & Windows)

## 1. Install on Primary Host (Server Creator)

### Quickest (1-File Release Installer + Auto-Updater)
- **Linux:**
  ```bash
  curl -fsSL https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-linux.sh -o passmyworld-linux.sh
  bash passmyworld-linux.sh
  ```
- **Windows 10 / 11:** Download **[`passmyworld-windows.bat`](https://github.com/shivam238/passmyworld-cli/releases/latest/download/passmyworld-windows.bat)** and double-click it *(no `git` required; run as administrator if you want automatic Windows Firewall rules for TCP `25565`, UDP `24454`, and agent TCP `7842`)*.

### Manual Git Clone / Source Install
- **Linux:** `bash setup.sh`
- **Windows 10 / 11:** Right-click **`setup.bat`** -> **Run as administrator** (or double-click to install without modifying system firewall).

At the end of installation, a **`PassMyWorld` App Menu / Start Menu Programs shortcut** is added (opens the interactive **`mcserver menu`** dashboard with built-in update check) and **`mcserver wizard`** launches automatically:
1. Choose **`[1] Create a NEW shared Minecraft server cluster`**.
2. Enter your SMP/cluster name, display name, and point to your existing Minecraft server folder (or a new folder path). The wizard detects `.jar` files (`server.jar`, `paper.jar`, `fabric-server-launch.jar`, `forge`, etc.), `server.properties` ports, updates PassMyWorld-managed `start.sh`/`start.bat` with your RAM/JAR choice, and asks to accept the Mojang EULA (`eula.txt`).
3. Choose whether invited friends can access `mcserver console` (`y/N`).
4. Choose coordination mode:
   - **`[1] P2P Direct via Tailscale`** (100% free, no cloud setup needed; the current host PC stays online when another friend switches hosting; optional custom hostname via `mcserver domain set <name>.duckdns.org <token>`).
   - **`[2] Always-On Cloud (Cloudflare Worker + Backblaze B2 / R2 / Azure Blob)`** (host even when friends' PCs are OFF).
5. Copy the printed **`MCHOST-PAIR-v1:...`** invite token and share it **privately** (DM) with trusted friends.

> **Security Note:** Treat `MCHOST-PAIR-v1:...` tokens and `cluster_secret` like passwords — anyone with the token can download and host your world.

---

## 2. Install on Friends' PCs (2nd, 3rd, 4th+ Hosts)

1. Send your friend the 1-file release link (`passmyworld-windows.bat` or `passmyworld-linux.sh`) + the private `MCHOST-PAIR-v1:...` invite token via DM.
2. Friend runs the installer on their PC.
3. In the wizard, choose **`[2] Join an EXISTING friend's cluster`**, paste the token, pick their local save path and RAM, and wait for setup completion. *(If joining via CLI with `mcserver pair-join "<token>"`, any additional cluster is automatically isolated into its own profile and `~/Games/minecraft/<slug>` folder.)*
4. Ensure **Tailscale** is signed in and connected (if sharing across different Tailscale accounts, approve the Tailscale machine share and ensure Tailscale ACL allows TCP `7842`).
5. Click the **`PassMyWorld`** shortcut (or run **`mcserver on crossplay`**) to start hosting; use **`mcserver pause`** / **`mcserver resume`** for quick maintenance breaks without dropping Tailscale/Playit.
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
   - **Recommended — Worker-Issued Presigned Cloud Mode (`cloud_auth_mode: "presign"`):**
     Keep S3/R2/B2 or Azure storage credentials **only on the Cloudflare Worker** so invite tokens (`MCHOST-PAIR-v1:...`) never carry long-lived storage keys, and kicking a member + rotating `CLUSTER_SECRET` stops future URL minting immediately (already-minted URLs expire within `<= 300s`):
     ```bash
     # S3 / R2 / Backblaze B2 (keep keys off friends' PCs):
     npx wrangler secret put S3_ENDPOINT
     npx wrangler secret put S3_BUCKET
     npx wrangler secret put S3_REGION
     npx wrangler secret put S3_ACCESS_KEY
     npx wrangler secret put S3_SECRET_KEY
     # Optional separate delete key for cloud-cleanup:
     npx wrangler secret put S3_ADMIN_ACCESS_KEY
     npx wrangler secret put S3_ADMIN_SECRET_KEY
     # Or for Azure Blob presign mode:
     # npx wrangler secret put AZURE_STORAGE_ACCOUNT
     # npx wrangler secret put AZURE_STORAGE_CONTAINER
     # npx wrangler secret put AZURE_STORAGE_KEY
     # Optional: CLOUD_PREFIX, CLOUD_STORAGE_SECRETS (JSON map), CLUSTER_SECRETS (JSON map)
     ```
     Then choose **`[3] Worker-Issued Presigned URLs`** in `mcserver wizard` (or set `"cloud_auth_mode": "presign"` and clear client storage keys in `cluster_config.json`).
     - **Migrating an existing legacy cluster:** Deploy the updated `worker.js` with the storage secrets above, set `"cloud_auth_mode": "presign"`, remove `cloud_s3_access_key`/`cloud_s3_secret_key`/`cloud_blob_sas_url` from `cluster_config.json`, rotate your old shared storage keys on B2/R2/Azure, and re-run `mcserver pair-init --invite` for new members.
     - **Local isolated Worker testing (`wrangler dev`):** See `cloudflare_worker/wrangler.dev.example.jsonc` for an isolated local dev config. Put secrets in `.dev.vars` (git-ignored) and never commit real credentials.
   - **Legacy Shared-Key Mode — Backblaze B2 / Cloudflare R2 / Azure Blob:**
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
   - Choose Worker-Issued Presigned URLs (`[3]`, recommended), S3 (`[2]`), or Azure Blob (`[1]`) during `mcserver wizard`, then run `mcserver sync-push` to upload the initial server state.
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

## 5. Update & Uninstall

- **Update:** Click the **`PassMyWorld`** Desktop/App shortcut (auto-prompts when updates exist) or run `mcserver update` / `bash update.sh` / `update.bat`. Updates preserve worlds, backups, and cluster configs cleanly.
- **Uninstall:** Run `mcserver uninstall`, `bash uninstall.sh` (Linux), or `uninstall.bat` (Windows; run as administrator to also remove Windows Firewall rules).

By default, your Minecraft world & backups folder is preserved unless you explicitly type `DELETE-WORLD`.
