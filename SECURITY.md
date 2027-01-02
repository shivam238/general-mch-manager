# Security Policy — `passmyworld-cli`

## Supported Versions

Security fixes are applied to the `main` branch and latest GitHub Release installers (`passmyworld-linux.sh` / `passmyworld-windows.bat`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue containing exploit details, credentials, SAS tokens, or cluster secrets.

Report vulnerabilities privately to the repository maintainer via GitHub Security Advisories (**Security → Report a vulnerability**). Include:

- Affected file/component and version/commit
- Reproduction steps or minimal proof of concept
- Potential impact (data loss, auth bypass, secret exposure, RCE)

## Security Model Summary

- **Control Plane Authentication:**
  - Shared HMAC-SHA256 cluster signature (`X-MC-Cluster-TS`, `X-MC-Cluster-Nonce`, `X-MC-Cluster-Sig`, ±180s window, replay nonce cache)
  - Per-node Ed25519 identity (`node_ed25519.json`, POSIX `0600`) pinned on join; Worker supports cluster-bound v2 signatures (`X-MC-Ed-Sig-Ver: 2`) alongside backward-compatible v1 (**keep `REQUIRE_CLUSTER_BOUND_ED25519` unset until all clients ship v2 signing**)
- **Cloud Storage Isolation:**
  - Recommended mode is `cloud_auth_mode: "presign"` where storage secrets stay exclusively on the Cloudflare Worker and clients receive short-lived (`<= 300s`) create-only/read-only/delete-scoped URLs gated by Durable Object leases
  - Legacy mode shares long-lived S3/Azure credentials across hosts; migrate to `presign` and rotate provider keys when hardening an existing cluster
- **Local Control API:** Bound to loopback with random local bearer token (`0600`), `Origin` rejection, and loopback `Host` header validation.
- **Pure-Python Cryptography Tradeoff:** `utils/ed25519.py` uses pure Python (zero native build dependencies, works cleanly on minimal Linux distros and embedded Windows Python) rather than a compiled library like `cryptography`; big-integer math in Python is not strictly constant-time, which is documented as an accepted tradeoff for small trusted friend groups.
- **Archives & Sync:** Tar/zip/delta restores reject path traversal, symlinks, special files (FIFO/device), decompression ratio bombs, and duplicate manifests; S3/Azure XML responses forbid DTD/entity declarations (XXE & billion laughs).
- **Secrets Handling & Clean Sharing:** Never commit `.env`, `.dev.vars`, `wrangler.dev.jsonc`, or real `cluster_config.json` files. Use `MC_S3_ADMIN_KEY` / `MC_S3_ADMIN_SECRET` env vars rather than CLI flags when running `cloud-cleanup`. When sharing source bundles, use `git archive -o passmyworld.zip HEAD` to exclude local caches (`.pytest_cache`, `__pycache__`, `.wrangler`).
