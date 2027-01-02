import { DurableObject } from "cloudflare:workers";

const HMAC_WINDOW_SECONDS = 180;
const MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024;
const MAX_PRESIGN_EXPIRES_SECONDS = 300;
const MAX_PRESIGN_BATCH = 50;
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const VALID_CLOUD_REL_KEY_RE = /^(?:manifests\/[0-9a-f]{64}\.json|objects\/[0-9a-f]{64})$/;
const VALID_LIST_PREFIX_RE = /^(?:|manifests\/|objects\/)$/;
const VALID_UPLOAD_ID_RE = /^[A-Za-z0-9._~+/=-]{1,256}$/;
const VALID_HEX64_RE = /^[0-9a-f]{64}$/;
const RESERVED_JS_KEYS = new Set(["__proto__", "constructor", "prototype", "toString", "valueOf", "hasOwnProperty"]);

function isSafeMemberId(id) {
  if (typeof id !== "string") return false;
  const s = id.trim();
  if (!s || s.length > 128 || /[\0\r\n\t]/.test(s)) return false;
  return !RESERVED_JS_KEYS.has(s);
}

function isValidExpectedEpoch(val) {
  return typeof val === "number" && Number.isInteger(val) && val >= 0;
}

function rfc3986Encode(str) {
  return encodeURIComponent(String(str)).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesToBase64(bytes) {
  const arr = new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(String(b64 || "").trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hmacSha256Raw(keyBytes, msg) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return new Uint8Array(sig);
}

function inferS3Region(endpoint, explicitRegion = "") {
  const clean = String(explicitRegion || "").trim();
  if (clean) return clean;
  try {
    const host = new URL(endpoint).hostname.toLowerCase();
    if (host.endsWith(".r2.cloudflarestorage.com")) return "auto";
    const mB2 = host.match(/^s3\.([a-z0-9-]+)\.backblazeb2\.com$/);
    if (mB2) return mB2[1];
    const mAws = host.match(/\.s3[.-]([a-z0-9-]+)\.amazonaws\.com$/);
    if (mAws) return mAws[1];
  } catch {}
  return "us-east-1";
}

function resolvePresignStorage(env, clusterId) {
  if (!env || typeof env !== "object") return null;
  let rawEntry = null;
  const rawMap = String(env.CLOUD_STORAGE_SECRETS || "").trim();
  if (rawMap) {
    try {
      const parsed = JSON.parse(rawMap);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        if (Object.prototype.hasOwnProperty.call(parsed, clusterId) && parsed[clusterId] && typeof parsed[clusterId] === "object") {
          rawEntry = parsed[clusterId];
        } else if (Object.prototype.hasOwnProperty.call(parsed, "*") && parsed["*"] && typeof parsed["*"] === "object") {
          rawEntry = parsed["*"];
        }
      }
    } catch {
      return null;
    }
  }
  if (!rawEntry) {
    const s3Ep = String(env.S3_ENDPOINT || "").trim();
    const s3Bk = String(env.S3_BUCKET || "").trim();
    const s3Ak = String(env.S3_ACCESS_KEY || "").trim();
    const s3Sk = String(env.S3_SECRET_KEY || "").trim();
    const azAcct = String(env.AZURE_STORAGE_ACCOUNT || "").trim();
    const azCont = String(env.AZURE_STORAGE_CONTAINER || "").trim();
    const azKey = String(env.AZURE_STORAGE_KEY || "").trim();
    if (s3Ep && s3Bk && s3Ak && s3Sk) {
      rawEntry = {
        type: "s3",
        endpoint: s3Ep,
        bucket: s3Bk,
        region: String(env.S3_REGION || "").trim(),
        access_key: s3Ak,
        secret_key: s3Sk,
        admin_access_key: String(env.S3_ADMIN_ACCESS_KEY || "").trim(),
        admin_secret_key: String(env.S3_ADMIN_SECRET_KEY || "").trim(),
        prefix: env.CLOUD_PREFIX != null ? String(env.CLOUD_PREFIX) : undefined,
      };
    } else if (azAcct && azCont && azKey) {
      rawEntry = {
        type: "azure",
        account: azAcct,
        container: azCont,
        account_key: azKey,
        endpoint: String(env.AZURE_BLOB_ENDPOINT || `https://${azAcct}.blob.core.windows.net`).trim(),
        prefix: env.CLOUD_PREFIX != null ? String(env.CLOUD_PREFIX) : undefined,
      };
    }
  }
  if (!rawEntry || typeof rawEntry !== "object") return null;

  // Confine clusters sharing a flat storage bucket to their own clusterId namespace unless explicitly configured.
  const rawPrefix = rawEntry.prefix != null
    ? String(rawEntry.prefix).trim().replace(/^\/+|\/+$/g, "")
    : clusterId;

  const kind = String(rawEntry.type || "").trim().toLowerCase() || (rawEntry.account_key ? "azure" : "s3");
  if (kind === "azure") {
    const account = String(rawEntry.account || "").trim();
    const container = String(rawEntry.container || "").trim().replace(/^\/+|\/+$/g, "");
    const accountKey = String(rawEntry.account_key || "").trim();
    let endpoint = String(rawEntry.endpoint || (account ? `https://${account}.blob.core.windows.net` : "")).trim().replace(/\/+$/, "");
    if (endpoint && !endpoint.includes("://")) endpoint = `https://${endpoint}`;
    if (!account || !container || !accountKey || !endpoint) return null;
    return { type: "azure", account, container, account_key: accountKey, endpoint, prefix: rawPrefix };
  }

  let endpoint = String(rawEntry.endpoint || "").trim().replace(/\/+$/, "");
  if (endpoint && !endpoint.includes("://")) endpoint = `https://${endpoint}`;
  const bucket = String(rawEntry.bucket || "").trim().replace(/^\/+|\/+$/g, "");
  const accessKey = String(rawEntry.access_key || "").trim();
  const secretKey = String(rawEntry.secret_key || "").trim();
  if (!endpoint || !bucket || !accessKey || !secretKey) return null;
  const region = inferS3Region(endpoint, rawEntry.region || "");
  return {
    type: "s3",
    endpoint,
    bucket,
    region,
    access_key: accessKey,
    secret_key: secretKey,
    admin_access_key: String(rawEntry.admin_access_key || "").trim(),
    admin_secret_key: String(rawEntry.admin_secret_key || "").trim(),
    prefix: rawPrefix,
  };
}

async function signS3PresignedUrl(storage, { method, relKey = "", queryParams = null, expiresS = 300, useAdminCreds = false, immutablePut = false, nowDate = null }) {
  const now = nowDate || new Date();
  const isoCompact = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const amzDate = `${isoCompact.slice(0, 8)}T${isoCompact.slice(9, 15)}Z`;
  const dateStamp = isoCompact.slice(0, 8);
  const ak = (useAdminCreds && storage.admin_access_key) ? storage.admin_access_key : storage.access_key;
  const sk = (useAdminCreds && storage.admin_secret_key) ? storage.admin_secret_key : storage.secret_key;

  const ep = new URL(storage.endpoint);
  const basePath = ep.pathname.replace(/\/+$/, "");
  const cleanKey = String(relKey || "").replace(/^\/+/, "");
  const rawPath = cleanKey ? `${basePath}/${storage.bucket}/${cleanKey}` : `${basePath}/${storage.bucket}`;
  const canonicalUri = rawPath.split("/").map((seg) => (seg ? rfc3986Encode(seg) : "")).join("/") || "/";

  const signImmutable = Boolean(immutablePut && (method.toUpperCase() === "PUT" || method.toUpperCase() === "POST"));
  const signedHeaders = signImmutable ? "host;if-none-match" : "host";
  const scope = `${dateStamp}/${storage.region}/s3/aws4_request`;
  const qp = { ...(queryParams || {}) };
  qp["X-Amz-Algorithm"] = "AWS4-HMAC-SHA256";
  qp["X-Amz-Credential"] = `${ak}/${scope}`;
  qp["X-Amz-Date"] = amzDate;
  qp["X-Amz-Expires"] = String(expiresS);
  qp["X-Amz-SignedHeaders"] = signedHeaders;

  const encodedPairs = Object.entries(qp).map(([k, v]) => [rfc3986Encode(k), rfc3986Encode(v)]);
  encodedPairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)));
  const canonQuery = encodedPairs.map(([k, v]) => `${k}=${v}`).join("&");

  const canonicalHeaders = signImmutable ? `host:${ep.host}\nif-none-match:*\n` : `host:${ep.host}\n`;
  const canonicalRequest = [
    method.toUpperCase(),
    canonicalUri,
    canonQuery,
    canonicalHeaders,
    signedHeaders,
    "UNSIGNED-PAYLOAD",
  ].join("\n");

  const canonReqHash = await sha256Hex(new TextEncoder().encode(canonicalRequest));
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, canonReqHash].join("\n");
  const enc = new TextEncoder();
  const kDate = await hmacSha256Raw(enc.encode(`AWS4${sk}`), dateStamp);
  const kRegion = await hmacSha256Raw(kDate, storage.region);
  const kService = await hmacSha256Raw(kRegion, "s3");
  const kSigning = await hmacSha256Raw(kService, "aws4_request");
  const sigHex = bytesToHex(await hmacSha256Raw(kSigning, stringToSign));

  const signedUrl = `${ep.origin}${canonicalUri}?${canonQuery}&X-Amz-Signature=${sigHex}`;
  return { url: signedUrl, expires_at_utc: new Date(now.getTime() + expiresS * 1000).toISOString() };
}

async function signAzureBlobSasUrl(storage, { relKey = "", extraQuery = null, permissions = "r", resourceType = "b", expiresS = 300, nowDate = null }) {
  const now = nowDate || new Date();
  const startDt = new Date(now.getTime() - 60000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const expDt = new Date(now.getTime() + expiresS * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const ep = new URL(storage.endpoint);
  const spr = ep.protocol === "http:" ? "https,http" : "https";
  const cleanKey = String(relKey || "").replace(/^\/+/, "");
  const canonRes = resourceType === "c"
    ? `/blob/${storage.account}/${storage.container}`
    : `/blob/${storage.account}/${storage.container}/${cleanKey}`;
  const sv = "2026-04-06";
  const stringToSign = [
    permissions,
    startDt,
    expDt,
    canonRes,
    "", // signedIdentifier
    "", // signedIP
    spr,
    sv,
    resourceType,
    "", // snapshotTime
    "", // signedEncryptionScope
    "", // rscc
    "", // rscd
    "", // rsce
    "", // rscl
    "", // rsct
  ].join("\n");
  const keyBytes = base64ToBytes(storage.account_key);
  const sig = bytesToBase64(await hmacSha256Raw(keyBytes, stringToSign));

  const sasParams = new URLSearchParams({ sv, st: startDt, se: expDt, sr: resourceType, sp: permissions, spr, sig });
  if (extraQuery && typeof extraQuery === "object") {
    for (const [k, v] of Object.entries(extraQuery)) {
      sasParams.set(k, String(v));
    }
  }
  const encodedPath = resourceType === "c"
    ? `${ep.pathname.replace(/\/+$/, "")}/${rfc3986Encode(storage.container)}`
    : `${ep.pathname.replace(/\/+$/, "")}/${rfc3986Encode(storage.container)}/${cleanKey.split("/").map(rfc3986Encode).join("/")}`;
  return { url: `${ep.origin}${encodedPath}?${sasParams.toString()}`, expires_at_utc: new Date(now.getTime() + expiresS * 1000).toISOString() };
}

function base64UrlToBytes(b64u) {
  const clean = String(b64u || "").trim();
  if (!clean || !/^[A-Za-z0-9_-]+$/.test(clean)) return null;
  const pad = "=".repeat((4 - (clean.length % 4)) % 4);
  const b64 = clean.replace(/-/g, "+").replace(/_/g, "/") + pad;
  try {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

async function verifyEd25519(pubB64u, sigB64u, canonicalStr) {
  const pubBytes = base64UrlToBytes(pubB64u);
  const sigBytes = base64UrlToBytes(sigB64u);
  if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, sigBytes, new TextEncoder().encode(canonicalStr));
  } catch {
    return false;
  }
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean) || clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function verifyHmac(secret, method, pathname, headers, bodyBytes) {
  if (!secret) return { ok: false, msg: "Worker CLUSTER_SECRET is not configured" };
  const tsRaw = (headers.get("X-MC-Cluster-TS") || "").trim();
  const nonce = (headers.get("X-MC-Cluster-Nonce") || "").trim();
  const sigHex = (headers.get("X-MC-Cluster-Sig") || "").trim();
  if (!tsRaw || !nonce || !sigHex) {
    return { ok: false, msg: "Missing cluster auth headers" };
  }
  const ts = Number(tsRaw);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > HMAC_WINDOW_SECONDS) {
    return { ok: false, msg: "Cluster request timestamp outside allowed window" };
  }
  const sigBytes = hexToBytes(sigHex);
  if (!sigBytes) {
    return { ok: false, msg: "Malformed cluster signature" };
  }

  const bodyHash = await sha256Hex(bodyBytes);
  const canonical = `${method.toUpperCase()}\n${pathname}\n${tsRaw}\n${nonce}\n${bodyHash}`;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const valid = await crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes,
    new TextEncoder().encode(canonical)
  );
  return valid ? { ok: true, msg: "OK" } : { ok: false, msg: "Invalid cluster HMAC signature" };
}

function resolveClusterSecret(env, clusterId) {
  const rawMap = String(env.CLUSTER_SECRETS || "").trim();
  if (rawMap) {
    let parsed = null;
    try {
      parsed = JSON.parse(rawMap);
    } catch {
      return { secret: "", msg: "Worker CLUSTER_SECRETS is invalid JSON" };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { secret: "", msg: "Worker CLUSTER_SECRETS must be a JSON object" };
    }
    if (Object.prototype.hasOwnProperty.call(parsed, clusterId)) {
      const perCluster = String(parsed[clusterId] || "").trim();
      if (!perCluster) {
        return { secret: "", msg: `Worker secret for cluster '${clusterId}' is empty` };
      }
      return { secret: perCluster, msg: "OK" };
    }
  }
  const globalSecret = String(env.CLUSTER_SECRET || "").trim();
  if (!globalSecret) {
    return { secret: "", msg: `Worker CLUSTER_SECRET is not configured for cluster '${clusterId}'` };
  }
  return { secret: globalSecret, msg: "OK" };
}

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

export class ClusterLockDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS cluster_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          payload TEXT NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS seen_nonces (
          nonce TEXT PRIMARY KEY,
          exp INTEGER NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS pinned_objects (
          manifest_sha TEXT NOT NULL,
          obj_sha TEXT NOT NULL,
          PRIMARY KEY (manifest_sha, obj_sha)
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE INDEX IF NOT EXISTS idx_pinned_objects_obj ON pinned_objects (obj_sha)
      `);
    });
  }

  _loadState(clusterId = "my-smp") {
    const rows = this.ctx.storage.sql.exec("SELECT payload FROM cluster_state WHERE id = 1").toArray();
    if (rows.length > 0) {
      let parsed = null;
      try {
        parsed = JSON.parse(rows[0].payload);
      } catch (err) {
        throw new Error(`Corrupt cluster_state JSON in Durable Object storage: ${err && err.message ? err.message : String(err)}`);
      }
      if (!parsed || typeof parsed !== "object") {
        throw new Error("Corrupt cluster_state payload in Durable Object storage");
      }
      return parsed;
    }
    return {
      cluster_id: clusterId,
      epoch: 0,
      owner_id: "",
      owner_name: "",
      mc_state: "stopped",
      sync_state: "uninitialized",
      manifest_sha256: "",
      last_backup_file: "",
      active_providers: [],
      joining_addresses: {},
      pending_start: null,
      cluster_owner: "",
      admins: [],
      member_permissions: {},
      public_keys: {},
      peers: {},
      revoked_peers: [],
      trusted_manifests: [],
      updated_at_utc: new Date().toISOString(),
      history: [],
    };
  }

  _canHost(state, reqId) {
    const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
    const adminsList = Array.isArray(state.admins) ? state.admins : [];
    const revokedList = Array.isArray(state.revoked_peers) ? state.revoked_peers : [];
    if (revokedList.includes(reqId)) return false;
    if (!ownerId && adminsList.length === 0) return true;
    if (ownerId && reqId === ownerId) return true;
    const isAdmin = adminsList.includes(reqId);
    const isPeer = Boolean(state.peers && Object.prototype.hasOwnProperty.call(state.peers, reqId));
    if (!isAdmin && !isPeer) return false;
    const perms = state.member_permissions && Object.prototype.hasOwnProperty.call(state.member_permissions, reqId) ? state.member_permissions[reqId] : null;
    if (perms && Object.prototype.hasOwnProperty.call(perms, "can_host")) {
      return Boolean(perms.can_host);
    }
    return true;
  }

  _canCleanup(state, reqId) {
    const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
    const adminsList = Array.isArray(state.admins) ? state.admins : [];
    const revokedList = Array.isArray(state.revoked_peers) ? state.revoked_peers : [];
    if (revokedList.includes(reqId)) return false;
    if (!ownerId && adminsList.length === 0) return true;
    if (ownerId && reqId === ownerId) return true;
    const isAdmin = adminsList.includes(reqId);
    const perms = state.member_permissions && Object.prototype.hasOwnProperty.call(state.member_permissions, reqId) ? state.member_permissions[reqId] : null;
    const hasExplicit = Boolean(perms && Object.prototype.hasOwnProperty.call(perms, "can_cleanup"));
    return isAdmin ? (!hasExplicit || Boolean(perms.can_cleanup)) : Boolean(perms && perms.can_cleanup);
  }

  _activePendingStart(state) {
    const p = state.pending_start;
    if (!p || typeof p !== "object") return null;
    if (Number(p.expires_at_ms || 0) <= Date.now()) {
      state.pending_start = null;
      return null;
    }
    return p;
  }

  _upsertPeer(state, nodeId, nodeName, endpoints, port = 7842, osName = "", publicKey = "") {
    const id = String(nodeId || "").trim();
    if (!id) return;
    if (!state.peers || typeof state.peers !== "object") {
      state.peers = {};
    }
    const prev = state.peers[id] && typeof state.peers[id] === "object" ? state.peers[id] : {};
    const cleanEps = Array.isArray(endpoints)
      ? endpoints.map((e) => String(e || "").trim()).filter(Boolean)
      : Array.isArray(prev.endpoints) ? prev.endpoints : [];
    const seen = new Set();
    const dedupEps = [];
    for (const ep of cleanEps) {
      if (ep.length > 256 || /[\0\r\n]/.test(ep)) continue;
      if (!seen.has(ep)) {
        seen.add(ep);
        dedupEps.push(ep);
        if (dedupEps.length >= 16) break;
      }
    }
    if (!Object.prototype.hasOwnProperty.call(state.peers, id) && Object.keys(state.peers).length >= 128) {
      return;
    }
    const existingPk = String((state.public_keys && Object.prototype.hasOwnProperty.call(state.public_keys, id) ? state.public_keys[id] : "") || prev.public_key || "").trim();
    const cleanPk = existingPk || String(publicKey || "").trim();
    const rawPort = Number(port || prev.port || 7842);
    const safePort = Number.isInteger(rawPort) && rawPort >= 1 && rawPort <= 65535 ? rawPort : 7842;
    const peerObj = {
      name: (String(nodeName || prev.name || id).trim() || id).slice(0, 80),
      endpoints: dedupEps,
      port: safePort,
      os: String(osName || prev.os || "").trim().slice(0, 64),
      updated_at_utc: new Date().toISOString(),
    };
    if (cleanPk) {
      peerObj.public_key = cleanPk;
      if (!state.public_keys || typeof state.public_keys !== "object") state.public_keys = {};
      if (!state.public_keys[id]) state.public_keys[id] = cleanPk;
    }
    state.peers[id] = peerObj;
  }

  _migrateTrustedManifestObjects(state, pinnedSet = null) {
    if (state.trusted_manifest_objects && typeof state.trusted_manifest_objects === "object" && !Array.isArray(state.trusted_manifest_objects)) {
      for (const [mSha, list] of Object.entries(state.trusted_manifest_objects)) {
        const cleanM = String(mSha || "").toLowerCase().trim();
        if (pinnedSet && !pinnedSet.has(cleanM)) continue;
        if (/^[0-9a-f]{64}$/.test(cleanM) && Array.isArray(list)) {
          for (const o of list) {
            const cleanO = String(o || "").toLowerCase().trim();
            if (/^[0-9a-f]{64}$/.test(cleanO)) {
              this.ctx.storage.sql.exec("INSERT OR IGNORE INTO pinned_objects (manifest_sha, obj_sha) VALUES (?, ?)", cleanM, cleanO);
            }
          }
        }
      }
      delete state.trusted_manifest_objects;
      return true;
    }
    return false;
  }

  async _verifyEd25519Actor(state, action, rawText, headers, expectedActorId, overridePubKey = "", clusterId = "") {
    const actor = String(expectedActorId || "").trim();
    const pinnedPk = overridePubKey || (state.public_keys && Object.prototype.hasOwnProperty.call(state.public_keys, actor) ? state.public_keys[actor] : "");
    if (!pinnedPk) {
      return { ok: true, unpinned: true };
    }
    if (!actor) {
      return { ok: false, msg: "Missing actor node identity" };
    }
    const hdrNode = String(headers.get("X-MC-Node-Id") || "").trim();
    const hdrTs = String(headers.get("X-MC-Node-Ts") || "").trim();
    const hdrNonce = String(headers.get("X-MC-Node-Nonce") || "").trim();
    const hdrPub = String(headers.get("X-MC-Node-PubKey") || "").trim();
    const hdrSig = String(headers.get("X-MC-Node-Sig") || "").trim();
    if (!hdrNode || !hdrTs || !hdrNonce || !hdrSig) {
      return { ok: false, msg: `Ed25519 signature required for '${actor}'` };
    }
    if (hdrNode !== actor) {
      return { ok: false, msg: `Ed25519 node identity mismatch (${hdrNode} != ${actor})` };
    }
    if (hdrPub && hdrPub !== pinnedPk) {
      return { ok: false, msg: `Ed25519 public key mismatch for '${actor}'` };
    }
    const ts = Number(hdrTs);
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(ts) || Math.abs(now - ts) > HMAC_WINDOW_SECONDS) {
      return { ok: false, msg: "Ed25519 timestamp outside allowed window" };
    }
    const edNonceKey = JSON.stringify(["ed", actor, hdrNonce]);
    const dupEd = this.ctx.storage.sql.exec("SELECT 1 FROM seen_nonces WHERE nonce = ?", edNonceKey).toArray();
    if (dupEd.length > 0) {
      return { ok: false, msg: "Replay detected: duplicate Ed25519 nonce" };
    }
    const bodyHash = await sha256Hex(new TextEncoder().encode(rawText || ""));
    const sigVer = String(headers.get("X-MC-Ed-Sig-Ver") || "").trim();
    const requireV2 = String((this.env && this.env.REQUIRE_CLUSTER_BOUND_ED25519) || "").trim() === "1";
    let canonical;
    if (sigVer === "2") {
      canonical = `${hdrTs}\n${hdrNonce}\n${clusterId}\n${actor}\nPOST\n${action}\n${bodyHash}`;
    } else if (!sigVer && !requireV2) {
      canonical = `${hdrTs}\n${hdrNonce}\n${actor}\nPOST\n${action}\n${bodyHash}`;
    } else {
      return { ok: false, msg: sigVer ? `Unsupported Ed25519 signature version '${sigVer}'` : "Cluster-bound Ed25519 signature (X-MC-Ed-Sig-Ver: 2) required" };
    }
    const valid = await verifyEd25519(pinnedPk, hdrSig, canonical);
    if (!valid) {
      return { ok: false, msg: `Invalid Ed25519 signature for '${actor}'` };
    }
    this.ctx.storage.sql.exec("INSERT INTO seen_nonces (nonce, exp) VALUES (?, ?)", edNonceKey, ts + HMAC_WINDOW_SECONDS + 5);
    return { ok: true, unpinned: false };
  }

  _saveState(state, event, detail = "") {
    state.updated_at_utc = new Date().toISOString();
    const hist = Array.isArray(state.history) ? state.history : [];
    if (event) {
      hist.push({
        at: state.updated_at_utc,
        event,
        epoch: state.epoch,
        owner_id: state.owner_id,
        detail: String(detail || "").slice(0, 200),
      });
    }
    state.history = hist.slice(-30);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO cluster_state (id, payload) VALUES (1, ?)",
      JSON.stringify(state)
    );
    return state;
  }

  _capabilities(clusterId) {
    const sc = resolvePresignStorage(this.env, clusterId);
    if (!sc) {
      return { cloud_presign: false, storage_type: "", max_expires_s: MAX_PRESIGN_EXPIRES_SECONDS, ed25519_sig_v2: true };
    }
    return {
      cloud_presign: true,
      storage_type: sc.type,
      prefix: sc.prefix,
      max_expires_s: MAX_PRESIGN_EXPIRES_SECONDS,
      ed25519_sig_v2: true,
    };
  }

  async fetch(request) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);
    // Expected inside DO: /<clusterId>/<action>
    const clusterId = parts[0] || "my-smp";
    const action = parts[1] || "state";

    const rawNonce = (request.headers.get("X-MC-Cluster-Nonce") || "").trim();
    if (rawNonce) {
      const nonce = rawNonce.length > 128 ? await sha256Hex(new TextEncoder().encode(rawNonce)) : rawNonce;
      const hmacNonceKey = `hmac:${nonce}`;
      const nowSec = Math.floor(Date.now() / 1000);
      this.ctx.storage.sql.exec("DELETE FROM seen_nonces WHERE exp < ?", nowSec);
      const dup = this.ctx.storage.sql.exec("SELECT 1 FROM seen_nonces WHERE nonce = ?", hmacNonceKey).toArray();
      if (dup.length > 0) {
        return jsonResp({ ok: false, msg: "Replay detected: duplicate nonce" }, 401);
      }
      const ts = Number(request.headers.get("X-MC-Cluster-TS") || "0");
      const exp = (Number.isFinite(ts) && ts > 0 ? ts : nowSec) + HMAC_WINDOW_SECONDS + 5;
      this.ctx.storage.sql.exec("INSERT INTO seen_nonces (nonce, exp) VALUES (?, ?)", hmacNonceKey, exp);
    }

    if (request.method === "GET" && (action === "state" || action === "capabilities")) {
      let s;
      try {
        s = this._loadState(clusterId);
      } catch (err) {
        return jsonResp({ ok: false, msg: err && err.message ? err.message : "Corrupt cluster state (fail-closed)" }, 500);
      }
      this._activePendingStart(s);
      const capabilities = this._capabilities(clusterId);
      if (action === "capabilities") {
        return jsonResp({ ok: true, capabilities });
      }
      return jsonResp({ ok: true, state: s, capabilities });
    }

    if (request.method !== "POST") {
      return jsonResp({ ok: false, msg: "Method not allowed" }, 405);
    }

    let rawText = "";
    let body = {};
    try {
      rawText = await request.text();
      body = rawText ? JSON.parse(rawText) : {};
    } catch {
      return jsonResp({ ok: false, msg: "Invalid JSON body" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return jsonResp({ ok: false, msg: "JSON object required" }, 400);
    }

    let state;
    try {
      state = this._loadState(clusterId);
    } catch (err) {
      return jsonResp({ ok: false, msg: err && err.message ? err.message : "Corrupt cluster state (fail-closed)" }, 500);
    }

    // Verify per-member Ed25519 signature whenever caller's public key is pinned (or self-registering)
    let edActor = "";
    if (action === "acquire" || action === "remove-peer" || action === "set-admins" || action === "transfer-owner" || action === "set-permissions" || action === "recover" || action === "reserve" || action === "presign" || action === "pin-manifest") {
      edActor = String(body.requester_id || (action === "remove-peer" ? body.node_id : "") || "").trim();
    } else if (action === "abort-start" || action === "mark-synced" || action === "mark-stopped" || action === "release-reserve") {
      edActor = String(body.node_id || "").trim();
    } else if (action === "commit-transfer") {
      edActor = String(body.new_owner_id || "").trim();
    } else if (action === "register-peer") {
      edActor = String(request.headers.get("X-MC-Node-Id") || body.node_id || "").trim();
    }
    let verifiedEdActor = "";
    if (edActor && !isSafeMemberId(edActor)) {
      return jsonResp({ ok: false, msg: "Invalid or reserved member identity" }, 400);
    }
    if (edActor) {
      const edAuth = await this._verifyEd25519Actor(state, action, rawText, request.headers, edActor, "", clusterId);
      if (!edAuth.ok) {
        return jsonResp({ ok: false, msg: edAuth.msg }, 403);
      }
      const revoked = Array.isArray(state.revoked_peers) ? state.revoked_peers : [];
      if (action !== "register-peer" && revoked.includes(edActor)) {
        return jsonResp({ ok: false, msg: `Member '${edActor}' has been removed/revoked from this cluster` }, 403);
      }
      if (!edAuth.unpinned) {
        verifiedEdActor = edActor;
      }
    }

    const rolesActive = Boolean(
      String(state.cluster_owner || "").trim() ||
      (Array.isArray(state.admins) && state.admins.length > 0)
    );

    if (action === "pin-manifest") {
      const reqId = String(body.requester_id || "").trim();
      const sha = String(body.manifest_sha256 || "").toLowerCase().trim();
      const unpin = Boolean(body.unpin);
      if (!reqId || !isSafeMemberId(reqId) || !/^[0-9a-f]{64}$/.test(sha)) {
        return jsonResp({ ok: false, msg: "Valid requester_id and 64-hex manifest_sha256 required" }, 400);
      }
      const ownerIdNow = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const effectiveOwner = ownerIdNow || String(state.owner_id || "").trim();
      if (!effectiveOwner || reqId !== effectiveOwner) {
        return jsonResp({ ok: false, msg: `Only Cluster Owner (${effectiveOwner || "unassigned"}) can pin/unpin trusted recovery manifests` }, 403);
      }
      if ((ownerIdNow || (Array.isArray(state.admins) && state.admins.length > 0)) && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' to pin/unpin manifests` }, 403);
      }
      const curPinned = Array.isArray(state.trusted_manifests)
        ? state.trusted_manifests.map((x) => String(x || "").toLowerCase().trim()).filter((x) => /^[0-9a-f]{64}$/.test(x))
        : [];
      // Migrate any legacy inline trusted_manifest_objects map into the pinned_objects SQLite table
      this._migrateTrustedManifestObjects(state);
      let nextPinned = curPinned;
      if (unpin) {
        nextPinned = curPinned.filter((x) => x !== sha);
        this.ctx.storage.sql.exec("DELETE FROM pinned_objects WHERE manifest_sha = ?", sha);
      } else {
        if (!curPinned.includes(sha)) {
          if (curPinned.length >= 20) {
            return jsonResp({ ok: false, msg: "Trusted manifest pin limit (20) reached; unpin an older manifest first" }, 409);
          }
          nextPinned = [...curPinned, sha];
        }
        if (Array.isArray(body.object_shas)) {
          const cleanObjs = [...new Set(body.object_shas.map((x) => String(x || "").toLowerCase().trim()).filter((x) => /^[0-9a-f]{64}$/.test(x)))];
          if (cleanObjs.length > 20000) {
            return jsonResp({ ok: false, msg: "Too many object_shas in pin-manifest (max 20000)" }, 400);
          }
          this.ctx.storage.sql.exec("DELETE FROM pinned_objects WHERE manifest_sha = ?", sha);
          for (const objSha of cleanObjs) {
            this.ctx.storage.sql.exec("INSERT OR IGNORE INTO pinned_objects (manifest_sha, obj_sha) VALUES (?, ?)", sha, objSha);
          }
        }
      }
      state.trusted_manifests = nextPinned;
      const saved = this._saveState(state, unpin ? "manifest_unpinned" : "manifest_pinned", `by=${reqId} manifest=${sha.slice(0, 12)}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "presign") {
      const reqId = String(body.requester_id || "").trim();
      if (!reqId) {
        return jsonResp({ ok: false, msg: "requester_id required" }, 400);
      }
      const pinnedPk = String((state.public_keys && Object.prototype.hasOwnProperty.call(state.public_keys, reqId) ? state.public_keys[reqId] : "") || "").trim();
      if (!pinnedPk) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 identity required for '${reqId}' to mint cloud URLs` }, 403);
      }
      const ownerIdNow = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsNow = Array.isArray(state.admins) ? state.admins : [];
      const isMember = Boolean((state.peers && Object.prototype.hasOwnProperty.call(state.peers, reqId)) || (ownerIdNow && reqId === ownerIdNow) || adminsNow.includes(reqId));
      if (!isMember) {
        return jsonResp({ ok: false, msg: `'${reqId}' is not an active member of cluster '${clusterId}'` }, 403);
      }
      const storageCfg = resolvePresignStorage(this.env, clusterId);
      if (!storageCfg) {
        return jsonResp({ ok: false, msg: "Worker presigned storage is not configured on this coordinator" }, 501);
      }
      const rawExp = body.expires_s != null ? body.expires_s : MAX_PRESIGN_EXPIRES_SECONDS;
      if (typeof rawExp !== "number" || !Number.isInteger(rawExp) || rawExp < 1 || rawExp > MAX_PRESIGN_EXPIRES_SECONDS) {
        return jsonResp({ ok: false, msg: `expires_s must be an integer between 1 and ${MAX_PRESIGN_EXPIRES_SECONDS}` }, 400);
      }

      const rawItems = Array.isArray(body.requests) ? body.requests : [body];
      if (rawItems.length < 1 || rawItems.length > MAX_PRESIGN_BATCH) {
        return jsonResp({ ok: false, msg: `requests batch must contain 1..${MAX_PRESIGN_BATCH} item(s)` }, 400);
      }

      const pending = this._activePendingStart(state);
      const activeManifestRel = state.manifest_sha256 ? `manifests/${String(state.manifest_sha256).toLowerCase().trim()}.json` : "";
      const scopedPrefix = storageCfg.prefix ? `${storageCfg.prefix}/` : "";
      const outUrls = [];
      const pinnedSet = new Set(
        (Array.isArray(state.trusted_manifests) ? state.trusted_manifests : [])
          .map((pSha) => String(pSha || "").toLowerCase().trim())
          .filter((pSha) => VALID_HEX64_RE.test(pSha))
      );
      if (rawItems.some((it) => it && String(it.op || "").trim().toLowerCase() === "delete")) {
        if (this._migrateTrustedManifestObjects(state, pinnedSet)) {
          this._saveState(state, "", "");
        }
      }

      for (const item of rawItems) {
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          return jsonResp({ ok: false, msg: "Each presign item must be an object" }, 400);
        }
        const op = String(item.op || "").trim().toLowerCase();
        const allowedOps = new Set(["get", "list", "put", "multipart_init", "multipart_part", "multipart_complete", "multipart_abort", "delete"]);
        if (!allowedOps.has(op)) {
          return jsonResp({ ok: false, msg: `Unsupported presign op '${op}'` }, 400);
        }

        const itemExpRaw = item.expires_s != null ? item.expires_s : rawExp;
        if (typeof itemExpRaw !== "number" || !Number.isInteger(itemExpRaw) || itemExpRaw < 1 || itemExpRaw > MAX_PRESIGN_EXPIRES_SECONDS) {
          return jsonResp({ ok: false, msg: `expires_s must be an integer between 1 and ${MAX_PRESIGN_EXPIRES_SECONDS}` }, 400);
        }

        let cleanRel = "";
        let httpMethod = "GET";
        let extraQ = null;
        let azPerm = "r";
        let azRes = "b";
        let useAdmin = false;

        if (op === "list") {
          const prefRaw = String(item.prefix || "");
          if (prefRaw.includes("..") || prefRaw.includes("\\") || /[\0\r\n?#]/.test(prefRaw) || prefRaw.startsWith("/") || !VALID_LIST_PREFIX_RE.test(prefRaw)) {
            return jsonResp({ ok: false, msg: `Invalid or disallowed list prefix '${prefRaw}'` }, 403);
          }
          const fullPref = `${scopedPrefix}${prefRaw}`;
          if (storageCfg.type === "s3") {
            extraQ = { "list-type": "2", prefix: fullPref };
            if (item.continuation_token) {
              const tok = String(item.continuation_token);
              if (tok.length > 512 || /[\0\r\n]/.test(tok)) {
                return jsonResp({ ok: false, msg: "Invalid continuation_token" }, 400);
              }
              extraQ["continuation-token"] = tok;
            }
          } else {
            extraQ = { restype: "container", comp: "list", prefix: fullPref };
            if (item.marker) {
              const mk = String(item.marker);
              if (mk.length > 512 || /[\0\r\n]/.test(mk)) {
                return jsonResp({ ok: false, msg: "Invalid marker" }, 400);
              }
              extraQ.marker = mk;
            }
            azPerm = "l";
            azRes = "c";
          }
          cleanRel = fullPref;
        } else {
          const relRaw = String(item.key || "");
          if (!relRaw || relRaw.includes("..") || relRaw.includes("\\") || /[\0\r\n?#:\s]/.test(relRaw) || relRaw.startsWith("/") || relRaw.includes("//") || !VALID_CLOUD_REL_KEY_RE.test(relRaw)) {
            return jsonResp({ ok: false, msg: `Disallowed cloud object path '${relRaw}'` }, 403);
          }
          if (op === "put" || op.startsWith("multipart_")) {
            if (!this._canHost(state, reqId)) {
              return jsonResp({ ok: false, msg: `Hosting permission ('can_host') disabled for '${reqId}'` }, 403);
            }
            if (!pending || pending.node_id !== reqId || pending.phase !== "pushing") {
              return jsonResp({ ok: false, msg: `Active pushing lease required for '${reqId}' to request write URLs` }, 403);
            }
            if (storageCfg.type === "azure" && op.startsWith("multipart_")) {
              return jsonResp({ ok: false, msg: `S3 multipart op '${op}' not applicable to Azure storage` }, 400);
            }
            if (op === "put") {
              httpMethod = "PUT";
              // Create-only prevents overwriting existing objects/manifests when clients omit If-None-Match.
              // Uses API version 2026-04-06 so `c` also supports chunked Put Block / Put Block List.
              azPerm = "c";
            } else if (op === "multipart_init") {
              httpMethod = "POST";
              extraQ = { uploads: "" };
            } else if (op === "multipart_part") {
              const pNum = Number(item.part_number);
              const uId = String(item.upload_id || "").trim();
              if (!Number.isInteger(pNum) || pNum < 1 || pNum > 10000 || !VALID_UPLOAD_ID_RE.test(uId)) {
                return jsonResp({ ok: false, msg: "Valid part_number and upload_id required for multipart_part" }, 400);
              }
              httpMethod = "PUT";
              extraQ = { partNumber: String(pNum), uploadId: uId };
            } else if (op === "multipart_complete") {
              const uId = String(item.upload_id || "").trim();
              if (!VALID_UPLOAD_ID_RE.test(uId)) {
                return jsonResp({ ok: false, msg: "Valid upload_id required for multipart_complete" }, 400);
              }
              httpMethod = "POST";
              extraQ = { uploadId: uId };
            } else if (op === "multipart_abort") {
              const uId = String(item.upload_id || "").trim();
              if (!VALID_UPLOAD_ID_RE.test(uId)) {
                return jsonResp({ ok: false, msg: "Valid upload_id required for multipart_abort" }, 400);
              }
              httpMethod = "DELETE";
              extraQ = { uploadId: uId };
            }
          } else if (op === "delete") {
            if (!this._canCleanup(state, reqId)) {
              return jsonResp({ ok: false, msg: `Cleanup permission ('can_cleanup') required for '${reqId}'` }, 403);
            }
            if (state.mc_state !== "stopped" || state.sync_state !== "synced") {
              return jsonResp({ ok: false, msg: `Refused delete presign while mc_state='${state.mc_state}' sync_state='${state.sync_state}'` }, 409);
            }
            if (!pending || pending.node_id !== reqId || pending.phase !== "cloud_cleanup") {
              return jsonResp({ ok: false, msg: `Active cloud_cleanup lease required for '${reqId}' to request delete URLs` }, 403);
            }
            if (activeManifestRel && relRaw.toLowerCase() === activeManifestRel) {
              return jsonResp({ ok: false, msg: `Refused delete presign for active manifest '${relRaw}'` }, 409);
            }
            if (pinnedSet.has(relRaw.toLowerCase().replace(/^manifests\//, "").replace(/\.json$/, "")) && relRaw.toLowerCase().startsWith("manifests/") && relRaw.toLowerCase().endsWith(".json")) {
              return jsonResp({ ok: false, msg: `Refused delete presign for owner-pinned trusted manifest '${relRaw}'` }, 409);
            }
            if (relRaw.toLowerCase().startsWith("objects/")) {
              const targetObjSha = relRaw.toLowerCase().slice("objects/".length);
              const hitRows = this.ctx.storage.sql.exec("SELECT manifest_sha FROM pinned_objects WHERE obj_sha = ?", targetObjSha).toArray();
              for (const row of hitRows) {
                const refM = String(row.manifest_sha || "").toLowerCase().trim();
                if (pinnedSet.has(refM)) {
                  return jsonResp({ ok: false, msg: `Refused delete presign: object '${targetObjSha.slice(0, 12)}' is referenced by pinned manifest '${refM.slice(0, 12)}'` }, 409);
                }
              }
            }
            httpMethod = "DELETE";
            azPerm = "d";
            useAdmin = true;
          } else {
            httpMethod = "GET";
            azPerm = "r";
          }
          cleanRel = `${scopedPrefix}${relRaw}`;
        }

        const allowImmutableMp = String((this.env && this.env.IMMUTABLE_MULTIPART) || "true").trim().toLowerCase() !== "false";
        const isImmutablePut = op === "put" || (allowImmutableMp && op === "multipart_complete");
        const signed = storageCfg.type === "azure"
          ? await signAzureBlobSasUrl(storageCfg, {
              relKey: storageCfg.type === "azure" && azRes === "c" ? "" : cleanRel,
              extraQuery: extraQ,
              permissions: azPerm,
              resourceType: azRes,
              expiresS: itemExpRaw,
            })
          : await signS3PresignedUrl(storageCfg, {
              method: httpMethod,
              relKey: op === "list" ? "" : cleanRel,
              queryParams: extraQ,
              expiresS: itemExpRaw,
              useAdminCreds: useAdmin,
              immutablePut: isImmutablePut,
            });
        outUrls.push({
          op,
          key: String(item.key || item.prefix || ""),
          scoped_key: cleanRel,
          method: httpMethod,
          url: signed.url,
          required_headers: isImmutablePut ? { "If-None-Match": "*" } : {},
          expires_in_s: itemExpRaw,
          expires_at_utc: signed.expires_at_utc,
        });
      }

      return jsonResp({
        ok: true,
        storage_type: storageCfg.type,
        prefix: storageCfg.prefix || "",
        expires_in_s: rawExp,
        method: outUrls[0].method,
        url: outUrls[0].url,
        expires_at_utc: outUrls[0].expires_at_utc,
        urls: outUrls,
      });
    }

    if (action === "acquire") {
      const reqId = String(body.requester_id || "").trim();
      const reqName = String(body.requester_name || reqId).trim();
      const expectedEpoch = body.expected_epoch;
      if (!reqId || !isSafeMemberId(reqId)) return jsonResp({ ok: false, msg: "Valid requester_id required" }, 400);
      if (rolesActive && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' on acquire` }, 403);
      }
      if (!this._canHost(state, reqId)) {
        return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${reqId}'`, state }, 403);
      }

      if (expectedEpoch != null && !isValidExpectedEpoch(expectedEpoch)) {
        return jsonResp({ ok: false, msg: "expected_epoch must be a non-negative integer", state }, 400);
      }
      if (state.epoch > 0 && expectedEpoch != null && expectedEpoch !== Number(state.epoch)) {
        return jsonResp({
          ok: false,
          msg: `Epoch conflict (expected ${expectedEpoch}, current ${state.epoch})`,
          state,
        }, 409);
      }

      const pending = this._activePendingStart(state);
      if (pending && (pending.node_id !== reqId || pending.phase === "pushing" || pending.phase === "cloud_cleanup")) {
        return jsonResp({
          ok: false,
          msg: `${pending.node_name || pending.node_id} is currently ${pending.phase || "starting"} (${pending.detail || "sync in progress"}). Wait until they finish.`,
          state,
        }, 409);
      }

      if (state.epoch > 0 && state.owner_id && state.owner_id !== reqId) {
        if (state.mc_state === "running") {
          return jsonResp({
            ok: false,
            msg: `Minecraft is currently running on ${state.owner_name || state.owner_id}`,
            state,
          }, 409);
        }
        if (state.sync_state !== "synced") {
          return jsonResp({
            ok: false,
            msg: `Previous host ${state.owner_name || state.owner_id} has unsynced state (${state.sync_state}). Fail-closed.`,
            state,
          }, 409);
        }
      }

      const sameRunningOwner = state.owner_id === reqId && state.mc_state === "running";
      state.reacquired_running = Boolean(sameRunningOwner);
      state.pre_start = sameRunningOwner ? null : (state.epoch > 0 ? {
        epoch: Number(state.epoch || 0),
        owner_id: String(state.owner_id || ""),
        owner_name: String(state.owner_name || ""),
        mc_state: String(state.mc_state || "stopped"),
        sync_state: String(state.sync_state || "uninitialized"),
        manifest_sha256: String(state.manifest_sha256 || ""),
      } : null);
      state.epoch = Number(state.epoch || 0) + 1;
      state.owner_id = reqId;
      state.owner_name = reqName;
      state.mc_state = "running";
      state.sync_state = "dirty";
      state.active_providers = Array.isArray(body.active_providers) ? body.active_providers.slice(0, 16).map((x) => String(x || "").slice(0, 32)).filter(Boolean) : [];
      state.joining_addresses = {};
      if (body.joining_addresses && typeof body.joining_addresses === "object" && !Array.isArray(body.joining_addresses)) {
        for (const [jk, jv] of Object.entries(body.joining_addresses).slice(0, 16)) {
          state.joining_addresses[String(jk).slice(0, 32)] = String(jv || "").slice(0, 256);
        }
      }
      state.pending_start = null;
      if (Array.isArray(body.endpoints)) {
        this._upsertPeer(state, reqId, reqName, body.endpoints, body.port, body.os);
      }
      const saved = this._saveState(state, "cloud_acquire", `by=${reqId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "abort-start") {
      const nodeId = String(body.node_id || "").trim();
      if (!nodeId) return jsonResp({ ok: false, msg: "node_id required" }, 400);
      if (rolesActive && verifiedEdActor !== nodeId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${nodeId}' on abort-start` }, 403);
      }
      if (state.owner_id !== nodeId || state.mc_state !== "running") {
        return jsonResp({ ok: false, msg: `Cannot abort-start: active owner is ${state.owner_id || "none"} (${state.mc_state})`, state }, 409);
      }
      const prev = state.pre_start && typeof state.pre_start === "object" ? state.pre_start : null;
      state.epoch = Number(state.epoch || 0) + 1;
      if (prev) {
        state.owner_id = String(prev.owner_id || "");
        state.owner_name = String(prev.owner_name || "");
        state.mc_state = "stopped";
        state.sync_state = String(prev.sync_state || (state.manifest_sha256 ? "synced" : "uninitialized"));
        state.manifest_sha256 = String(prev.manifest_sha256 || "");
      } else {
        state.mc_state = "stopped";
        if (!state.manifest_sha256 && !state.reacquired_running) {
          state.owner_id = "";
          state.owner_name = "";
          state.sync_state = "uninitialized";
        }
      }
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      state.reacquired_running = false;
      const saved = this._saveState(state, "abort_start", `by=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "mark-synced") {
      const nodeId = String(body.node_id || "").trim();
      const nodeName = String(body.node_name || nodeId).trim();
      const manifestSha = String(body.manifest_sha256 || "").trim().toLowerCase();
      const expectedEpoch = body.expected_epoch;
      if (!nodeId || !isSafeMemberId(nodeId) || !VALID_HEX64_RE.test(manifestSha)) {
        return jsonResp({ ok: false, msg: "Valid node_id and 64-hex manifest_sha256 required" }, 400);
      }
      if (rolesActive && verifiedEdActor !== nodeId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${nodeId}' on mark-synced` }, 403);
      }
      if (!this._canHost(state, nodeId) && !(state.owner_id === nodeId && state.mc_state === "running")) {
        return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${nodeId}'`, state }, 403);
      }
      if (expectedEpoch != null && !isValidExpectedEpoch(expectedEpoch)) {
        return jsonResp({ ok: false, msg: "expected_epoch must be a non-negative integer", state }, 400);
      }
      if (state.epoch > 0 && expectedEpoch != null && expectedEpoch !== Number(state.epoch)) {
        return jsonResp({
          ok: false,
          msg: `Epoch conflict on mark-synced (expected ${expectedEpoch}, current ${state.epoch})`,
          state,
        }, 409);
      }
      const pending = this._activePendingStart(state);
      if (pending && pending.node_id !== nodeId) {
        return jsonResp({
          ok: false,
          msg: `${pending.node_name || pending.node_id} is currently ${pending.phase || "busy"} (${pending.detail || "operation in progress"}).`,
          state,
        }, 409);
      }
      if (
        state.epoch > 0 &&
        state.owner_id &&
        state.owner_id !== nodeId &&
        (state.mc_state === "running" || state.sync_state !== "synced")
      ) {
        return jsonResp({
          ok: false,
          msg: `Refused mark-synced: ${state.owner_id} owns ${state.mc_state === "running" ? "running" : `unsynced (${state.sync_state || "dirty"})`} state`,
          state,
        }, 409);
      }
      state.epoch = Number(state.epoch || 0) + 1;
      state.owner_id = nodeId;
      state.owner_name = nodeName;
      state.mc_state = "stopped";
      state.sync_state = "synced";
      state.manifest_sha256 = manifestSha;
      if (body.backup_file) state.last_backup_file = String(body.backup_file).slice(0, 256);
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      state.reacquired_running = false;
      if (Array.isArray(body.endpoints)) {
        this._upsertPeer(state, nodeId, nodeName, body.endpoints, body.port, body.os);
      }
      const saved = this._saveState(state, "cloud_synced", `by=${nodeId} manifest=${manifestSha.slice(0, 12)}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "mark-stopped") {
      const nodeId = String(body.node_id || "").trim();
      if (!nodeId) return jsonResp({ ok: false, msg: "node_id required" }, 400);
      if (rolesActive && verifiedEdActor !== nodeId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${nodeId}' on mark-stopped` }, 403);
      }
      if (state.owner_id && state.owner_id !== nodeId) {
        return jsonResp({ ok: false, msg: `Not owner (${state.owner_id})`, state }, 409);
      }
      state.mc_state = "stopped";
      state.active_providers = [];
      state.joining_addresses = {};
      state.pre_start = null;
      state.reacquired_running = false;
      const saved = this._saveState(state, "stopped_pending_sync", `by=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "commit-transfer") {
      const newId = String(body.new_owner_id || "").trim();
      const newName = String(body.new_owner_name || newId).trim();
      const fromOwner = String(body.from_owner_id || "").trim();
      const expectedEpoch = body.expected_epoch;
      if (!newId || !isSafeMemberId(newId)) return jsonResp({ ok: false, msg: "Valid new_owner_id required" }, 400);
      if (rolesActive && verifiedEdActor !== newId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${newId}' on commit-transfer` }, 403);
      }
      if (!this._canHost(state, newId)) {
        return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${newId}'`, state }, 403);
      }
      if (fromOwner && state.owner_id && state.owner_id !== fromOwner) {
        return jsonResp({ ok: false, msg: `Owner mismatch (${state.owner_id} != ${fromOwner})`, state }, 409);
      }
      const pending = this._activePendingStart(state);
      const allowOwnerHandover = Boolean(pending && pending.node_id === state.owner_id && pending.phase === "handover");
      if (pending && pending.node_id !== newId && !allowOwnerHandover) {
        return jsonResp({
          ok: false,
          msg: `${pending.node_name || pending.node_id} holds an active reservation (${pending.phase || "busy"}).`,
          state,
        }, 409);
      }
      if (expectedEpoch != null && !isValidExpectedEpoch(expectedEpoch)) {
        return jsonResp({ ok: false, msg: "expected_epoch must be a non-negative integer", state }, 400);
      }
      if (state.epoch > 0 && expectedEpoch != null && expectedEpoch !== Number(state.epoch)) {
        return jsonResp({ ok: false, msg: `Epoch mismatch (${state.epoch} != ${expectedEpoch})`, state }, 409);
      }
      if (body.manifest_sha256 != null && body.manifest_sha256 !== "") {
        const ctSha = String(body.manifest_sha256).trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(ctSha)) {
          return jsonResp({ ok: false, msg: "Invalid 64-hex manifest_sha256 on commit-transfer" }, 400);
        }
        body.manifest_sha256 = ctSha;
      }
      if (state.mc_state === "running" && state.owner_id && state.owner_id !== newId) {
        return jsonResp({ ok: false, msg: `Cannot commit-transfer while Minecraft is running on '${state.owner_id}'` }, 409);
      }
      const prevOwnerTransfer = String(state.owner_id || "").trim();
      if (prevOwnerTransfer && prevOwnerTransfer !== newId && state.sync_state !== "synced") {
        const tGrant = body.transfer_grant && typeof body.transfer_grant === "object" && !Array.isArray(body.transfer_grant)
          ? body.transfer_grant
          : null;
        if (!tGrant) {
          return jsonResp({
            ok: false,
            msg: `Refused commit-transfer: '${prevOwnerTransfer}' has unsynced state (${state.sync_state || "dirty"}); signed transfer_grant from previous owner required`,
            state,
          }, 409);
        }
        const tgCluster = String(tGrant.cluster_id || "").trim();
        const tgFrom = String(tGrant.from_owner_id || "").trim();
        const tgTo = String(tGrant.to_owner_id || "").trim();
        const tgMan = String(tGrant.manifest_sha256 || "").trim().toLowerCase();
        const tgId = String(tGrant.transfer_id || "").trim();
        const tgExp = tGrant.exp;
        const tgSig = String(tGrant.sig || "").trim();
        const nowSec = Math.floor(Date.now() / 1000);
        if (
          tgCluster !== clusterId ||
          tgFrom !== prevOwnerTransfer ||
          tgTo !== newId ||
          !tgId || tgId.length > 128 || /[\r\n\0]/.test(tgId) ||
          !tgSig
        ) {
          return jsonResp({ ok: false, msg: "Invalid transfer_grant for unsynced commit-transfer" }, 403);
        }
        if (!tgMan || !VALID_HEX64_RE.test(tgMan)) {
          return jsonResp({ ok: false, msg: "Invalid or missing manifest_sha256 in transfer_grant" }, 403);
        }
        if (body.manifest_sha256 && tgMan !== String(body.manifest_sha256).toLowerCase()) {
          return jsonResp({ ok: false, msg: "transfer_grant manifest_sha256 mismatch" }, 403);
        }
        if (!body.manifest_sha256) {
          return jsonResp({ ok: false, msg: "manifest_sha256 required for unsynced commit-transfer" }, 400);
        }
        if (typeof tgExp !== "number" || !Number.isInteger(tgExp) || tgExp < nowSec || tgExp > nowSec + 3600) {
          return jsonResp({ ok: false, msg: "transfer_grant expired or invalid expiry" }, 403);
        }
        const prevOwnerPk = state.public_keys && Object.prototype.hasOwnProperty.call(state.public_keys, prevOwnerTransfer)
          ? String(state.public_keys[prevOwnerTransfer] || "").trim()
          : "";
        if (!prevOwnerPk) {
          return jsonResp({ ok: false, msg: `Previous owner '${prevOwnerTransfer}' has no pinned Ed25519 key to verify transfer_grant` }, 403);
        }
        const xferKey = JSON.stringify(["xfer", tgId, tgFrom, tgTo]);
        const usedXfer = this.ctx.storage.sql.exec("SELECT 1 FROM seen_nonces WHERE nonce = ?", xferKey).toArray();
        if (usedXfer.length > 0) {
          return jsonResp({ ok: false, msg: "transfer_grant has already been used" }, 403);
        }
        const xferCanonical = `TRANSFER\n${tgCluster}\n${tgFrom}\n${tgTo}\n${tgMan}\n${tgId}\n${tgExp}`;
        const xferValid = await verifyEd25519(prevOwnerPk, tgSig, xferCanonical);
        if (!xferValid) {
          return jsonResp({ ok: false, msg: "Invalid transfer_grant signature" }, 403);
        }
        this.ctx.storage.sql.exec("INSERT INTO seen_nonces (nonce, exp) VALUES (?, ?)", xferKey, tgExp + 5);
      }
      state.epoch = Number(state.epoch || 0) + 1;
      const isSelfTransfer = Boolean(prevOwnerTransfer && prevOwnerTransfer === newId);
      state.owner_id = newId;
      state.owner_name = newName;
      state.mc_state = "stopped";
      if (!isSelfTransfer && body.manifest_sha256) {
        state.sync_state = "synced";
        state.manifest_sha256 = String(body.manifest_sha256);
      }
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      state.reacquired_running = false;
      if (Array.isArray(body.endpoints)) {
        this._upsertPeer(state, newId, newName, body.endpoints, body.port, body.os);
      }
      const saved = this._saveState(state, "p2p_transfer", `to=${newId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "register-peer") {
      const nodeId = String(body.node_id || "").trim();
      if (!nodeId || !isSafeMemberId(nodeId)) return jsonResp({ ok: false, msg: "Valid node_id required" }, 400);
      const nodeName = String(body.node_name || nodeId).trim();
      const hdrNode = String(request.headers.get("X-MC-Node-Id") || "").trim();
      const hdrPub = String(request.headers.get("X-MC-Node-PubKey") || "").trim();
      const hdrSig = String(request.headers.get("X-MC-Node-Sig") || "").trim();
      const reqPk = String(body.public_key || (hdrNode === nodeId ? hdrPub : "") || "").trim();
      const existingPk = String((state.public_keys && state.public_keys[nodeId]) || "").trim();
      if (existingPk && reqPk && reqPk !== existingPk) {
        return jsonResp({ ok: false, msg: `Cannot replace pinned Ed25519 public key for '${nodeId}'` }, 403);
      }
      if (existingPk && verifiedEdActor && verifiedEdActor !== nodeId) {
        const ownerIdNow = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
        const adminsNow = Array.isArray(state.admins) ? state.admins : [];
        if (verifiedEdActor !== ownerIdNow && !adminsNow.includes(verifiedEdActor)) {
          return jsonResp({ ok: false, msg: `Only '${nodeId}' or an admin can update '${nodeId}' registration` }, 403);
        }
      }
      const revokedList = Array.isArray(state.revoked_peers) ? state.revoked_peers : [];
      const ownerIdRevCheck = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsRevCheck = Array.isArray(state.admins) ? state.admins : [];
      const hasRolesReg = Boolean(ownerIdRevCheck || adminsRevCheck.length > 0);
      const isExistingMember = Boolean(
        (state.peers && Object.prototype.hasOwnProperty.call(state.peers, nodeId)) ||
        (ownerIdRevCheck && nodeId === ownerIdRevCheck) ||
        adminsRevCheck.includes(nodeId)
      );
      const verifiedCaller = verifiedEdActor;
      const adminApprovedReadd = Boolean(
        verifiedCaller &&
        verifiedCaller !== nodeId &&
        (verifiedCaller === ownerIdRevCheck || adminsRevCheck.includes(verifiedCaller))
      );
      if (revokedList.includes(nodeId) && !adminApprovedReadd) {
        return jsonResp({ ok: false, msg: `Member '${nodeId}' was revoked; a verified admin must re-invite before re-registering` }, 403);
      }
      if (existingPk && verifiedEdActor !== nodeId && !adminApprovedReadd) {
        return jsonResp({ ok: false, msg: `Signature from '${nodeId}' or an admin required to update '${nodeId}'` }, 403);
      }
      let consumeInviteKey = "";
      let consumeInviteExp = 0;
      if (hasRolesReg && !isExistingMember && !adminApprovedReadd) {
        const grant = body.invite_grant && typeof body.invite_grant === "object" && !Array.isArray(body.invite_grant) ? body.invite_grant : null;
        if (!grant) {
          return jsonResp({ ok: false, msg: "New member registration requires an admin-signed invite grant or verified admin approval" }, 403);
        }
        const gId = String(grant.grant_id || "").trim();
        const gCluster = String(grant.cluster_id || "").trim();
        const gIssuer = String(grant.issuer_id || "").trim();
        const gTarget = String(grant.target_node_id || "").trim();
        const gExp = grant.exp;
        const gSig = String(grant.sig || "").trim();
        const nowSec = Math.floor(Date.now() / 1000);
        if (!/^[A-Za-z0-9_-]{8,64}$/.test(gId) || gCluster !== clusterId || !gIssuer || !isSafeMemberId(gIssuer) || !gSig) {
          return jsonResp({ ok: false, msg: "Invalid invite grant" }, 403);
        }
        if (gTarget && gTarget !== nodeId) {
          return jsonResp({ ok: false, msg: `Invite grant is bound to '${gTarget}', not '${nodeId}'` }, 403);
        }
        if (typeof gExp !== "number" || !Number.isInteger(gExp) || gExp < nowSec || gExp > nowSec + 604800) {
          return jsonResp({ ok: false, msg: "Invite grant expired or invalid expiry" }, 403);
        }
        if (revokedList.includes(gIssuer) || (gIssuer !== ownerIdRevCheck && !adminsRevCheck.includes(gIssuer))) {
          return jsonResp({ ok: false, msg: `Invite grant issuer '${gIssuer}' is not an active admin` }, 403);
        }
        const issuerPk = state.public_keys && Object.prototype.hasOwnProperty.call(state.public_keys, gIssuer)
          ? String(state.public_keys[gIssuer] || "").trim()
          : "";
        if (!issuerPk) {
          return jsonResp({ ok: false, msg: `Invite grant issuer '${gIssuer}' has no pinned Ed25519 key` }, 403);
        }
        const invKey = `invite:${gId}`;
        const usedInv = this.ctx.storage.sql.exec("SELECT 1 FROM seen_nonces WHERE nonce = ?", invKey).toArray();
        if (usedInv.length > 0) {
          return jsonResp({ ok: false, msg: "Invite grant has already been used" }, 403);
        }
        const invCanonical = `INVITE\n${gCluster}\n${gIssuer}\n${gTarget}\n${gId}\n${gExp}`;
        const invValid = await verifyEd25519(issuerPk, gSig, invCanonical);
        if (!invValid) {
          return jsonResp({ ok: false, msg: "Invalid invite grant signature" }, 403);
        }
        consumeInviteKey = invKey;
        consumeInviteExp = gExp + 5;
      }
      if (revokedList.includes(nodeId) && adminApprovedReadd) {
        state.revoked_peers = revokedList.filter((x) => x !== nodeId);
      }
      let allowedPk = "";
      if (hdrNode === nodeId && reqPk) {
        if (existingPk && verifiedEdActor === nodeId && reqPk === existingPk) {
          // Already verified against pinned key (and nonce consumed) at request entry.
          allowedPk = existingPk;
        } else {
          const targetPriv = Boolean((ownerIdRevCheck && nodeId === ownerIdRevCheck) || adminsRevCheck.includes(nodeId));
          if (!existingPk && targetPriv && (ownerIdRevCheck || adminsRevCheck.length > 0) && !adminApprovedReadd) {
            return jsonResp({ ok: false, msg: `Cannot self-register an unpinned key for existing owner/admin '${nodeId}'` }, 403);
          }
          if (!hdrSig) {
            return jsonResp({ ok: false, msg: `Ed25519 signature required to register '${nodeId}' key` }, 403);
          }
          const selfReg = await this._verifyEd25519Actor(state, action, rawText, request.headers, nodeId, reqPk, clusterId);
          if (!selfReg.ok) {
            return jsonResp({ ok: false, msg: selfReg.msg }, 403);
          }
          allowedPk = reqPk;
        }
      } else if (!existingPk && reqPk) {
        const ownerIdNow = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
        const adminsNow = Array.isArray(state.admins) ? state.admins : [];
        const hasRoles = Boolean(ownerIdNow || adminsNow.length > 0);
        const callerIsAdmin = Boolean(verifiedCaller && (verifiedCaller === ownerIdNow || adminsNow.includes(verifiedCaller)));
        const targetIsPrivileged = Boolean((ownerIdNow && nodeId === ownerIdNow) || adminsNow.includes(nodeId));
        if (!hasRoles || (callerIsAdmin && !targetIsPrivileged)) {
          const pkBytes = base64UrlToBytes(reqPk);
          if (!pkBytes || pkBytes.length !== 32) {
            return jsonResp({ ok: false, msg: "Malformed Ed25519 public_key" }, 400);
          }
          allowedPk = reqPk;
        }
      }
      if (consumeInviteKey) {
        this.ctx.storage.sql.exec("INSERT INTO seen_nonces (nonce, exp) VALUES (?, ?)", consumeInviteKey, consumeInviteExp);
      }
      this._upsertPeer(state, nodeId, nodeName, body.endpoints || [], body.port || 7842, body.os || "", allowedPk);
      if (Array.isArray(body.admins) && !state.cluster_owner && (!Array.isArray(state.admins) || state.admins.length === 0)) {
        const cleanAdmins = [...new Set(body.admins.map((x) => String(x || "").trim()).filter((x) => x && isSafeMemberId(x)))];
        if (cleanAdmins.length > 0) state.admins = cleanAdmins;
      }
      if (!state.cluster_owner) {
        if (Array.isArray(state.admins) && state.admins.length > 0 && isSafeMemberId(String(state.admins[0] || "").trim())) {
          state.cluster_owner = String(state.admins[0]).trim();
        } else {
          const candOwner = String(body.cluster_owner || "").trim();
          if (candOwner && isSafeMemberId(candOwner)) state.cluster_owner = candOwner;
        }
      }
      const saved = this._saveState(state, "peer_registered", `id=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "remove-peer") {
      const nodeId = String(body.node_id || "").trim();
      const reqId = String(body.requester_id || "").trim();
      if (!nodeId || !isSafeMemberId(nodeId)) return jsonResp({ ok: false, msg: "Valid node_id required" }, 400);
      if (rolesActive && (!reqId || verifiedEdActor !== reqId)) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId || "anonymous"}' on remove-peer` }, 403);
      }
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsList = Array.isArray(state.admins) ? state.admins : [];
      if (ownerId && nodeId === ownerId) {
        return jsonResp({ ok: false, msg: `Cannot remove the Cluster Owner (${ownerId}); transfer ownership first` }, 403);
      }
      if ((ownerId || adminsList.length > 0) && (!reqId || reqId !== nodeId)) {
        if (!reqId || (reqId !== ownerId && !adminsList.includes(reqId))) {
          return jsonResp({ ok: false, msg: `Admin permission required (${reqId || "anonymous"} is not an admin)` }, 403);
        }
        if (adminsList.includes(nodeId) && ownerId && reqId !== ownerId) {
          return jsonResp({ ok: false, msg: `Only the Cluster Owner can remove another admin (${nodeId})` }, 403);
        }
      }
      if (state.peers && typeof state.peers === "object") {
        delete state.peers[nodeId];
      }
      const isSelfLeave = Boolean(reqId && reqId === nodeId);
      if (!isSelfLeave && state.member_permissions && typeof state.member_permissions === "object") {
        delete state.member_permissions[nodeId];
      }
      if (state.public_keys && typeof state.public_keys === "object") {
        delete state.public_keys[nodeId];
      }
      if (!isSelfLeave) {
        const curRev = Array.isArray(state.revoked_peers) ? state.revoked_peers : [];
        if (!curRev.includes(nodeId)) {
          state.revoked_peers = [...curRev, nodeId].slice(-256);
        }
      }
      if (Array.isArray(state.admins) && state.admins.length > 0) {
        const remAdmins = state.admins.filter((a) => a !== nodeId);
        if (remAdmins.length > 0) {
          state.admins = remAdmins;
        } else if (ownerId) {
          state.admins = [ownerId];
        } else {
          state.admins = [];
        }
      }
      const removedActiveHost = state.owner_id === nodeId && state.mc_state === "running";
      const saved = this._saveState(state, "peer_removed", `id=${nodeId}`);
      if (removedActiveHost) {
        return jsonResp({
          ok: true,
          state: saved,
          warning: `Removed '${nodeId}' while marked as actively hosting (epoch ${state.epoch}). Run 'mcserver recover --confirm-peer-offline' once confirmed stopped.`,
        });
      }
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "set-admins") {
      const reqId = String(body.requester_id || "").trim();
      if (!reqId || !isSafeMemberId(reqId)) return jsonResp({ ok: false, msg: "Valid requester_id required" }, 400);
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      if (ownerId && reqId !== ownerId) {
        return jsonResp({ ok: false, msg: `Only the Cluster Owner (${ownerId}) can change admins` }, 403);
      }
      if ((ownerId || (Array.isArray(state.admins) && state.admins.length > 0)) && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' to change admins` }, 403);
      }
      const rawAdmins = Array.isArray(body.admins) ? body.admins : [];
      if (rawAdmins.length === 0 || rawAdmins.some((x) => !isSafeMemberId(x))) {
        return jsonResp({ ok: false, msg: "admins must be a non-empty list of valid member IDs" }, 400);
      }
      const revSetAdm = new Set(Array.isArray(state.revoked_peers) ? state.revoked_peers : []);
      const cleanAdmins = [...new Set(rawAdmins.map((x) => x.trim()).filter((x) => !revSetAdm.has(x)))].slice(0, 32);
      if (cleanAdmins.length === 0) {
        return jsonResp({ ok: false, msg: "admins cannot consist only of revoked members" }, 400);
      }
      if (ownerId && !cleanAdmins.includes(ownerId)) {
        cleanAdmins.unshift(ownerId);
      }
      if (!state.cluster_owner && cleanAdmins.length > 0) {
        state.cluster_owner = cleanAdmins[0];
      }
      state.admins = cleanAdmins;
      const saved = this._saveState(state, "admins_updated", `by=${reqId} admins=${cleanAdmins.join(",")}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "transfer-owner") {
      const reqId = String(body.requester_id || "").trim();
      const newOwner = String(body.new_owner || "").trim();
      if (!reqId || !newOwner || !isSafeMemberId(reqId) || !isSafeMemberId(newOwner)) {
        return jsonResp({ ok: false, msg: "Valid requester_id and new_owner required" }, 400);
      }
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      if (ownerId && reqId !== ownerId) {
        return jsonResp({ ok: false, msg: `Only the Cluster Owner (${ownerId}) can transfer ownership` }, 403);
      }
      if ((ownerId || (Array.isArray(state.admins) && state.admins.length > 0)) && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' to transfer ownership` }, 403);
      }
      const knownPeers = state.peers && typeof state.peers === "object" ? state.peers : {};
      const knownKeys = state.public_keys && typeof state.public_keys === "object" ? state.public_keys : {};
      const adminsCur = Array.isArray(state.admins) ? state.admins : [];
      const hasAnyMember = Object.keys(knownPeers).length > 0 || Object.keys(knownKeys).length > 0 || adminsCur.length > 0 || Boolean(ownerId);
      const isKnownMember = Boolean(
        Object.prototype.hasOwnProperty.call(knownPeers, newOwner) ||
        Object.prototype.hasOwnProperty.call(knownKeys, newOwner) ||
        adminsCur.includes(newOwner) ||
        (ownerId && newOwner === ownerId)
      );
      const revokedList = Array.isArray(state.revoked_peers) ? state.revoked_peers : [];
      if (revokedList.includes(newOwner)) {
        return jsonResp({ ok: false, msg: `Cannot transfer ownership to revoked member '${newOwner}'` }, 403);
      }
      if (hasAnyMember && !isKnownMember) {
        return jsonResp({ ok: false, msg: `Cannot transfer ownership to unknown member '${newOwner}'` }, 400);
      }
      if (!Object.prototype.hasOwnProperty.call(knownKeys, newOwner) || !String(knownKeys[newOwner] || "").trim()) {
        return jsonResp({
          ok: false,
          msg: `Cannot transfer ownership to '${newOwner}' without a pinned Ed25519 key`,
        }, 400);
      }
      state.cluster_owner = newOwner;
      const adminsList = Array.isArray(state.admins) ? [...state.admins] : [];
      if (!adminsList.includes(newOwner)) adminsList.push(newOwner);
      if (ownerId && !adminsList.includes(ownerId)) adminsList.unshift(ownerId);
      state.admins = adminsList;
      if (state.member_permissions && typeof state.member_permissions === "object") {
        delete state.member_permissions[newOwner];
      }
      const saved = this._saveState(state, "owner_transferred", `from=${reqId} to=${newOwner}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "set-permissions") {
      const reqId = String(body.requester_id || "").trim();
      const targetId = String(body.target_id || "").trim();
      const perms = body.permissions && typeof body.permissions === "object" && !Array.isArray(body.permissions) ? body.permissions : null;
      if (!reqId || !targetId || !perms || !isSafeMemberId(reqId) || !isSafeMemberId(targetId)) {
        return jsonResp({ ok: false, msg: "Valid requester_id, target_id, and permissions object required" }, 400);
      }
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsList = Array.isArray(state.admins) ? state.admins : [];
      if ((ownerId || adminsList.length > 0) && reqId !== ownerId && !adminsList.includes(reqId)) {
        return jsonResp({ ok: false, msg: `Admin permission required (${reqId} is not an admin)` }, 403);
      }
      if ((ownerId || adminsList.length > 0) && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' to modify permissions` }, 403);
      }
      if (ownerId && targetId === ownerId) {
        return jsonResp({ ok: false, msg: "Cannot modify permissions of the Cluster Owner" }, 403);
      }
      if (adminsList.includes(targetId) && ownerId && reqId !== ownerId) {
        return jsonResp({ ok: false, msg: "Only the Cluster Owner can manage admin permissions" }, 403);
      }
      if (Array.isArray(state.revoked_peers) && state.revoked_peers.includes(targetId)) {
        return jsonResp({ ok: false, msg: `Cannot modify permissions of revoked member '${targetId}'` }, 403);
      }
      if (!state.member_permissions || typeof state.member_permissions !== "object") {
        state.member_permissions = {};
      }
      if (!Object.prototype.hasOwnProperty.call(state.member_permissions, targetId) && Object.keys(state.member_permissions).length >= 128) {
        return jsonResp({ ok: false, msg: "member_permissions limit reached" }, 400);
      }
      const allowedPermKeys = new Set(["can_host", "can_backup", "can_invite", "can_recover", "can_cleanup"]);
      const cleanPerms = {};
      for (const [k, v] of Object.entries(perms)) {
        const ks = String(k).trim();
        if (allowedPermKeys.has(ks)) {
          cleanPerms[ks] = Boolean(v);
        }
      }
      state.member_permissions[targetId] = cleanPerms;
      const saved = this._saveState(state, "permissions_updated", `by=${reqId} target=${targetId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "recover") {
      const reqId = String(body.requester_id || "").trim();
      const reqName = String(body.requester_name || reqId).trim();
      if (!reqId || !isSafeMemberId(reqId) || !body.confirm_peer_offline) {
        return jsonResp({ ok: false, msg: "Valid requester_id and confirm_peer_offline=true required" }, 400);
      }
      if (rolesActive && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' on recover` }, 403);
      }
      if (body.manifest_sha256 != null && body.manifest_sha256 !== "") {
        const recSha = String(body.manifest_sha256).trim().toLowerCase();
        if (!VALID_HEX64_RE.test(recSha)) {
          return jsonResp({ ok: false, msg: "Invalid 64-hex manifest_sha256 on recover" }, 400);
        }
        body.manifest_sha256 = recSha;
      }
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsList = Array.isArray(state.admins) ? state.admins : [];
      const targetPerms = state.member_permissions && state.member_permissions[reqId];
      const isOwner = Boolean(ownerId && reqId === ownerId);
      const isAdmin = adminsList.includes(reqId);
      const hasExplicitOverride = Boolean(targetPerms && Object.prototype.hasOwnProperty.call(targetPerms, "can_recover"));
      const canRecover = isOwner || (isAdmin ? (!hasExplicitOverride || Boolean(targetPerms.can_recover)) : Boolean(targetPerms && targetPerms.can_recover));
      if ((ownerId || adminsList.length > 0) && !canRecover) {
        return jsonResp({ ok: false, msg: `Admin or recover permission required (${reqId} is not authorized)` }, 403);
      }
      state.epoch = Number(state.epoch || 0) + 1;
      state.owner_id = reqId;
      state.owner_name = reqName;
      state.mc_state = "stopped";
      state.sync_state = "synced";
      if (body.manifest_sha256) state.manifest_sha256 = String(body.manifest_sha256);
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      state.reacquired_running = false;
      const saved = this._saveState(state, "break_glass_recover", `to=${reqId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "reserve") {
      const reqId = String(body.requester_id || "").trim();
      const reqName = String(body.requester_name || reqId).trim();
      const phase = String(body.phase || "starting").trim();
      const allowedPhases = new Set(["starting", "pushing", "pulling", "pulling_cloud", "handover", "cloud_cleanup", "cleanup"]);
      if (!allowedPhases.has(phase)) {
        return jsonResp({ ok: false, msg: `Unsupported reserve phase '${phase}'` }, 400);
      }
      const detail = String(body.detail || "").trim().slice(0, 140);
      const reqLease = String(body.lease_id || "").trim().slice(0, 64);
      const rawTtl = Number(body.ttl_s != null ? body.ttl_s : 1200);
      const safeTtlSec = Number.isFinite(rawTtl) && rawTtl > 0 ? rawTtl : 1200;
      const maxPhaseMs = phase === "handover" ? 300000 : 1800000;
      const ttlMs = Math.max(15000, Math.min(maxPhaseMs, safeTtlSec * 1000));
      if (!reqId || !isSafeMemberId(reqId)) return jsonResp({ ok: false, msg: "Valid requester_id required" }, 400);
      if (rolesActive && verifiedEdActor !== reqId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${reqId}' on reserve` }, 403);
      }
      if (phase === "cloud_cleanup" || phase === "cleanup") {
        if (!this._canCleanup(state, reqId)) {
          return jsonResp({ ok: false, msg: `Cleanup permission ('can_cleanup') required for '${reqId}'`, state }, 403);
        }
      } else if (phase === "pushing") {
        if (state.sync_state !== "synced" && state.owner_id && state.owner_id !== reqId) {
          return jsonResp({ ok: false, msg: `Only '${state.owner_id}' can push unsynced state.`, state }, 409);
        }
        if (state.owner_id !== reqId && !this._canHost(state, reqId)) {
          return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${reqId}'`, state }, 403);
        }
      } else if (!this._canHost(state, reqId)) {
        return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${reqId}'`, state }, 403);
      }

      if (phase !== "handover" && state.mc_state === "running" && state.owner_id && state.owner_id !== reqId) {
        return jsonResp({ ok: false, msg: `Minecraft is currently running on ${state.owner_name || state.owner_id}`, state }, 409);
      }
      const pending = this._activePendingStart(state);
      if (pending) {
        const sameOwner = pending.node_id === reqId;
        const leaseConflict = Boolean(pending.lease_id && reqLease && pending.lease_id !== reqLease);
        if (!sameOwner || leaseConflict) {
          const remMs = Math.max(0, Number(pending.expires_at_ms || 0) - Date.now());
          const remMin = Math.max(1, Math.ceil(remMs / 60000));
          const waitHint = remMs > 0 ? ` — retry in ~${remMin}m if crashed` : "";
          return jsonResp({
            ok: false,
            msg: `${pending.node_name || pending.node_id} is already ${pending.phase || "starting"} (${pending.detail || "sync in progress"}${waitHint}).`,
            state,
          }, 409);
        }
      }
      const nowMs = Date.now();
      state.pending_start = {
        node_id: reqId,
        node_name: reqName,
        phase,
        detail: String(detail || "").slice(0, 200),
        lease_id: reqLease || (pending && pending.node_id === reqId ? String(pending.lease_id || "") : ""),
        started_at_utc: (pending && pending.node_id === reqId && pending.started_at_utc) ? pending.started_at_utc : new Date(nowMs).toISOString(),
        expires_at_ms: nowMs + ttlMs,
      };
      const saved = this._saveState(state, "", "");
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "release-reserve") {
      const nodeId = String(body.node_id || "").trim();
      const relLease = String(body.lease_id || "").trim().slice(0, 64);
      if (!nodeId) return jsonResp({ ok: false, msg: "node_id required" }, 400);
      if (rolesActive && verifiedEdActor !== nodeId) {
        return jsonResp({ ok: false, msg: `Pinned Ed25519 signature required for '${nodeId}' on release-reserve` }, 403);
      }
      const pending = this._activePendingStart(state);
      if (pending && pending.node_id === nodeId && (!pending.lease_id || pending.lease_id === relLease)) {
        state.pending_start = null;
        const saved = this._saveState(state, "", "");
        return jsonResp({ ok: true, state: saved });
      }
      return jsonResp({ ok: true, state });
    }

    return jsonResp({ ok: false, msg: `Unknown action: ${action}` }, 404);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/v1/health") {
      return jsonResp({
        ok: true,
        service: "mc-host-coordinator",
        time: new Date().toISOString(),
        presign_supported: Boolean(resolvePresignStorage(env, "default")),
      });
    }

    const m = url.pathname.match(/^\/v1\/cluster\/([a-zA-Z0-9_-]+)\/([a-z-]+)$/);
    if (!m) {
      return jsonResp({ ok: false, msg: "Not found" }, 404);
    }

    if (request.method !== "GET" && request.method !== "POST") {
      return jsonResp({ ok: false, msg: "Method not allowed" }, 405);
    }

    const rawLenHdr = request.headers.get("Content-Length");
    if (rawLenHdr != null && rawLenHdr.trim() !== "") {
      if (!/^\d+$/.test(rawLenHdr.trim())) {
        return jsonResp({ ok: false, msg: "Invalid Content-Length header" }, 400);
      }
      const rawLen = Number(rawLenHdr.trim());
      if (!Number.isFinite(rawLen) || rawLen > MAX_REQUEST_BODY_BYTES) {
        return jsonResp({ ok: false, msg: "Payload too large" }, 413);
      }
    }

    const clusterId = m[1];
    const action = m[2];
    const resolved = resolveClusterSecret(env, clusterId);
    if (!resolved.secret) {
      return jsonResp({ ok: false, msg: resolved.msg }, 401);
    }
    const preTsRaw = (request.headers.get("X-MC-Cluster-TS") || "").trim();
    const preNonce = (request.headers.get("X-MC-Cluster-Nonce") || "").trim();
    const preSig = (request.headers.get("X-MC-Cluster-Sig") || "").trim();
    if (!preTsRaw || !preNonce || !preSig) {
      return jsonResp({ ok: false, msg: "Missing cluster auth headers" }, 401);
    }
    const preTs = Number(preTsRaw);
    const preNow = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(preTs) || Math.abs(preNow - preTs) > HMAC_WINDOW_SECONDS) {
      return jsonResp({ ok: false, msg: "Cluster request timestamp outside allowed window" }, 401);
    }
    if (!hexToBytes(preSig)) {
      return jsonResp({ ok: false, msg: "Malformed cluster signature" }, 401);
    }

    let bodyBytes = new ArrayBuffer(0);
    if (request.method === "POST") {
      if (request.body && typeof request.body.getReader === "function") {
        const reader = request.body.getReader();
        const chunks = [];
        let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          total += value.byteLength;
          if (total > MAX_REQUEST_BODY_BYTES) {
            try { await reader.cancel(); } catch {}
            return jsonResp({ ok: false, msg: "Payload too large" }, 413);
          }
          chunks.push(value);
        }
        const merged = new Uint8Array(total);
        let off = 0;
        for (const ch of chunks) {
          merged.set(ch, off);
          off += ch.byteLength;
        }
        bodyBytes = merged.buffer;
      } else if (request.body != null) {
        return jsonResp({ ok: false, msg: "Streaming body required" }, 400);
      }
    }
    const auth = await verifyHmac(resolved.secret, request.method, url.pathname, request.headers, bodyBytes);
    if (!auth.ok) {
      return jsonResp({ ok: false, msg: auth.msg }, 401);
    }

    const stub = env.CLUSTER_DO.getByName(clusterId);
    const forwardReq = new Request(`https://do.internal/${clusterId}/${action}`, {
      method: request.method,
      headers: {
        "Content-Type": "application/json",
        "X-MC-Cluster-Nonce": request.headers.get("X-MC-Cluster-Nonce") || "",
        "X-MC-Cluster-TS": request.headers.get("X-MC-Cluster-TS") || "",
        "X-MC-Node-Id": request.headers.get("X-MC-Node-Id") || "",
        "X-MC-Node-Ts": request.headers.get("X-MC-Node-Ts") || "",
        "X-MC-Node-Nonce": request.headers.get("X-MC-Node-Nonce") || "",
        "X-MC-Node-PubKey": request.headers.get("X-MC-Node-PubKey") || "",
        "X-MC-Node-Sig": request.headers.get("X-MC-Node-Sig") || "",
        "X-MC-Ed-Sig-Ver": request.headers.get("X-MC-Ed-Sig-Ver") || "",
      },
      body: request.method === "GET" ? undefined : bodyBytes,
    });
    return stub.fetch(forwardReq);
  },
};
