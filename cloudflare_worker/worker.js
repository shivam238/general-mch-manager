import { DurableObject } from "cloudflare:workers";

const HMAC_WINDOW_SECONDS = 180;
const MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024;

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
      updated_at_utc: new Date().toISOString(),
      history: [],
    };
  }

  _canHost(state, reqId) {
    const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
    const adminsList = Array.isArray(state.admins) ? state.admins : [];
    if (!ownerId && adminsList.length === 0) return true;
    if (ownerId && reqId === ownerId) return true;
    const perms = state.member_permissions && state.member_permissions[reqId];
    if (perms && Object.prototype.hasOwnProperty.call(perms, "can_host")) {
      return Boolean(perms.can_host);
    }
    return true;
  }

  _canCleanup(state, reqId) {
    const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
    const adminsList = Array.isArray(state.admins) ? state.admins : [];
    if (!ownerId && adminsList.length === 0) return true;
    if (ownerId && reqId === ownerId) return true;
    const isAdmin = adminsList.includes(reqId);
    const perms = state.member_permissions && state.member_permissions[reqId];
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
      if (!seen.has(ep)) {
        seen.add(ep);
        dedupEps.push(ep);
      }
    }
    const existingPk = String((state.public_keys && state.public_keys[id]) || prev.public_key || "").trim();
    const cleanPk = existingPk || String(publicKey || "").trim();
    const peerObj = {
      name: String(nodeName || prev.name || id).trim() || id,
      endpoints: dedupEps,
      port: Number(port || prev.port || 7842),
      os: String(osName || prev.os || "").trim(),
      updated_at_utc: new Date().toISOString(),
    };
    if (cleanPk) {
      peerObj.public_key = cleanPk;
      if (!state.public_keys || typeof state.public_keys !== "object") state.public_keys = {};
      if (!state.public_keys[id]) state.public_keys[id] = cleanPk;
    }
    state.peers[id] = peerObj;
  }

  async _verifyEd25519Actor(state, action, rawText, headers, expectedActorId, overridePubKey = "") {
    const actor = String(expectedActorId || "").trim();
    const pinnedPk = overridePubKey || (state.public_keys && state.public_keys[actor]) || "";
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
    const edNonceKey = `ed:${actor}:${hdrNonce}`;
    const dupEd = this.ctx.storage.sql.exec("SELECT 1 FROM seen_nonces WHERE nonce = ?", edNonceKey).toArray();
    if (dupEd.length > 0) {
      return { ok: false, msg: "Replay detected: duplicate Ed25519 nonce" };
    }
    const bodyHash = await sha256Hex(new TextEncoder().encode(rawText || ""));
    const canonical = `${hdrTs}\n${hdrNonce}\n${actor}\nPOST\n${action}\n${bodyHash}`;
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
        detail,
      });
    }
    state.history = hist.slice(-30);
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO cluster_state (id, payload) VALUES (1, ?)",
      JSON.stringify(state)
    );
    return state;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);
    // Expected inside DO: /<clusterId>/<action>
    const clusterId = parts[0] || "my-smp";
    const action = parts[1] || "state";

    const nonce = (request.headers.get("X-MC-Cluster-Nonce") || "").trim();
    if (nonce) {
      const nowSec = Math.floor(Date.now() / 1000);
      this.ctx.storage.sql.exec("DELETE FROM seen_nonces WHERE exp < ?", nowSec);
      const dup = this.ctx.storage.sql.exec("SELECT 1 FROM seen_nonces WHERE nonce = ?", nonce).toArray();
      if (dup.length > 0) {
        return jsonResp({ ok: false, msg: "Replay detected: duplicate nonce" }, 401);
      }
      const ts = Number(request.headers.get("X-MC-Cluster-TS") || "0");
      const exp = (Number.isFinite(ts) && ts > 0 ? ts : nowSec) + HMAC_WINDOW_SECONDS + 5;
      this.ctx.storage.sql.exec("INSERT INTO seen_nonces (nonce, exp) VALUES (?, ?)", nonce, exp);
    }

    if (request.method === "GET" && action === "state") {
      let s;
      try {
        s = this._loadState(clusterId);
      } catch (err) {
        return jsonResp({ ok: false, msg: err && err.message ? err.message : "Corrupt cluster state (fail-closed)" }, 500);
      }
      this._activePendingStart(s);
      return jsonResp({ ok: true, state: s });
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
    if (action === "acquire" || action === "remove-peer" || action === "set-admins" || action === "transfer-owner" || action === "set-permissions" || action === "recover" || action === "reserve") {
      edActor = String(body.requester_id || (action === "remove-peer" ? body.node_id : "") || "").trim();
    } else if (action === "abort-start" || action === "mark-synced" || action === "mark-stopped" || action === "release-reserve") {
      edActor = String(body.node_id || "").trim();
    } else if (action === "commit-transfer") {
      edActor = String(body.new_owner_id || "").trim();
    } else if (action === "register-peer") {
      edActor = String(request.headers.get("X-MC-Node-Id") || body.node_id || "").trim();
    }
    if (edActor) {
      const edAuth = await this._verifyEd25519Actor(state, action, rawText, request.headers, edActor);
      if (!edAuth.ok) {
        return jsonResp({ ok: false, msg: edAuth.msg }, 403);
      }
    }

    if (action === "acquire") {
      const reqId = String(body.requester_id || "").trim();
      const reqName = String(body.requester_name || reqId).trim();
      const expectedEpoch = body.expected_epoch;
      if (!reqId) return jsonResp({ ok: false, msg: "requester_id required" }, 400);
      if (!this._canHost(state, reqId)) {
        return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${reqId}'`, state }, 403);
      }

      if (state.epoch > 0 && expectedEpoch != null && Number(expectedEpoch) !== Number(state.epoch)) {
        return jsonResp({
          ok: false,
          msg: `Epoch conflict (expected ${expectedEpoch}, current ${state.epoch})`,
          state,
        }, 409);
      }

      const pending = this._activePendingStart(state);
      if (pending && pending.node_id !== reqId) {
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

      state.pre_start = state.epoch > 0 ? {
        epoch: Number(state.epoch || 0),
        owner_id: String(state.owner_id || ""),
        owner_name: String(state.owner_name || ""),
        mc_state: String(state.mc_state || "stopped"),
        sync_state: String(state.sync_state || "uninitialized"),
        manifest_sha256: String(state.manifest_sha256 || ""),
      } : null;
      state.epoch = Number(state.epoch || 0) + 1;
      state.owner_id = reqId;
      state.owner_name = reqName;
      state.mc_state = "running";
      state.sync_state = "dirty";
      state.active_providers = Array.isArray(body.active_providers) ? body.active_providers : [];
      state.joining_addresses = body.joining_addresses && typeof body.joining_addresses === "object" ? body.joining_addresses : {};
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
        if (!state.manifest_sha256) {
          state.owner_id = "";
          state.owner_name = "";
          state.sync_state = "uninitialized";
        }
      }
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      const saved = this._saveState(state, "abort_start", `by=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "mark-synced") {
      const nodeId = String(body.node_id || "").trim();
      const nodeName = String(body.node_name || nodeId).trim();
      const manifestSha = String(body.manifest_sha256 || "").trim();
      const expectedEpoch = body.expected_epoch;
      if (!nodeId || !manifestSha) {
        return jsonResp({ ok: false, msg: "node_id and manifest_sha256 required" }, 400);
      }
      if (state.epoch > 0 && expectedEpoch != null && Number(expectedEpoch) !== Number(state.epoch)) {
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
      if (body.backup_file) state.last_backup_file = String(body.backup_file);
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      if (Array.isArray(body.endpoints)) {
        this._upsertPeer(state, nodeId, nodeName, body.endpoints, body.port, body.os);
      }
      const saved = this._saveState(state, "cloud_synced", `by=${nodeId} manifest=${manifestSha.slice(0, 12)}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "mark-stopped") {
      const nodeId = String(body.node_id || "").trim();
      if (!nodeId) return jsonResp({ ok: false, msg: "node_id required" }, 400);
      if (state.owner_id && state.owner_id !== nodeId) {
        return jsonResp({ ok: false, msg: `Not owner (${state.owner_id})`, state }, 409);
      }
      state.mc_state = "stopped";
      state.active_providers = [];
      state.joining_addresses = {};
      state.pre_start = null;
      const saved = this._saveState(state, "stopped_pending_sync", `by=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "commit-transfer") {
      const newId = String(body.new_owner_id || "").trim();
      const newName = String(body.new_owner_name || newId).trim();
      const fromOwner = String(body.from_owner_id || "").trim();
      const expectedEpoch = body.expected_epoch;
      if (!newId) return jsonResp({ ok: false, msg: "new_owner_id required" }, 400);
      if (!this._canHost(state, newId)) {
        return jsonResp({ ok: false, msg: `Hosting permission ('can_host') is disabled for '${newId}'`, state }, 403);
      }
      if (fromOwner && state.owner_id && state.owner_id !== fromOwner) {
        return jsonResp({ ok: false, msg: `Owner mismatch (${state.owner_id} != ${fromOwner})`, state }, 409);
      }
      const pending = this._activePendingStart(state);
      if (pending && pending.node_id !== newId && pending.node_id !== state.owner_id) {
        return jsonResp({
          ok: false,
          msg: `${pending.node_name || pending.node_id} holds an active reservation (${pending.phase || "busy"}).`,
          state,
        }, 409);
      }
      if (state.epoch > 0 && expectedEpoch != null && Number(expectedEpoch) !== Number(state.epoch)) {
        return jsonResp({ ok: false, msg: `Epoch mismatch (${state.epoch} != ${expectedEpoch})`, state }, 409);
      }
      state.epoch = Number(state.epoch || 0) + 1;
      state.owner_id = newId;
      state.owner_name = newName;
      state.mc_state = "stopped";
      state.sync_state = body.manifest_sha256 ? "synced" : state.sync_state;
      if (body.manifest_sha256) state.manifest_sha256 = String(body.manifest_sha256);
      state.active_providers = [];
      state.joining_addresses = {};
      state.pending_start = null;
      state.pre_start = null;
      if (Array.isArray(body.endpoints)) {
        this._upsertPeer(state, newId, newName, body.endpoints, body.port, body.os);
      }
      const saved = this._saveState(state, "p2p_transfer", `to=${newId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "register-peer") {
      const nodeId = String(body.node_id || "").trim();
      if (!nodeId) return jsonResp({ ok: false, msg: "node_id required" }, 400);
      const nodeName = String(body.node_name || nodeId).trim();
      const hdrNode = String(request.headers.get("X-MC-Node-Id") || "").trim();
      const hdrPub = String(request.headers.get("X-MC-Node-PubKey") || "").trim();
      const hdrSig = String(request.headers.get("X-MC-Node-Sig") || "").trim();
      const reqPk = String(body.public_key || (hdrNode === nodeId ? hdrPub : "") || "").trim();
      const existingPk = String((state.public_keys && state.public_keys[nodeId]) || "").trim();
      if (existingPk && reqPk && reqPk !== existingPk) {
        return jsonResp({ ok: false, msg: `Cannot replace pinned Ed25519 public key for '${nodeId}'` }, 403);
      }
      if (existingPk && hdrNode && hdrNode !== nodeId) {
        const ownerIdNow = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
        const adminsNow = Array.isArray(state.admins) ? state.admins : [];
        if (hdrNode !== ownerIdNow && !adminsNow.includes(hdrNode)) {
          return jsonResp({ ok: false, msg: `Only '${nodeId}' or an admin can update '${nodeId}' registration` }, 403);
        }
      }
      let allowedPk = "";
      if (hdrNode === nodeId && reqPk) {
        if (!hdrSig) {
          return jsonResp({ ok: false, msg: `Ed25519 signature required to register '${nodeId}' key` }, 403);
        }
        const selfReg = await this._verifyEd25519Actor(state, action, rawText, request.headers, nodeId, reqPk);
        if (!selfReg.ok) {
          return jsonResp({ ok: false, msg: selfReg.msg }, 403);
        }
        allowedPk = reqPk;
      } else if (!existingPk && reqPk) {
        const ownerIdNow = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
        const adminsNow = Array.isArray(state.admins) ? state.admins : [];
        const hasRoles = Boolean(ownerIdNow || adminsNow.length > 0);
        const callerIsAdmin = Boolean(hdrNode && (hdrNode === ownerIdNow || adminsNow.includes(hdrNode)));
        const targetIsPrivileged = Boolean((ownerIdNow && nodeId === ownerIdNow) || adminsNow.includes(nodeId));
        if (!hasRoles || (callerIsAdmin && !targetIsPrivileged)) {
          allowedPk = reqPk;
        }
      }
      this._upsertPeer(state, nodeId, nodeName, body.endpoints || [], body.port || 7842, body.os || "", allowedPk);
      if (Array.isArray(body.admins) && (!Array.isArray(state.admins) || state.admins.length === 0)) {
        const cleanAdmins = [...new Set(body.admins.map((x) => String(x || "").trim()).filter(Boolean))];
        if (cleanAdmins.length > 0) state.admins = cleanAdmins;
      }
      if (!state.cluster_owner) {
        const candOwner = String(body.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
        if (candOwner) state.cluster_owner = candOwner;
      }
      const saved = this._saveState(state, "peer_registered", `id=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "remove-peer") {
      const nodeId = String(body.node_id || "").trim();
      const reqId = String(body.requester_id || "").trim();
      if (!nodeId) return jsonResp({ ok: false, msg: "node_id required" }, 400);
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsList = Array.isArray(state.admins) ? state.admins : [];
      if ((ownerId || adminsList.length > 0) && (!reqId || reqId !== nodeId)) {
        if (!reqId || (reqId !== ownerId && !adminsList.includes(reqId))) {
          return jsonResp({ ok: false, msg: `Admin permission required (${reqId || "anonymous"} is not an admin)` }, 403);
        }
        if (ownerId && nodeId === ownerId) {
          return jsonResp({ ok: false, msg: `Cannot remove the Cluster Owner (${ownerId})` }, 403);
        }
        if (adminsList.includes(nodeId) && ownerId && reqId !== ownerId) {
          return jsonResp({ ok: false, msg: `Only the Cluster Owner can remove another admin (${nodeId})` }, 403);
        }
      }
      if (state.peers && typeof state.peers === "object") {
        delete state.peers[nodeId];
      }
      if (state.member_permissions && typeof state.member_permissions === "object") {
        delete state.member_permissions[nodeId];
      }
      if (state.public_keys && typeof state.public_keys === "object") {
        delete state.public_keys[nodeId];
      }
      if (Array.isArray(state.admins) && state.admins.length > 1) {
        const remAdmins = state.admins.filter((a) => a !== nodeId);
        if (remAdmins.length > 0) state.admins = remAdmins;
      }
      const saved = this._saveState(state, "peer_removed", `id=${nodeId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "set-admins") {
      const reqId = String(body.requester_id || "").trim();
      if (!reqId) return jsonResp({ ok: false, msg: "requester_id required" }, 400);
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      if (ownerId && reqId !== ownerId) {
        return jsonResp({ ok: false, msg: `Only the Cluster Owner (${ownerId}) can change admins` }, 403);
      }
      const rawAdmins = Array.isArray(body.admins) ? body.admins : [];
      const cleanAdmins = [...new Set(rawAdmins.map((x) => String(x || "").trim()).filter(Boolean))];
      if (cleanAdmins.length === 0) {
        return jsonResp({ ok: false, msg: "admins must be a non-empty list" }, 400);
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
      if (!reqId || !newOwner) return jsonResp({ ok: false, msg: "requester_id and new_owner required" }, 400);
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      if (ownerId && reqId !== ownerId) {
        return jsonResp({ ok: false, msg: `Only the Cluster Owner (${ownerId}) can transfer ownership` }, 403);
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
      if (!reqId || !targetId || !perms) {
        return jsonResp({ ok: false, msg: "requester_id, target_id, and permissions object required" }, 400);
      }
      const ownerId = String(state.cluster_owner || "").trim() || (Array.isArray(state.admins) && state.admins[0]) || "";
      const adminsList = Array.isArray(state.admins) ? state.admins : [];
      if ((ownerId || adminsList.length > 0) && reqId !== ownerId && !adminsList.includes(reqId)) {
        return jsonResp({ ok: false, msg: `Admin permission required (${reqId} is not an admin)` }, 403);
      }
      if (ownerId && targetId === ownerId) {
        return jsonResp({ ok: false, msg: "Cannot modify permissions of the Cluster Owner" }, 403);
      }
      if (adminsList.includes(targetId) && ownerId && reqId !== ownerId) {
        return jsonResp({ ok: false, msg: "Only the Cluster Owner can manage admin permissions" }, 403);
      }
      if (!state.member_permissions || typeof state.member_permissions !== "object") {
        state.member_permissions = {};
      }
      const cleanPerms = {};
      for (const [k, v] of Object.entries(perms)) {
        cleanPerms[String(k)] = Boolean(v);
      }
      state.member_permissions[targetId] = cleanPerms;
      const saved = this._saveState(state, "permissions_updated", `by=${reqId} target=${targetId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "recover") {
      const reqId = String(body.requester_id || "").trim();
      const reqName = String(body.requester_name || reqId).trim();
      if (!reqId || !body.confirm_peer_offline) {
        return jsonResp({ ok: false, msg: "confirm_peer_offline=true required" }, 400);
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
      const saved = this._saveState(state, "break_glass_recover", `to=${reqId}`);
      return jsonResp({ ok: true, state: saved });
    }

    if (action === "reserve") {
      const reqId = String(body.requester_id || "").trim();
      const reqName = String(body.requester_name || reqId).trim();
      const phase = String(body.phase || "starting").trim();
      const detail = String(body.detail || "").trim().slice(0, 140);
      const reqLease = String(body.lease_id || "").trim().slice(0, 64);
      const rawTtl = Number(body.ttl_s != null ? body.ttl_s : 1200);
      const safeTtlSec = Number.isFinite(rawTtl) && rawTtl > 0 ? rawTtl : 1200;
      const ttlMs = Math.max(15000, Math.min(1800000, safeTtlSec * 1000));
      if (!reqId) return jsonResp({ ok: false, msg: "requester_id required" }, 400);
      if (phase === "cleanup") {
        if (!this._canCleanup(state, reqId)) {
          return jsonResp({ ok: false, msg: `Cleanup permission ('can_cleanup') required for '${reqId}'`, state }, 403);
        }
      } else if (phase === "pushing") {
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
        detail,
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
      const pending = this._activePendingStart(state);
      if (pending && pending.node_id === nodeId && (!pending.lease_id || !relLease || pending.lease_id === relLease)) {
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
      return jsonResp({ ok: true, service: "mc-host-coordinator", time: new Date().toISOString() });
    }

    const m = url.pathname.match(/^\/v1\/cluster\/([a-zA-Z0-9_-]+)\/([a-z-]+)$/);
    if (!m) {
      return jsonResp({ ok: false, msg: "Not found" }, 404);
    }

    const rawLen = Number(request.headers.get("Content-Length") || "0");
    if (Number.isFinite(rawLen) && rawLen > MAX_REQUEST_BODY_BYTES) {
      return jsonResp({ ok: false, msg: "Payload too large" }, 413);
    }

    const bodyBytes = request.method === "GET" ? new ArrayBuffer(0) : await request.arrayBuffer();
    if (bodyBytes.byteLength > MAX_REQUEST_BODY_BYTES) {
      return jsonResp({ ok: false, msg: "Payload too large" }, 413);
    }
    const clusterId = m[1];
    const action = m[2];
    const resolved = resolveClusterSecret(env, clusterId);
    if (!resolved.secret) {
      return jsonResp({ ok: false, msg: resolved.msg }, 401);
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
      },
      body: request.method === "GET" ? undefined : bodyBytes,
    });
    return stub.fetch(forwardReq);
  },
};
