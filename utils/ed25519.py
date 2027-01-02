"""Zero-dependency pure-Python RFC 8032 Ed25519 signing and verification."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

# Curve25519 / Ed25519 constants (RFC 8032 Section 5.1)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)

_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = None


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)


def _edwards_add(P1: tuple[int, int, int, int], P2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = ((Y1 - X1) * (Y2 - X2)) % _P
    B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (T1 * 2 * _D * T2) % _P
    D = (Z1 * 2 * Z2) % _P
    E = (B - A) % _P
    F = (D - C) % _P
    G = (D + C) % _P
    H = (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _edwards_double(P1: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    X1, Y1, Z1, _ = P1
    A = (X1 * X1) % _P
    B = (Y1 * Y1) % _P
    C = (2 * Z1 * Z1) % _P
    H = (A + B) % _P
    E = (H - ((X1 + Y1) * (X1 + Y1)) % _P) % _P
    G = (A - B) % _P
    F = (C + G) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)


def _scalarmult(P1: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    Q = _ID
    R = P1
    while e > 0:
        if e & 1:
            Q = _edwards_add(Q, R)
        R = _edwards_double(R)
        e >>= 1
    return Q


def _encodepoint(P1: tuple[int, int, int, int]) -> bytes:
    X, Y, Z, _ = P1
    zi = pow(Z, _P - 2, _P)
    x = (X * zi) % _P
    y = (Y * zi) % _P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decodepoint(s: bytes) -> tuple[int, int, int, int] | None:
    if len(s) != 32:
        return None
    bits = int.from_bytes(s, "little")
    y = bits & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign = (bits >> 255) & 1
    yy = (y * y) % _P
    u = (yy - 1) % _P
    v = (_D * yy + 1) % _P
    # Candidate root: x = u * v^3 * (u * v^7)^((p-5)//8) mod p
    v3 = (v * v % _P) * v % _P
    v7 = (v3 * v3 % _P) * v % _P
    x = (u * v3 % _P) * pow((u * v7) % _P, (_P - 5) // 8, _P) % _P
    vx2 = (v * x % _P) * x % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _clamp_scalar(h_prefix: bytes) -> int:
    a = bytearray(h_prefix)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def b64u_decode(text: str) -> bytes:
    s = str(text or "").strip()
    if not s:
        return b""
    import re as _re
    if not _re.fullmatch(r"[A-Za-z0-9_-]+", s) or (len(s) % 4) == 1:
        raise ValueError("Invalid base64url string")
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def _is_small_order_point(pt: tuple[int, int, int, int]) -> bool:
    X, Y, Z, _ = _scalarmult(pt, 8)
    return Z % _P != 0 and X % _P == 0 and (Y - Z) % _P == 0


def normalize_public_key_b64u(pub_b64u: str) -> str:
    """Validate and canonicalize a base64url-encoded 32-byte Ed25519 public key."""
    try:
        raw = b64u_decode(pub_b64u)
    except Exception as exc:
        raise ValueError("Invalid base64url Ed25519 public key") from exc
    if len(raw) != 32:
        raise ValueError("Expected a valid 32-byte Ed25519 public key")
    pt = _decodepoint(raw)
    if pt is None or _is_small_order_point(pt):
        raise ValueError("Expected a valid non-torsion 32-byte Ed25519 public key")
    return b64u_encode(raw)


def public_key_fingerprint(pub_b64u: str) -> str:
    """Return a short deterministic SHA-256 hex fingerprint (16 chars) for an Ed25519 public key."""
    try:
        raw = b64u_decode(pub_b64u)
    except Exception:
        return ""
    if len(raw) != 32:
        return ""
    return hashlib.sha256(raw).hexdigest()[:16]


def _check_grant_field(value: str, field_name: str, *, required: bool = True) -> str:
    s = str(value or "").strip()
    if required and not s:
        raise ValueError(f"{field_name} must be non-empty")
    if any(ch in s for ch in ("\0", "\r", "\n")):
        raise ValueError(f"{field_name} must not contain control/newline characters")
    return s


def sign_invite_grant(
    seed: bytes,
    *,
    cluster_id: str,
    issuer_id: str,
    target_node_id: str = "",
    ttl_s: int = 86400,
    grant_id: str = "",
    now_ts: int | None = None,
) -> dict[str, object]:
    """Mint an Ed25519-signed one-time invite grant authorizing a new member to register."""
    import time

    cid = _check_grant_field(cluster_id, "cluster_id")
    issuer = _check_grant_field(issuer_id, "issuer_id")
    target = _check_grant_field(target_node_id, "target_node_id", required=False)
    gid = _check_grant_field(grant_id or secrets.token_hex(12), "grant_id")
    cur = int(time.time() if now_ts is None else now_ts)
    exp = cur + max(60, min(604800, int(ttl_s)))
    canonical = f"INVITE\n{cid}\n{issuer}\n{target}\n{gid}\n{exp}".encode("utf-8")
    sig_b64 = b64u_encode(sign(seed, canonical))
    return {
        "grant_id": gid,
        "cluster_id": cid,
        "issuer_id": issuer,
        "target_node_id": target,
        "exp": exp,
        "sig": sig_b64,
    }


def sign_transfer_grant(
    seed: bytes,
    *,
    cluster_id: str,
    from_owner_id: str,
    to_owner_id: str,
    manifest_sha256: str = "",
    transfer_id: str,
    ttl_s: int = 600,
    now_ts: int | None = None,
) -> dict[str, object]:
    """Mint an Ed25519-signed grant from the departing owner authorizing unsynced P2P commit-transfer."""
    import time

    cid = _check_grant_field(cluster_id, "cluster_id")
    frm = _check_grant_field(from_owner_id, "from_owner_id")
    to = _check_grant_field(to_owner_id, "to_owner_id")
    msha = _check_grant_field(manifest_sha256, "manifest_sha256", required=False).lower()
    tid = _check_grant_field(transfer_id, "transfer_id")
    cur = int(time.time() if now_ts is None else now_ts)
    exp = cur + max(60, min(3600, int(ttl_s)))
    canonical = f"TRANSFER\n{cid}\n{frm}\n{to}\n{msha}\n{tid}\n{exp}".encode("utf-8")
    sig_b64 = b64u_encode(sign(seed, canonical))
    return {
        "cluster_id": cid,
        "from_owner_id": frm,
        "to_owner_id": to,
        "manifest_sha256": msha,
        "transfer_id": tid,
        "exp": exp,
        "sig": sig_b64,
    }


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (seed_32_bytes, public_key_32_bytes)."""
    seed = secrets.token_bytes(32)
    return seed, public_key_from_seed(seed)


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    return _encodepoint(_scalarmult(_B, a))


def sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    R = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def verify(pub_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    A = _decodepoint(pub_bytes)
    R = _decodepoint(sig_bytes[:32])
    if A is None or R is None or _is_small_order_point(A):
        return False
    S = int.from_bytes(sig_bytes[32:], "little")
    if S >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + msg).digest(), "little") % _L
    left = _encodepoint(_scalarmult(_B, S))
    right = _encodepoint(_edwards_add(R, _scalarmult(A, k)))
    return hmac.compare_digest(left, right)
