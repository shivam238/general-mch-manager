"""Minimal pure-Python AWS SigV4 S3 client for Backblaze B2, Cloudflare R2, and S3-compatible buckets."""
from __future__ import annotations

import datetime
import email.utils
import hashlib
import hmac
import re
import time
import xml.etree.ElementTree as ET


def safe_xml_fromstring(data: bytes | str) -> ET.Element:
    """Parse XML safely with DTD and entity declarations forbidden (blocks XXE & billion laughs)."""
    import xml.parsers.expat as expat

    raw = data.encode("utf-8", errors="strict") if isinstance(data, str) else bytes(data)
    tb = ET.TreeBuilder()
    p = expat.ParserCreate(namespace_separator="}")
    p.buffer_text = True

    def _reject_dtd(*_args: Any) -> None:
        raise ET.ParseError("DTD/entity declarations are forbidden in XML responses")

    p.StartDoctypeDeclHandler = _reject_dtd
    p.EntityDeclHandler = _reject_dtd
    p.UnparsedEntityDeclHandler = _reject_dtd
    p.NotationDeclHandler = _reject_dtd
    p.StartElementHandler = lambda tag, attrs: tb.start(f"{{{tag}" if "}" in tag else tag, attrs)
    p.EndElementHandler = lambda tag: tb.end(f"{{{tag}" if "}" in tag else tag)
    p.CharacterDataHandler = tb.data
    try:
        p.Parse(raw, True)
    except expat.ExpatError as exc:
        raise ET.ParseError(str(exc)) from exc
    return tb.close()
from xml.sax.saxutils import escape as _xml_escape
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse, urlunparse

BLOCK_THRESHOLD_BYTES = 16 * 1024 * 1024
BLOCK_CHUNK_BYTES = 8 * 1024 * 1024
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_TRANSIENT_S3_STATUSES = frozenset({408, 429, 500, 502, 503, 504})

_SECRET_QUERY_RE = re.compile(
    r"((?:^|[?&])(?:sv|ss|srt|sp|se|st|spr|sr|sig|skoid|sktid|skt|ske|sks|skv|"
    r"X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|AWSAccessKeyId|token)=)[^&\s\"'<>]+",
    re.IGNORECASE,
)
_SECRET_XML_RE = re.compile(
    r"(<(?:AWSAccessKeyId|SignatureProvided|Signature)>)(.*?)(</(?:AWSAccessKeyId|SignatureProvided|Signature)>)",
    re.IGNORECASE | re.DOTALL,
)
_SECRET_CRED_RE = re.compile(r"(Credential=)[^/,\s\"']+(/[^,\s\"']*)", re.IGNORECASE)
_SECRET_AUTH_RE = re.compile(r"((?:Authorization|X-MC-Cluster-Sig|X-MC-Node-Sig)\s*:\s*)[^\r\n]+", re.IGNORECASE)


def redact_cloud_secrets(text: Any) -> str:
    """Redact SAS tokens, SigV4 query/header credentials, and DuckDNS tokens from error text."""
    s = str(text or "")
    if not s:
        return ""
    s = _SECRET_QUERY_RE.sub(r"\1***", s)
    s = _SECRET_XML_RE.sub(r"\1***\3", s)
    s = _SECRET_CRED_RE.sub(r"\1***\2", s)
    s = _SECRET_AUTH_RE.sub(r"\1***", s)
    return s


def infer_s3_region(endpoint: str, explicit_region: str = "") -> str:
    """Infer sensible S3 signing region for Backblaze B2, Cloudflare R2, or AWS endpoints."""
    clean = str(explicit_region or "").strip()
    if clean:
        return clean
    host = (urlparse(str(endpoint or "").strip()).hostname or "").lower()
    if host.endswith(".r2.cloudflarestorage.com"):
        return "auto"
    m_b2 = re.search(r"^s3\.([a-z0-9-]+)\.backblazeb2\.com$", host)
    if m_b2:
        return m_b2.group(1)
    m_aws = re.search(r"(?:^|\.)s3[.-]([a-z0-9-]+)\.amazonaws\.com$", host)
    if m_aws:
        return m_aws.group(1)
    return "us-east-1"


def normalize_s3_config(cfg: dict[str, Any]) -> dict[str, str]:
    endpoint = str(cfg.get("cloud_s3_endpoint") or "").strip().rstrip("/")
    if endpoint and "://" not in endpoint:
        endpoint = f"https://{endpoint}"
    bucket = str(cfg.get("cloud_s3_bucket") or "").strip().strip("/")
    region = infer_s3_region(endpoint, str(cfg.get("cloud_s3_region") or ""))
    access_key = str(cfg.get("cloud_s3_access_key") or "").strip()
    secret_key = str(cfg.get("cloud_s3_secret_key") or "").strip()
    return {
        "endpoint": endpoint,
        "bucket": bucket,
        "region": region,
        "access_key": access_key,
        "secret_key": secret_key,
    }


def s3_configured(cfg: dict[str, Any]) -> bool:
    s3 = normalize_s3_config(cfg)
    return bool(s3["endpoint"] and s3["bucket"] and s3["access_key"] and s3["secret_key"])


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _encode_uri_path(path: str) -> str:
    clean = path if path.startswith("/") else f"/{path}"
    return quote(clean, safe="/-_.~")


def _canonical_query(params: dict[str, str] | None) -> str:
    if not params:
        return ""
    items = sorted((str(k), str(v)) for k, v in params.items())
    return "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in items)


def _sign_s3_headers(
    s3: dict[str, str],
    method: str,
    rel_key: str = "",
    *,
    query_params: dict[str, str] | None = None,
    payload_sha256: str = _EMPTY_SHA256,
    extra_headers: dict[str, str] | None = None,
    now_utc: datetime.datetime | None = None,
) -> tuple[str, dict[str, str]]:
    """Build path-style S3 URL and AWS SigV4 signed headers."""
    parsed = urlparse(s3["endpoint"])
    base_path = parsed.path.rstrip("/")
    clean_key = rel_key.lstrip("/")
    raw_path = f"{base_path}/{s3['bucket']}/{clean_key}" if clean_key else f"{base_path}/{s3['bucket']}"
    canonical_uri = _encode_uri_path(raw_path)
    canon_query = _canonical_query(query_params)
    full_url = urlunparse((parsed.scheme, parsed.netloc, canonical_uri, "", canon_query, ""))

    dt = now_utc or datetime.datetime.now(datetime.timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    host_name = (parsed.hostname or "").lower()
    host_hdr = f"[{host_name}]" if ":" in host_name else host_name
    port_num = parsed.port
    if port_num is not None and not ((parsed.scheme == "https" and port_num == 443) or (parsed.scheme == "http" and port_num == 80)):
        host_hdr = f"{host_hdr}:{port_num}"
    headers_low: dict[str, str] = {
        "host": host_hdr,
        "x-amz-content-sha256": payload_sha256,
        "x-amz-date": amz_date,
    }
    if extra_headers:
        for k, v in extra_headers.items():
            headers_low[k.lower().strip()] = str(v).strip()

    sorted_names = sorted(headers_low.keys())
    canonical_headers = "".join(f"{name}:{headers_low[name]}\n" for name in sorted_names)
    signed_headers = ";".join(sorted_names)

    canonical_request = "\n".join([
        method.upper(),
        canonical_uri,
        canon_query,
        canonical_headers,
        signed_headers,
        payload_sha256,
    ])
    scope = f"{date_stamp}/{s3['region']}/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _sigv4_signing_key(s3["secret_key"], date_stamp, s3["region"])
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_hdr = (
        f"AWS4-HMAC-SHA256 Credential={s3['access_key']}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    out_headers = dict(extra_headers or {})
    out_headers["x-amz-date"] = amz_date
    out_headers["x-amz-content-sha256"] = payload_sha256
    out_headers["Authorization"] = auth_hdr
    return full_url, out_headers


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1]


def list_objects(
    sess: Any,
    cfg: dict[str, Any],
    prefix: str = "objects/",
    *,
    sign_fn: Any = None,
) -> dict[str, dict[str, Any]]:
    """List S3 objects via ListObjectsV2 under prefix, returning size & last_modified metadata."""
    s3 = None if sign_fn is not None else normalize_s3_config(cfg)
    existing: dict[str, dict[str, Any]] = {}
    token = ""
    seen_tokens: set[str] = set()
    while True:
        qp: dict[str, str] = {"list-type": "2", "prefix": prefix}
        if token:
            qp["continuation-token"] = token
        r = None
        for attempt in range(3):
            url, hdrs = (
                sign_fn("list", "", qp, _EMPTY_SHA256, None)
                if sign_fn is not None
                else _sign_s3_headers(s3, "GET", "", query_params=qp)
            )
            try:
                r = sess.get(url, headers=hdrs, timeout=20.0, allow_redirects=False)
                if r.status_code == 200:
                    break
                if r.status_code not in _TRANSIENT_S3_STATUSES or attempt == 2:
                    raise RuntimeError(f"S3 list ({prefix}) failed (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
            except Exception as exc:
                if isinstance(exc, RuntimeError) and f"S3 list ({prefix}) failed" in str(exc):
                    raise
                if attempt == 2:
                    raise RuntimeError(f"S3 list ({prefix}) failed: {redact_cloud_secrets(exc)}") from exc
            time.sleep(0.4 * (attempt + 1))
        try:
            root = safe_xml_fromstring(r.content)
        except ET.ParseError as exc:
            raise RuntimeError(f"S3 list ({prefix}) returned invalid XML: {exc}") from exc
        root_name = _strip_ns(root.tag)
        if root_name != "ListBucketResult":
            err_msg = " / ".join(
                el.text.strip()
                for tag in ("Code", "Message")
                for el in root.iter()
                if _strip_ns(el.tag) == tag and el.text and el.text.strip()
            )
            raise RuntimeError(
                f"S3 list ({prefix}) returned unexpected XML root '{root_name}': "
                f"{redact_cloud_secrets(err_msg or r.text)[:200]}"
            )
        next_tok = ""
        is_trunc = False
        for child in root:
            name_c = _strip_ns(child.tag)
            if name_c == "IsTruncated" and child.text:
                is_trunc = child.text.strip().lower() == "true"
            elif name_c == "NextContinuationToken" and child.text:
                next_tok = child.text.strip()
            elif name_c == "Contents":
                k_val = ""
                sz_val = -1
                lm_str = ""
                for el in child:
                    en = _strip_ns(el.tag)
                    raw_txt = el.text or ""
                    if en == "Key":
                        k_val = raw_txt
                    elif en == "Size" and raw_txt.strip():
                        try:
                            sz_val = int(raw_txt.strip())
                        except ValueError:
                            sz_val = -1
                    elif en == "LastModified":
                        lm_str = raw_txt.strip()
                if k_val:
                    lm_ts = 0.0
                    if lm_str:
                        try:
                            iso_dt = datetime.datetime.fromisoformat(lm_str.replace("Z", "+00:00"))
                            lm_ts = iso_dt.timestamp()
                        except Exception:
                            try:
                                lm_ts = email.utils.parsedate_to_datetime(lm_str).timestamp()
                            except Exception:
                                lm_ts = 0.0
                    existing[k_val] = {"size": sz_val, "last_modified": lm_str, "last_modified_ts": lm_ts}
        if not is_trunc or not next_tok:
            break
        if next_tok in seen_tokens:
            raise RuntimeError(f"S3 list ({prefix}) returned repeated continuation token; aborting infinite pagination.")
        seen_tokens.add(next_tok)
        token = next_tok
    return existing


def upload_bytes(
    sess: Any,
    cfg: dict[str, Any],
    key: str,
    data: bytes,
    content_type: str = "application/octet-stream",
    *,
    presigned_url: str = "",
    extra_headers: dict[str, str] | None = None,
) -> None:
    s3 = None if presigned_url else normalize_s3_config(cfg)
    payload_sha = hashlib.sha256(data).hexdigest()
    hdrs_in = {"Content-Type": content_type}
    if extra_headers:
        hdrs_in.update(extra_headers)
    for attempt in range(3):
        if presigned_url:
            url, hdrs = presigned_url, dict(hdrs_in)
        else:
            url, hdrs = _sign_s3_headers(
                s3,
                "PUT",
                key,
                payload_sha256=payload_sha,
                extra_headers=hdrs_in,
            )
        try:
            r = sess.put(url, data=data, headers=hdrs, timeout=120.0, allow_redirects=False)
            if r.status_code in (200, 201):
                return
            if r.status_code not in _TRANSIENT_S3_STATUSES or attempt == 2:
                raise RuntimeError(f"S3 upload failed for {key} (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
        except Exception as exc:
            if isinstance(exc, RuntimeError) and f"S3 upload failed for {key}" in str(exc):
                raise
            if attempt == 2:
                raise RuntimeError(f"S3 upload failed for {key}: {redact_cloud_secrets(exc)}") from exc
        time.sleep(0.4 * (attempt + 1))


def upload_file(
    sess: Any,
    cfg: dict[str, Any],
    key: str,
    fp: Path,
    expected_size: int,
    *,
    expected_sha256: str = "",
    sign_fn: Any = None,
    presigned_url: str = "",
    extra_headers: dict[str, str] | None = None,
) -> None:
    exp_sha = str(expected_sha256 or "").strip().lower()
    if expected_size <= BLOCK_THRESHOLD_BYTES:
        with open(fp, "rb") as fh:
            data = fh.read(max(0, int(expected_size)) + 1)
        if len(data) != expected_size:
            raise RuntimeError(f"{fp.name} size changed during upload (expected {expected_size}, got {len(data)}); retry push")
        actual_sha = hashlib.sha256(data).hexdigest()
        if exp_sha and actual_sha != exp_sha:
            raise RuntimeError(f"{fp.name} changed during upload (SHA-256 mismatch); retry push")
        eff_extra = dict(extra_headers or {})
        if not presigned_url and sign_fn is not None:
            sign_hdrs = {"Content-Type": "application/octet-stream"}
            sign_hdrs.update(eff_extra)
            url, signed_hdrs = sign_fn("put", key, None, actual_sha, sign_hdrs)
            presigned_url = url
            if isinstance(signed_hdrs, dict):
                eff_extra = dict(signed_hdrs)
        upload_bytes(sess, cfg, key, data, presigned_url=presigned_url, extra_headers=eff_extra)
        return

    s3 = None if sign_fn is not None else normalize_s3_config(cfg)
    r_init = None
    for attempt in range(3):
        init_url, init_hdrs = (
            sign_fn("multipart_init", key, {"uploads": ""}, _EMPTY_SHA256, {"Content-Type": "application/octet-stream"})
            if sign_fn is not None
            else _sign_s3_headers(
                s3,
                "POST",
                key,
                query_params={"uploads": ""},
                extra_headers={"Content-Type": "application/octet-stream"},
            )
        )
        try:
            r_init = sess.post(init_url, headers=init_hdrs, timeout=30.0, allow_redirects=False)
            if r_init.status_code in (200, 201):
                break
            if r_init.status_code not in _TRANSIENT_S3_STATUSES or attempt == 2:
                raise RuntimeError(f"S3 multipart init failed for {key} (HTTP {r_init.status_code}): {redact_cloud_secrets(r_init.text)[:200]}")
        except Exception as exc:
            if isinstance(exc, RuntimeError) and f"S3 multipart init failed for {key}" in str(exc):
                raise
            if attempt == 2:
                raise RuntimeError(f"S3 multipart init failed for {key}: {redact_cloud_secrets(exc)}") from exc
        time.sleep(0.4 * (attempt + 1))
    try:
        init_root = safe_xml_fromstring(r_init.content)
    except ET.ParseError as exc:
        raise RuntimeError(f"S3 multipart init returned invalid XML for {key}: {exc}") from exc
    if _strip_ns(init_root.tag) == "Error":
        err_msg = " / ".join(
            el.text.strip()
            for tag in ("Code", "Message")
            for el in init_root.iter()
            if _strip_ns(el.tag) == tag and el.text and el.text.strip()
        )
        raise RuntimeError(f"S3 multipart init returned error for {key}: {redact_cloud_secrets(err_msg or r_init.text)[:200]}")
    upload_id = ""
    for el in init_root.iter():
        if _strip_ns(el.tag) == "UploadId" and el.text:
            upload_id = el.text.strip()
            break
    if not upload_id:
        raise RuntimeError(f"S3 multipart init returned empty UploadId for {key}")

    parts_xml: list[str] = ["<CompleteMultipartUpload>"]
    try:
        part_num = 1
        stream_hash = hashlib.sha256()
        total_bytes = 0
        with open(fp, "rb") as fh:
            while True:
                chunk = fh.read(BLOCK_CHUNK_BYTES)
                if not chunk:
                    break
                stream_hash.update(chunk)
                total_bytes += len(chunk)
                c_sha = hashlib.sha256(chunk).hexdigest()
                qp = {"partNumber": str(part_num), "uploadId": upload_id}
                etag = ""
                for attempt in range(3):
                    p_url, p_hdrs = (
                        sign_fn("multipart_part", key, qp, c_sha, None)
                        if sign_fn is not None
                        else _sign_s3_headers(s3, "PUT", key, query_params=qp, payload_sha256=c_sha)
                    )
                    try:
                        r_p = sess.put(p_url, data=chunk, headers=p_hdrs, timeout=180.0, allow_redirects=False)
                        if r_p.status_code in (200, 201):
                            etag = str(r_p.headers.get("ETag") or "").strip()
                            break
                        if r_p.status_code not in _TRANSIENT_S3_STATUSES or attempt == 2:
                            raise RuntimeError(f"S3 UploadPart failed for {key} part {part_num} (HTTP {r_p.status_code})")
                    except Exception as exc:
                        if isinstance(exc, RuntimeError) and f"S3 UploadPart failed for {key}" in str(exc):
                            raise
                        if attempt == 2:
                            raise RuntimeError(f"S3 UploadPart failed for {key} part {part_num}: {redact_cloud_secrets(exc)}") from exc
                    time.sleep(0.4 * (attempt + 1))
                if not etag:
                    raise RuntimeError(f"S3 UploadPart missing ETag for {key} part {part_num}")
                parts_xml.append(f"<Part><PartNumber>{part_num}</PartNumber><ETag>{_xml_escape(etag)}</ETag></Part>")
                part_num += 1
        if total_bytes != expected_size:
            raise RuntimeError(f"{fp.name} size changed during upload (expected {expected_size}, got {total_bytes}); retry push")
        if exp_sha and stream_hash.hexdigest() != exp_sha:
            raise RuntimeError(f"{fp.name} changed during upload (SHA-256 mismatch); retry push")
        parts_xml.append("</CompleteMultipartUpload>")
        comp_body = "".join(parts_xml).encode("utf-8")
        comp_sha = hashlib.sha256(comp_body).hexdigest()
        r_comp = None
        comp_hdrs = {"Content-Type": "application/xml"}
        if extra_headers:
            for hk, hv in extra_headers.items():
                if hk.lower().strip() == "if-none-match" and hv:
                    comp_hdrs["If-None-Match"] = hv
        for attempt in range(3):
            c_url, c_hdrs = (
                sign_fn("multipart_complete", key, {"uploadId": upload_id}, comp_sha, comp_hdrs)
                if sign_fn is not None
                else _sign_s3_headers(
                    s3,
                    "POST",
                    key,
                    query_params={"uploadId": upload_id},
                    payload_sha256=comp_sha,
                    extra_headers=comp_hdrs,
                )
            )
            try:
                r_comp = sess.post(c_url, data=comp_body, headers=c_hdrs, timeout=60.0, allow_redirects=False)
                if r_comp.status_code in (200, 201):
                    break
                if r_comp.status_code not in _TRANSIENT_S3_STATUSES or attempt == 2:
                    raise RuntimeError(f"S3 multipart complete failed for {key} (HTTP {r_comp.status_code}): {redact_cloud_secrets(r_comp.text)[:200]}")
            except Exception as exc:
                if isinstance(exc, RuntimeError) and f"S3 multipart complete failed for {key}" in str(exc):
                    raise
                if attempt == 2:
                    raise RuntimeError(f"S3 multipart complete failed for {key}: {redact_cloud_secrets(exc)}") from exc
            time.sleep(0.4 * (attempt + 1))
        try:
            comp_root = safe_xml_fromstring(r_comp.content)
        except ET.ParseError as exc:
            raise RuntimeError(f"S3 multipart complete returned invalid XML for {key}: {exc}") from exc
        if _strip_ns(comp_root.tag) != "CompleteMultipartUploadResult":
            err_msg = " / ".join(
                el.text.strip()
                for tag in ("Code", "Message")
                for el in comp_root.iter()
                if _strip_ns(el.tag) == tag and el.text and el.text.strip()
            )
            raise RuntimeError(
                f"S3 multipart complete returned unexpected XML root '{_strip_ns(comp_root.tag)}' for {key}: "
                f"{redact_cloud_secrets(err_msg or r_comp.text)[:200]}"
            )
    except BaseException:
        try:
            ab_url, ab_hdrs = (
                sign_fn("multipart_abort", key, {"uploadId": upload_id}, _EMPTY_SHA256, None)
                if sign_fn is not None
                else _sign_s3_headers(s3, "DELETE", key, query_params={"uploadId": upload_id})
            )
            sess.delete(ab_url, headers=ab_hdrs, timeout=15.0, allow_redirects=False)
        except Exception:
            pass
        raise


def get_object_response(sess: Any, cfg: dict[str, Any], key: str, *, stream: bool = False, timeout: float = 30.0):
    s3 = normalize_s3_config(cfg)
    url, hdrs = _sign_s3_headers(s3, "GET", key)
    return sess.get(url, headers=hdrs, stream=stream, timeout=timeout, allow_redirects=False)


def delete_object(sess: Any, cfg: dict[str, Any], key: str, *, presigned_url: str = "") -> None:
    s3 = None if presigned_url else normalize_s3_config(cfg)
    for attempt in range(3):
        url, hdrs = (presigned_url, {}) if presigned_url else _sign_s3_headers(s3, "DELETE", key)
        try:
            r = sess.delete(url, headers=hdrs, timeout=30.0, allow_redirects=False)
            if r.status_code in (200, 202, 204, 404):
                return
            if r.status_code not in _TRANSIENT_S3_STATUSES or attempt == 2:
                raise RuntimeError(f"S3 delete failed for {key} (HTTP {r.status_code}): {redact_cloud_secrets(r.text)[:200]}")
        except Exception as exc:
            if isinstance(exc, RuntimeError) and f"S3 delete failed for {key}" in str(exc):
                raise
            if attempt == 2:
                raise RuntimeError(f"S3 delete failed for {key}: {redact_cloud_secrets(exc)}") from exc
        time.sleep(0.4 * (attempt + 1))
