# walf/utils/helpers.py
import time
import csv
import os
import json
import base64
import uuid
from urllib.parse import urlparse, urlunparse
from difflib import SequenceMatcher
from .logger import get_logger
import walf.config as _cfg
import re

logger = get_logger()

TIMEOUT = getattr(_cfg, "TIMEOUT", 8)
HEADERS = getattr(_cfg, "HEADERS", {})
REPORT_DIR = getattr(_cfg, "REPORT_DIR", "reports")
EMAIL_RE = getattr(_cfg, "EMAIL_RE", re.compile(r""))
PHONE_RE = getattr(_cfg, "PHONE_RE", re.compile(r""))

def gen_scan_id():
    return time.strftime("walf-%Y%m%d-%H%M%S", time.localtime())

def gen_finding_id(seq=1, scan_id=None):
    sid = scan_id or gen_scan_id()
    return f"{sid}-F-{seq:04d}"

def ensure_reports_dir(dirpath=REPORT_DIR):
    try:
        os.makedirs(dirpath, exist_ok=True)
    except Exception as e:
        logger.debug(f"ensure_reports_dir error: {e}")

def similarity(a, b):
    try:
        return SequenceMatcher(None, a or "", b or "").ratio()
    except Exception:
        return 0.0

def redact_text(s):
    if not s:
        return s
    try:
        s = EMAIL_RE.sub("[REDACTED_EMAIL]", s)
        s = PHONE_RE.sub("[REDACTED_PHONE]", s)
        s = __redact_long_numbers(s)
    except Exception:
        pass
    return s

def __redact_long_numbers(s):
    return re.sub(r"\b\d{9,}\b", "[REDACTED_NUMBER]", s)

def normalise_url(u):
    try:
        p = urlparse(u)
        return urlunparse((p.scheme, p.netloc, p.path, "", p.query, ""))
    except Exception:
        return u

def same_domain(a, b):
    try:
        return urlparse(a).netloc == urlparse(b).netloc
    except Exception:
        return False

def safe_get(session, url, **kwargs):
    try:
        return session.get(url, timeout=TIMEOUT, allow_redirects=True, **kwargs)
    except Exception as e:
        logger.debug(f"safe_get exception for {url}: {e}")
        return e

def safe_post(session, url, data=None, **kwargs):
    try:
        return session.post(url, data=data, timeout=TIMEOUT, allow_redirects=True, **kwargs)
    except Exception as e:
        logger.debug(f"safe_post exception for {url}: {e}")
        return e

def detect_id_type(val, regexes=None):
    if val is None:
        return None
    v = str(val).strip()
    import walf.config as _c
    UUID_RE = getattr(_c, "UUID_RE", None)
    NUMERIC_RE = getattr(_c, "NUMERIC_RE", None)
    MD5_RE = getattr(_c, "MD5_RE", None)
    SHA1_RE = getattr(_c, "SHA1_RE", None)
    SHA256_RE = getattr(_c, "SHA256_RE", None)
    BASE64_RE = getattr(_c, "BASE64_RE", None)
    if UUID_RE and UUID_RE.match(v): return "uuid"
    if NUMERIC_RE and NUMERIC_RE.match(v): return "numeric"
    if MD5_RE and MD5_RE.match(v): return "md5"
    if SHA1_RE and SHA1_RE.match(v): return "sha1"
    if SHA256_RE and SHA256_RE.match(v): return "sha256"
    if BASE64_RE and BASE64_RE.match(v): return "base64-like"
    if len(v) <= 6 and v.isdigit(): return "numeric"
    if len(v) >= 20: return "long-string"
    return "unknown"

def try_parse_json(text):
    try:
        return json.loads(text)
    except Exception:
        return None

def build_poc_curl(f, session_cookie_name="session"):
    t = f.get("target") or f.get("action") or ""
    cookie = "SESS_FAKE"
    scen = (f.get("scenario") or "")
    if scen.startswith("hidden_post") or scen.startswith("hidden"):
        action = f.get("action") or t
        field = f.get("field", "id")
        value = f.get("value", "1")
        return f"curl -i -X POST -b '{session_cookie_name}={cookie}' -d '{field}={value}' '{action}'"
    else:
        return f"curl -i -b '{session_cookie_name}={cookie}' '{t}'"

def gen_numeric(start, end):
    return [str(i) for i in range(start, end+1)]

def gen_uuids(n):
    return [str(uuid.uuid4()) for _ in range(n)]

def gen_base64_samples(n=3):
    out=[]
    for i in range(n):
        out.append(base64.b64encode(f"user{i}".encode()).decode())
    return out

def response_sig(resp):
    base = {"status": None, "len": None, "sample": "", "headers": {}, "error": None}
    if isinstance(resp, Exception):
        base["error"] = str(resp)
        return base
    try:
        text = getattr(resp, "text", "") or ""
        base["status"] = getattr(resp, "status_code", None)
        base["len"] = len(text)
        base["sample"] = text[:2000]
    except Exception as e:
        base["error"] = f"read-text-error: {e}"
    try:
        base["headers"] = dict(getattr(resp, "headers", {}) or {})
    except Exception:
        base["headers"] = {}
    return base
