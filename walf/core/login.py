# walf/core/login.py
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from walf.utils.helpers import safe_get, try_parse_json, safe_post, normalise_url
import walf.config as _cfg
import time
from walf.utils.logger import get_logger

logger = get_logger()

def inspect_form_html(html_text):
    soup = BeautifulSoup(html_text or "", "html.parser")
    inputs=[]; csrf_fields={}; auth_types=set()
    for inp in soup.find_all(("input","textarea","select")):
        name = inp.get("name")
        itype = (inp.get("type") or "text").lower()
        val = inp.get("value") or ""
        if not name:
            continue
        inputs.append({"name":name,"type":itype,"value":val})
        if "email" in name.lower() or "e-mail" in name.lower():
            auth_types.add("email")
        if "user" in name.lower() or "username" in name.lower() or "login" in name.lower():
            auth_types.add("username")
        if itype=="hidden":
            csrf_fields[name]=val
    for meta in soup.find_all("meta"):
        mname = (meta.get("name") or "").lower()
        if mname in ("csrf-token","csrf","xsrf-token","csrfmiddlewaretoken","x-csrf-token","csrf-token"):
            key = meta.get("name") or mname
            csrf_fields[key] = meta.get("content") or meta.get("value") or ""
    if not auth_types:
        for inp in soup.find_all("input"):
            ph = (inp.get("placeholder") or "").lower()
            if "email" in ph: auth_types.add("email")
            if "user" in ph or "username" in ph: auth_types.add("username")
    return {"auth_candidates": sorted(list(auth_types)) or ["unknown"], "csrf": csrf_fields, "inputs": inputs, "html": str(soup)}

def detect_login_candidates(target, session, logs):
    base = target.rstrip("/")
    candidates = []
    for p in getattr(_cfg, "COMMON_LOGIN_PATHS", []):
        u = urljoin(base, p)
        logs.append(f"[detect] trying common path {u}")
        r = safe_get(session, u, headers=getattr(_cfg, "HEADERS", {}))
        time.sleep(getattr(_cfg, "THROTTLE", 0.6))
        if isinstance(r, Exception):
            logs.append(f" - error {r}")
            candidates.append((u, ""))
            continue
        text = getattr(r, "text", "") or ""
        if "password" in text.lower() or "sign in" in text.lower() or "log in" in text.lower():
            candidates.append((u, text))
            logs.append(f" - login-like page found: {u}")
        else:
            candidates.append((u, text))
    root = safe_get(session, base, headers=getattr(_cfg, "HEADERS", {}))
    time.sleep(getattr(_cfg, "THROTTLE", 0.6))
    if not isinstance(root, Exception):
        soup = BeautifulSoup(getattr(root, "text", "") or "", "html.parser")
        for f in soup.find_all("form"):
            if f.find("input", {"type":"password"}):
                action = f.get("action") or ""
                action_url = urljoin(base, action)
                candidates.append((action_url, str(f)))
                logs.append(f"[detect] form-with-password found on root -> action {action_url}")
    seen=set(); uniq=[]
    for u,html_text in candidates:
        nu = normalise_url(u)
        if nu not in seen:
            seen.add(nu); uniq.append((u,html_text))
    return uniq

def login_success_heuristic(resp):
    if isinstance(resp, Exception): return False
    txt = getattr(resp, "text", "") or ""
    if getattr(resp, "status_code", None) in (302,):
        return True
    low = txt.lower()
    if "logout" in low or "sign out" in low or "dashboard" in low or "my account" in low:
        return True
    if getattr(resp, "status_code", None) == 200 and ("login" not in low and "signin" not in low):
        return True
    return False

def dump_login_debug(resp, session, output_logs):
    try:
        headers = dict(getattr(resp, "headers", {}) or {}) if hasattr(resp, "headers") else {}
    except Exception:
        headers = {}
    try:
        cookie_names = list(session.cookies.get_dict().keys())
    except Exception:
        cookie_names = []
    msg = {
        "ts": time.time(),
        "level": "debug",
        "msg": (
            f"login_resp_status={getattr(resp,'status_code',None)} "
            f"history={[getattr(h,'status_code',None) for h in getattr(resp,'history',[])]} "
            f"set-cookie_keys={[k for k in headers.keys() if 'set-cookie' in k.lower() or k.lower()=='set-cookie']} "
            f"session_cookie_names={cookie_names}"
        )
    }
    output_logs.append(msg)
    try:
        body = getattr(resp, "text", "") or ""
        output_logs.append({"ts": time.time(), "level": "debug", "msg": f"login_resp_sample={body[:400]}"} )
    except Exception:
        pass
