# walf/core/crawler.py
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
from walf.utils.helpers import safe_get, normalise_url, same_domain
import walf.config as _cfg
import time
from walf.utils.logger import get_logger

logger = get_logger()

def crawl_bfs(session, base_url, depth=None, logs=None):
    depth = depth if depth is not None else getattr(_cfg, "CRAWL_DEPTH", 1)
    logs = logs or []
    base = base_url.rstrip("/")
    visited = set()
    queue = [(base, 0)]
    found_urls = set()
    found_forms = []
    while queue:
        url, d = queue.pop(0)
        if d > depth: continue
        nu = normalise_url(url)
        if nu in visited: continue
        visited.add(nu)
        logs.append(f"[crawl] {nu} (d={d})")
        r = safe_get(session, nu, headers=getattr(_cfg, "HEADERS", {}))
        time.sleep(getattr(_cfg, "THROTTLE", 0.6))
        if isinstance(r, Exception):
            logs.append(f" - error {r}")
            continue
        text = getattr(r, "text", "") or ""
        soup = BeautifulSoup(text, "html.parser")
        for a in soup.find_all("a", href=True):
            href = a.get("href").strip()
            if href.startswith("javascript:") or href.startswith("#") or href.lower().startswith("mailto:"): continue
            full = urljoin(nu, href)
            if same_domain(base, full):
                fnu = normalise_url(full)
                found_urls.add(fnu)
                if fnu not in visited:
                    queue.append((full, d+1))
        for f in soup.find_all("form"):
            action = f.get("action") or ""
            action_url = urljoin(nu, action)
            inputs = []
            for inp in f.find_all(("input","textarea","select")):
                name = inp.get("name")
                itype = (inp.get("type") or "text").lower()
                val = inp.get("value") or ""
                if name:
                    inputs.append({"name":name,"type":itype,"value":val})
            found_forms.append({"page":nu,"action":normalise_url(action_url),"inputs":inputs})
    return {"urls": sorted(found_urls), "forms": found_forms, "logs": logs}

def detect_ids_in_url(u):
    from urllib.parse import urlparse, parse_qs
    from walf.utils.helpers import detect_id_type, normalise_url
    parsed = urlparse(u)
    ids=[]
    qs = parse_qs(parsed.query)
    for k,v in qs.items():
        if not v: continue
        ids.append({"location":"query","url":normalise_url(u),"param":k,"sample":v[0],"type": detect_id_type(v[0])})
    for seg in parsed.path.strip("/").split("/"):
        t = detect_id_type(seg)
        if t:
            ids.append({"location":"path","url":normalise_url(u),"param":None,"sample":seg,"type":t})
    return ids

def detect_ids_in_form(f):
    from walf.utils.helpers import detect_id_type
    ids=[]
    for inp in f.get("inputs", []):
        name = inp.get("name")
        val = inp.get("value") or ""
        if name and ("id" in name.lower() or detect_id_type(val) in ("numeric","uuid","base64-like","md5","sha1","sha256")):
            ids.append({"location":"form","action":f.get("action"),"param":name,"sample":val,"type":detect_id_type(val)})
    return ids
