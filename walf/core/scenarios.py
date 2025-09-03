# walf/core/scenarios.py
import time
import json
import base64
import uuid
from urllib.parse import urlparse, urljoin, parse_qs, urlencode
import walf.config as _cfg
from walf.utils.helpers import safe_get, safe_post, response_sig, similarity, try_parse_json
from walf.utils.logger import get_logger

logger = get_logger()

def run_sequential_path(session, template, id_values, logs):
    findings=[]
    logs.append("[1] Sequential ID Tampering (Path) - LEVEL 3")
    use_brace = "{id}" in template
    baseline = None
    for vid in id_values:
        url = template.replace("{id}", str(vid)) if use_brace else template.rstrip("/") + "/" + str(vid)
        r = safe_get(session, url, headers={})
        sig = response_sig(r)
        logs.append(f" GET {url} -> {sig.get('status')} ({sig.get('len')} bytes)")
        findings.append({"scenario":"sequential_path","target":url,"value":vid,"response":sig})
        if baseline is None and sig.get("status")==200:
            baseline = sig.get("sample","")
    # quick expansion for numeric ranges
    import walf.config as __cfg
    NUMERIC_RE = getattr(__cfg, "NUMERIC_RE", None)
    numeric_vals = []
    try:
        numeric_vals = [int(v) for v in id_values if NUMERIC_RE and NUMERIC_RE.match(str(v))]
    except Exception:
        numeric_vals = []
    if numeric_vals:
        found200 = sum(1 for f in findings if f["response"].get("status")==200)
        if found200 >= 2:
            lo = min(numeric_vals); hi = max(numeric_vals)
            for d in range(1, 8):
                for v in (lo-d, hi+d):
                    if v <= 0: continue
                    url = template.replace("{id}", str(v)) if use_brace else template.rstrip("/") + "/" + str(v)
                    r = safe_get(session, url, headers={})
                    sig = response_sig(r)
                    logs.append(f" [expand] GET {url} -> {sig.get('status')} ({sig.get('len')} bytes)")
                    findings.append({"scenario":"sequential_path_expand","target":url,"value":v,"response":sig})
    if baseline:
        for f in findings:
            resp = f.get("response", {}) or {}
            if resp.get("status")!=200: continue
            sim = similarity(baseline[:2000], resp.get("sample","")[:2000])
            f["content_similarity_to_baseline"] = sim
            if sim < 0.95:
                f["flag"] = "content-diff"
                logs.append(f" [diff] {f.get('target')} similarity {sim:.2f} -> flagged")
    return findings

def run_sequential_query(session, url_template, param, id_values, logs):
    findings=[]
    logs.append("[2] Sequential ID Tampering (Query Param) - LEVEL 3")
    parsed = urlparse(url_template)
    qs = parse_qs(parsed.query)
    base_noq = parsed._replace(query=None).geturl()
    for vid in id_values:
        qs_local = dict(qs)
        qs_local[param] = [str(vid)]
        new_url = parsed._replace(query=urlencode(qs_local, doseq=True)).geturl()
        r = safe_get(session, new_url, headers={})
        sig = response_sig(r)
        logs.append(f" GET {new_url} -> {sig.get('status')}")
        findings.append({"scenario":"sequential_query","target":new_url,"param":param,"value":vid,"response":sig})
        dup_q = f"{param}={qs_local[param][0]}&{param}={vid}"
        dup_url = base_noq + "?" + dup_q
        r2 = safe_get(session, dup_url, headers={})
        s2 = response_sig(r2)
        logs.append(f" GET (HPP) {dup_url} -> {s2.get('status')}")
        findings.append({"scenario":"sequential_query_hpp","target":dup_url,"param":param,"value":vid,"response":s2})
        rpost = safe_post(session, base_noq, data={param:str(vid)}, headers={})
        sp = response_sig(rpost)
        logs.append(f" POST {base_noq} {param}={vid} -> {sp.get('status')}")
        findings.append({"scenario":"sequential_query_post","target":base_noq,"param":param,"value":vid,"response":sp})
        mutations=[]
        try:
            import re, binascii
            if __import__("re").match(r"^\d+$", str(vid)):
                mutations.append(str(vid).zfill(4))
                mutations.append(hex(int(vid))[2:])
                mutations.append(base64.b64encode(str(vid).encode()).decode())
        except Exception:
            pass
        for m in mutations:
            qs_mut = dict(qs); qs_mut[param]=[m]
            mu = parsed._replace(query=urlencode(qs_mut,doseq=True)).geturl()
            rm = safe_get(session, mu, headers={})
            sm = response_sig(rm)
            logs.append(f" GET (mut) {mu} -> {sm.get('status')}")
            findings.append({"scenario":"sequential_query_mutation","target":mu,"param":param,"value":m,"response":sm})
    return findings

def run_hidden_field_tests(session, form, id_candidates, logs):
    findings=[]
    logs.append("[3] Hidden Field Manipulation (POST/JSON) - LEVEL 3")
    action = form.get("action")
    post_data = {inp["name"]: inp.get("value","") for inp in form.get("inputs", [])}
    fields = [n for n in post_data.keys() if "id" in n.lower()]
    if not fields:
        fields = [n for n in post_data.keys()][:1] if post_data else []
    if not fields:
        logs.append(" - no postable id-like fields found")
        return findings
    id_pool=[]
    for it in id_candidates:
        if isinstance(it, dict):
            v = it.get("sample")
            if v: id_pool.append(str(v))
        else:
            id_pool.append(str(it))
    id_pool += [str(i) for i in range(1,6)]
    id_pool = list(dict.fromkeys(id_pool))
    for field in fields:
        for candidate in id_pool:
            data = post_data.copy(); data[field] = candidate
            headers_post = {}
            try:
                parsed_action = urlparse(action)
                headers_post["Referer"] = urljoin(action, "/")
                headers_post["Origin"] = f"{parsed_action.scheme}://{parsed_action.netloc}"
            except Exception:
                pass
            r = safe_post(session, action, data=data, headers=headers_post)
            sig = response_sig(r)
            logs.append(f" POST {action} {field}={candidate} -> {sig.get('status')}")
            findings.append({"scenario":"hidden_post","action":action,"field":field,"value":candidate,"response":sig})
            ct = sig.get("headers", {}) or {}
            ct_val = ""
            for hk in ct:
                if hk.lower() == "content-type":
                    ct_val = ct[hk]; break
            if "application/json" in ct_val or (try_parse_json(sig.get("sample","")) is not None):
                headers_json = headers_post.copy(); headers_json["Content-Type"]="application/json"
                rj = safe_post(session, action, data=json.dumps(data), headers=headers_json)
                sj = response_sig(rj)
                logs.append(f" POST(JSON) {action} {field}={candidate} -> {sj.get('status')}")
                findings.append({"scenario":"hidden_post_json","action":action,"field":field,"value":candidate,"response":sj})
    # alt post attempts
    for field in fields:
        for candidate in id_pool[:3]:
            headers_alt = {"Content-Type":"application/x-www-form-urlencoded; charset=UTF-8"}
            ralt = safe_post(session, action, data={field:candidate}, headers=headers_alt)
            salt = response_sig(ralt)
            logs.append(f" POST(alt-ct) {action} {field}={candidate} -> {salt.get('status')}")
            findings.append({"scenario":"hidden_post_altct","action":action,"field":field,"value":candidate,"response":salt})
    return findings

def run_role_response_comparison(session, url_template, compare_ids, logs):
    findings=[]
    logs.append("[4] Role Response Comparison (self-check) - LEVEL 3")
    samples=[]
    for vid in compare_ids:
        url = url_template.replace("{id}",str(vid)) if "{id}" in url_template else urljoin(url_template, str(vid))
        r = safe_get(session, url, headers={})
        sig = response_sig(r)
        txt = sig.get("sample","")
        samples.append((vid, txt, sig))
        logs.append(f" GET {url} -> {sig.get('status')} ({sig.get('len')} bytes)")
    if len(samples) >= 2:
        a = samples[0][1]; b = samples[1][1]
        sim = similarity(a, b)
        ja = try_parse_json(a); jb = try_parse_json(b)
        json_diff = None
        if ja is not None and jb is not None and isinstance(ja, dict) and isinstance(jb, dict):
            na = normalize_json(ja); nb = normalize_json(jb)
            keys_a = set(na.keys()); keys_b = set(nb.keys())
            added = list(keys_b - keys_a); removed = list(keys_a - keys_b)
            json_diff = {"added_keys": added, "removed_keys": removed}
            logs.append(f" JSON diff -> added:{added} removed:{removed}")
        combined = a + "\n" + b
        import walf.config as __cfg
        EMAIL_RE = getattr(__cfg, "EMAIL_RE", None)
        PHONE_RE = getattr(__cfg, "PHONE_RE", None)
        emails = list(set(EMAIL_RE.findall(combined))) if EMAIL_RE else []
        phones = list(set(PHONE_RE.findall(combined))) if PHONE_RE else []
        findings.append({"scenario":"role_response_comparison","pairs":[(samples[0][0],samples[1][0])],"similarity":sim,"json_diff":json_diff,"emails":emails,"phones":phones,"response":{}})
        logs.append(f" similarity={sim:.2f} ; emails_found={len(emails)} phones_found={len(phones)}")
    return findings

def normalize_json(obj):
    if isinstance(obj, dict):
        out={}
        for k,v in obj.items():
            if any(x in k.lower() for x in ["created_at","updated_at","timestamp","ts","expires_at","expiry","last_login","id_token","csrf_token"]):
                continue
            out[k]=normalize_json(v)
        return out
    if isinstance(obj, list):
        return [normalize_json(x) for x in obj]
    return obj

def run_vertical_privilege(session, base_url, logs):
    findings=[]
    logs.append("[5] Vertical Privilege Escalation (/admin) - LEVEL 3")
    COMMON_ADMIN_PATHS = getattr(_cfg, "ADMIN_PATHS", []) + ["/admin/login","/admin-console","/manage/account","/cms","/dashboard/admin","/admin/api","/api/admin"]
    from urllib.parse import urljoin, urlparse
    for p in COMMON_ADMIN_PATHS:
        url = urljoin(base_url, p)
        r = safe_get(session, url, headers={})
        sig = response_sig(r)
        logs.append(f" GET {p} -> {sig.get('status')}")
        findings.append({"scenario":"vertical_admin","target":url,"response":sig})
        probe_headers = [
            {"X-Original-URL": p},
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Forwarded-Host": urlparse(base_url).netloc},
        ]
        for hh in probe_headers:
            rh = safe_get(session, url, headers={**hh})
            sh = response_sig(rh)
            logs.append(f" header-probe {list(hh.keys())[0]} -> {sh.get('status')}")
            findings.append({"scenario":"vertical_admin_header_probe","target":url,"headers":hh,"response":sh})
    return findings

def run_horizontal_privilege(session, base_url, profile_template, id_values, logs):
    findings=[]
    logs.append("[6] Horizontal Privilege Escalation - LEVEL 3")
    from urllib.parse import urljoin
    import walf.config as __cfg
    COMMON_GUESS_SUFFIXES = getattr(__cfg, "COMMON_GUESS_SUFFIXES", [])
    for vid in id_values:
        url = profile_template.replace("{id}",str(vid)) if "{id}" in profile_template else urljoin(base_url, f"/profile/{vid}")
        r = safe_get(session, url, headers={})
        sig = response_sig(r)
        logs.append(f" GET {url} -> {sig.get('status')} ({sig.get('len')} bytes)")
        findings.append({"scenario":"horizontal_profile","target":url,"value":vid,"response":sig})
        for sfx in COMMON_GUESS_SUFFIXES:
            guess = urljoin(base_url, sfx.format(vid))
            rg = safe_get(session, guess, headers={})
            sg = response_sig(rg)
            logs.append(f" GET {guess} -> {sg.get('status')}")
            findings.append({"scenario":"horizontal_nested_guess","target":guess,"value":vid,"response":sg})
    if len(id_values) >= 2:
        a = id_values[0]; b = id_values[1]
        u_a = profile_template.replace("{id}",str(a)); u_b = profile_template.replace("{id}",str(b))
        ra = safe_get(session, u_a, headers={}); rb = safe_get(session, u_b, headers={})
        ta, tb = getattr(ra,"text","") or "", getattr(rb,"text","") or ""
        sim = similarity(ta, tb)
        logs.append(f" profile pair similarity {a}/{b} -> {sim:.2f}")
        findings.append({"scenario":"horizontal_semantic_compare","pair":(a,b),"similarity":sim,"response":{}})
    return findings
