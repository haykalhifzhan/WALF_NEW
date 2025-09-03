# walf/core/orchestrator.py
import time, uuid, base64
from .scenarios import run_sequential_path, run_sequential_query, run_hidden_field_tests, run_role_response_comparison, run_vertical_privilege, run_horizontal_privilege
from walf.utils.helpers import gen_uuids, safe_get
from walf.utils.logger import get_logger

logger = get_logger()

def run_level3_advanced_tests(session, base_url, id_info, logs):
    findings=[]
    logs.append("[L3] Starting Level-3 advanced orchestration")
    numeric_ids = []
    profile_template = None
    for it in id_info:
        if it.get("type")=="numeric":
            try: numeric_ids.append(int(it.get("sample")))
            except: pass
        if it.get("location")=="path" and "/profile/" in (it.get("url") or "") and profile_template is None:
            p = __import__('urllib.parse').urlparse(it.get("url"))
            segs = p.path.strip('/').split('/')
            new=[]; found=False
            for s in segs:
                if __import__('re').match(r'^\d+$', s) and not found:
                    new.append('{id}'); found=True
                else:
                    new.append(s)
            if found:
                profile_template = __import__('urllib.parse').urljoin(base_url, "/".join(new))
    if not profile_template:
        profile_template = __import__('urllib.parse').urljoin(base_url, "/profile/{id}")
    id_pool = [str(i) for i in (numeric_ids if numeric_ids else [1,2,3,4,5])]
    id_pool += [str(uuid.uuid4()) for _ in range(3)]
    id_pool = list(dict.fromkeys(id_pool))
    findings += run_sequential_path(session, profile_template, id_pool, logs)
    # query candidate
    q_candidate=None; qparam=None
    for s in id_info:
        u = s.get("url") or ""
        parsed = __import__('urllib.parse').urlparse(u); qs = __import__('urllib.parse').parse_qs(parsed.query)
        if qs:
            for k,v in qs.items():
                if v and ((v and __import__('re').match(r'^\d+$', v[0])) or len(v[0])>0):
                    q_candidate = u; qparam = k; break
        if q_candidate: break
    if q_candidate:
        findings += run_sequential_query(session, q_candidate, qparam, id_pool, logs)
    for it in id_info:
        if it.get("location")=="form":
            try:
                findings.extend(run_hidden_field_tests(session, {"action":it.get("action"), "inputs":[{"name":it.get("param"), "type":"text", "value":it.get("sample")}]}, [it], logs))
            except Exception as e:
                logs.append(f" [l3] hidden test error: {e}")
    # base64 attempts
    for s in id_info:
        if s.get("type")=="base64-like":
            sample = s.get("sample")
            try:
                dec = base64.b64decode(sample).decode(errors="ignore")
                logs.append(f" [l3] base64 decode {sample} -> {dec}")
                if dec.isdigit():
                    pool = [dec] + [str(int(dec)+i) for i in (-1,1,2)]
                    findings += run_sequential_path(session, profile_template, pool, logs)
            except Exception as e:
                logs.append(f" [l3] base64 decode err: {e}")
    # uuid fuzz
    for s in id_info:
        if s.get("type")=="uuid":
            try:
                muts = [str(uuid.uuid4()) for _ in range(4)]
                findings += run_sequential_path(session, profile_template, muts, logs)
            except Exception:
                pass
            break
    # timing probe if enough ids
    if len(id_pool) >= 2:
        a = id_pool[0]; b = id_pool[1]
        ua = profile_template.replace("{id}",str(a)); ub = profile_template.replace("{id}",str(b))
        t0 = time.time(); ra = safe_get(session, ua, headers={}); ta = time.time()-t0
        t1 = time.time(); rb = safe_get(session, ub, headers={}); tb = time.time()-t1
        logs.append(f" [timing] {ua} -> {ta:.3f}s ; {ub} -> {tb:.3f}s")
        findings.append({"scenario":"timing_probe","targets":[ua,ub],"times":[ta,tb],"response":{}})
        if abs(ta-tb) > 0.5:
            findings.append({"scenario":"timing_anomaly","details":f"time_diff={abs(ta-tb):.3f}s","response":{}})
    logs.append("[L3] Completed Level-3 orchestration")
    return findings
