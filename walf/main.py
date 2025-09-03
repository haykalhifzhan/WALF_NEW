#!/usr/bin/env python3
# Entry CLI script for WALF (interactive)
import time, uuid, json, getpass, sys
from urllib.parse import urlparse, urljoin, parse_qs

from walf.core.crawler import crawl_bfs, detect_ids_in_url, detect_ids_in_form
from walf.core.login import detect_login_candidates, inspect_form_html, dump_login_debug, login_success_heuristic
from walf.core.scenarios import run_sequential_path, run_sequential_query, run_hidden_field_tests, run_role_response_comparison, run_vertical_privilege, run_horizontal_privilege
from walf.core.orchestrator import run_level3_advanced_tests
from walf.core.reporting import finalize_and_export
from walf.utils.helpers import ensure_reports_dir, gen_uuids, gen_numeric, similarity, safe_get, safe_post, gen_scan_id
from walf.utils.logger import get_logger
from walf.config import TIMEOUT, THROTTLE, CRAWL_DEPTH, ID_NUM_RANGE_DEFAULT, UUID_SAMPLE_COUNT, HEADERS

logger = get_logger()
SCAN_ID = gen_scan_id()

def print_banner():
    print("""\
╔══════════════════════════════════════════════════════════╗
║ WALF - Web Access Logic Framework                        ║
║ Advanced IDOR & Privilege Escalation Testing Tool        ║
╚══════════════════════════════════════════════════════════╝
""")
    print(f"[+] Scan ID: {SCAN_ID}")
    print("[+] Mode: Full Flow (Login → Crawl → Access Logic Scenarios)")
    print("----------------------------------------------------------------\n")

def validate_target_url(url):
    if not url:
        raise ValueError("URL cannot be empty")
    if not url.startswith(('http://', 'https://')):
        raise ValueError("URL must start with http:// or https://")
    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid URL format")
    return url

def main():
    try:
        print_banner()
        target = input("⚡ Target URL (contoh: http://127.0.0.1:5002): ").strip()
        try:
            target = validate_target_url(target)
        except Exception as ve:
            print(f"Input URL tidak valid: {ve}")
            return

        report_base_name = input("Masukkan nama dasar untuk file laporan (contoh: report_website): ").strip()
        if not report_base_name:
            try:
                domain_name = urlparse(target).netloc.replace('.', '_').replace(':', '_')
                report_base_name = f"{domain_name}"
            except:
                report_base_name = "idor_report"
            print(f"Nama dasar tidak diisi, menggunakan default: '{report_base_name}'")

        ensure_reports_dir()

        import requests
        session = requests.Session(); session.headers.update(HEADERS)
        output = {"url": target, "login_detected_paths": [], "auth_type_candidates": [], "login_path_used": None, "auth_type_used": None, "login_success": False, "found_urls": [], "found_forms": [], "found_ids": [], "findings": [], "errors": [], "recommendations": [], "logs": [], "meta": {"timeout": TIMEOUT, "throttle": THROTTLE, "crawl_depth": CRAWL_DEPTH}}

        # 1) Detect login
        try:
            candidates = detect_login_candidates(target, session, output["logs"])
            output["login_detected_paths"] = [c[0] for c in candidates]
            for url, html_src in candidates:
                info = inspect_form_html(html_src)
                for a in info["auth_candidates"]:
                    if a not in output["auth_type_candidates"]:
                        output["auth_type_candidates"].append(a)
                output["logs"].append({"ts": time.time(), "level": "debug", "msg": f"[detect] inspected {url} -> auth candidates {info['auth_candidates']}; csrf_keys={list(info['csrf'].keys())}"})
        except Exception as e:
            output["errors"].append(f"Error detecting login: {e}")
            output["logs"].append({"ts": time.time(), "level": "error", "msg": str(e)})

        # 2) choose auth mode
        chosen_mode=None
        if output["auth_type_candidates"]:
            print("\nDetected authentication candidate types:", output["auth_type_candidates"])
            if "email" in output["auth_type_candidates"] and "username" in output["auth_type_candidates"]:
                print("Pilih mode login: 1. Email 2. Username 3. Coba keduanya")
                ch = input("Masukkan pilihan (1/2/3): ").strip()
                if ch=="1": chosen_mode="email"
                elif ch=="2": chosen_mode="username"
                else: chosen_mode="both"
            elif "email" in output["auth_type_candidates"]:
                chosen_mode="email"; print("Pilih mode login otomatis: email")
            elif "username" in output["auth_type_candidates"]:
                chosen_mode="username"; print("Pilih mode login otomatis: username")
            else:
                chosen_mode="both"
        else:
            print("\nTidak terdeteksi auth type otomatis. Kamu bisa mencoba login manual atau lanjut tanpa login.")
            choice = input("Coba login manual? (y/n): ").strip().lower()
            if choice=="y":
                chosen_mode = input("Pilih mode manual (email/username): ").strip().lower()
            else:
                chosen_mode = None

        # 3) ask credentials
        cred_provided=False; cred_mode_used=None
        if chosen_mode in ("email","username","both"):
            modes = [chosen_mode] if chosen_mode in ("email","username") else ["email","username"]
            for m in modes:
                ans = input(f"\nMasukkan credential untuk metode '{m}'? (y/n): ").strip().lower()
                if ans != "y":
                    output["logs"].append({"ts": time.time(), "level":"info", "msg": f"user skipped credentials for {m}"})
                    continue
                if m=="email":
                    user = input(" Email: ").strip()
                else:
                    user = input(" Username: ").strip()
                pwd = getpass.getpass(" Password (input hidden): ").strip()
                login_url = output["login_detected_paths"][0] if output["login_detected_paths"] else urljoin(target, "/login")
                output["logs"].append({"ts": time.time(), "level":"info", "msg": f"[login] attempting {m} -> {login_url} (credentials not saved to disk)"})

                page = safe_get(session, login_url, headers=HEADERS)
                time.sleep(getattr(__import__('time'), 'sleep')(0.1) or 0)
                form_info = {}
                if not isinstance(page, Exception):
                    form_info = inspect_form_html(getattr(page,"text","") or "")

                payload = {}
                for k,v in form_info.get("csrf",{}).items(): payload[k]=v

                if m=="email":
                    uname_field = None
                    for inp in form_info.get("inputs",[]):
                        if "email" in inp["name"].lower(): uname_field=inp["name"]; break
                    if not uname_field: uname_field="email"
                    payload[uname_field]=user
                else:
                    uname_field=None
                    for inp in form_info.get("inputs",[]):
                        if "user" in inp["name"].lower() or "username" in inp["name"].lower(): uname_field=inp["name"]; break
                    if not uname_field: uname_field="username"
                    payload[uname_field]=user

                pwd_field=None
                for inp in form_info.get("inputs",[]):
                    if inp["type"]=="password":
                        pwd_field=inp["name"]; break
                if not pwd_field: pwd_field="password"
                payload[pwd_field]=pwd

                action_post = login_url
                try:
                    from bs4 import BeautifulSoup
                    soup = BeautifulSoup(getattr(page,"text","") or "", "html.parser")
                    for fobj in soup.find_all("form"):
                        if fobj.find("input", {"type":"password"}):
                            action = fobj.get("action") or ""
                            action_post = urljoin(login_url, action)
                            break
                except Exception:
                    pass

                cookies_before = session.cookies.get_dict().copy()
                headers_post = {**session.headers}
                try:
                    headers_post.update({
                        "Referer": login_url,
                        "Origin": f"{urlparse(login_url).scheme}://{urlparse(login_url).netloc}"
                    })
                except Exception:
                    pass

                resp = safe_post(session, action_post, data=payload, headers=headers_post)
                dump_login_debug(resp, session, output["logs"])

                cookies_after = session.cookies.get_dict().copy()
                new_cookie_keys = set(cookies_after.keys()) - set(cookies_before.keys())

                heuristic_ok = login_success_heuristic(resp)

                verified = False
                evidence = {}

                if new_cookie_keys:
                    verified = True
                    evidence = {"reason":"cookies_set", "new_cookies": list(new_cookie_keys)}
                else:
                    if heuristic_ok and getattr(resp, "history", None):
                        verified = True
                        evidence = {"reason":"redirect_in_history", "history":[getattr(r,'status_code',None) for r in getattr(resp,'history',[])]}
                    else:
                        verified = False
                        evidence = {}
                        try:
                            rchk = safe_get(session, target, headers=HEADERS)
                            txt = getattr(rchk,"text","") or ""
                            if any(x in txt.lower() for x in ("logout","dashboard","my account","profile")):
                                verified = True
                                evidence={"reason":"root_indicator"}
                        except Exception:
                            pass

                output["findings"].append({"action":"login_attempt","method":m,"url":action_post,"success":bool(verified),"response":{"status": getattr(resp,"status_code",None)}})
                output["logs"].append({"ts": time.time(), "level":"info", "msg": f"[login] POST {action_post} -> status {getattr(resp,'status_code',None)} ; heuristic_ok={heuristic_ok} ; verified={verified} ; evidence={evidence}"})

                if verified:
                    print(f"[+] Login berhasil sebagai {user} (verified)")
                    output["login_success"]=True
                    output["login_path_used"]=action_post
                    output["auth_type_used"]=m
                    cred_provided=True; cred_mode_used=m
                    break
                else:
                    print(f"[-] Login gagal / tidak terverifikasi untuk mode {m} (cek logs).")


        else:
            output["logs"].append({"ts": time.time(), "level":"info", "msg": "No credentials provided / chosen. Proceeding as guest."})

        # 4) Crawl
        print("\n[+] Crawling halaman untuk menemukan link/form...")
        crawl_res = crawl_bfs(session, target, depth=CRAWL_DEPTH, logs=output["logs"])
        urls = crawl_res["urls"]; forms = crawl_res["forms"]
        output["found_urls"]=urls; output["found_forms"]=forms
        for u in urls:
            print(" ", u)
        print(" (forms:", len(forms), "found)")
        time.sleep(0.5)

        # 5) Detect ids
        id_candidates=[]
        for u in urls: id_candidates.extend(detect_ids_in_url(u))
        for f in forms: id_candidates.extend(detect_ids_in_form(f))
        uniq=[]; seen=set()
        for it in id_candidates:
            key=(it.get("location"), it.get("url") or it.get("action"), it.get("param"), it.get("sample"))
            if key not in seen:
                seen.add(key); uniq.append(it)
        output["found_ids"]=uniq

        if uniq:
            print("\n[+] Terdeteksi identifier:")
            for it in uniq:
                loc = it.get("location")
                url_or_action = it.get("url") or it.get("action") or "-"
                param = it.get("param")
                sample = it.get("sample")
                typ = it.get("type")
                print(" ", f"{loc} {url_or_action} -> {param} = {sample} ({typ})")
        else:
            print("\n[+] Tidak menemukan identifier otomatis. Kamu bisa input manual ID range untuk testing.")
        numeric_start, numeric_end = ID_NUM_RANGE_DEFAULT
        if any(i.get("type")=="numeric" for i in uniq):
            ans = input("\nGunakan auto-generate numeric ID range default 1-5? (y/n): ").strip().lower()
            if ans=="n":
                try:
                    s = int(input(" mulai (angka): ").strip()); e = int(input(" akhir (angka): ").strip())
                    numeric_start, numeric_end = s,e
                except Exception:
                    print(" input invalid, pakai default 1-5")
        else:
            ans = input("\nTidak ada numeric ID terdeteksi. Mau pakai numeric 1-5 untuk uji? (y/n): ").strip().lower()
            if ans=="y": numeric_start, numeric_end = ID_NUM_RANGE_DEFAULT
        numeric_ids = [str(i) for i in range(numeric_start, numeric_end+1)]
        uuid_samples = [str(uuid.uuid4()) for _ in range(UUID_SAMPLE_COUNT)]
        id_test_pool = numeric_ids + uuid_samples

        # 6) Run scenarios (level3)
        print("\n[+] Mulai IDOR testing...")
        profile_template = None
        for u in urls:
            segs = urlparse(u).path.strip("/").split("/")
            new=[]; found_num=False
            for s in segs:
                if __import__("re").match(r"^\d+$", s):
                    new.append("{id}"); found_num=True
                else:
                    new.append(s)
            if found_num:
                profile_template = urljoin(target, "/".join(new)); break
        if not profile_template:
            profile_template = urljoin(target, "/profile/{id}")

        scen1 = run_sequential_path(session, profile_template, numeric_ids, output["logs"])
        output["findings"].extend(scen1)

        query_candidate=None; qparam=None
        for u in urls:
            parsed=urlparse(u); qs=parse_qs(parsed.query)
            for k,v in qs.items():
                if v and (len(v[0])>0):
                    query_candidate=u; qparam=k; break
            if query_candidate: break
        scen2=[]
        if query_candidate:
            scen2 = run_sequential_query(session, query_candidate, qparam, numeric_ids, output["logs"])
            output["findings"].extend(scen2)
        else:
            output["logs"].append({"ts": time.time(), "level":"debug", "msg": "No query param candidate for sequential query tests."})

        scen3=[]
        for f in forms:
            scen3.extend(run_hidden_field_tests(session, f, id_test_pool, output["logs"]))
        output["findings"].extend(scen3)

        compare_ids = numeric_ids[:2] if len(numeric_ids)>=2 else numeric_ids
        scen4 = run_role_response_comparison(session, profile_template, compare_ids, output["logs"])
        output["findings"].extend(scen4)

        scen5 = run_vertical_privilege(session, target, output["logs"])
        output["findings"].extend(scen5)

        scen6 = run_horizontal_privilege(session, target, profile_template, numeric_ids, output["logs"])
        output["findings"].extend(scen6)

        # orchestrator
        try:
            scen_l3 = run_level3_advanced_tests(session, target, output["found_ids"], output["logs"])
            output["findings"].extend(scen_l3)
        except Exception as e:
            output["logs"].append({"ts": time.time(), "level":"error", "msg": f"[l3] orchestrator error: {e}"})

        for f in output["findings"]:
            if 'response' not in f or f.get("response") is None:
                f['response'] = {"status": None, "len": None, "sample": "", "headers": {}, "error": None}

        print()
        print("[+] Summary of key scenario outputs (console):")
        print(f" - Sequential Path tests: {len(scen1)} requests")
        print(f" - Sequential Query tests: {len(scen2)} requests")
        print(f" - Hidden-field tests: {len(scen3)} requests")
        print(f" - Role comparison tests: {len(scen4)}")
        print(f" - Vertical/admin probes: {len(scen5)}")
        print(f" - Horizontal probes: {len(scen6)}")

        output["recommendations"].append("Review findings manually; heuristics can produce false positives.")
        if output["found_ids"]:
            output["recommendations"].append("Lakukan targeted IDOR tests pada identifier yang terdeteksi.")
        else:
            output["recommendations"].append("Jika tidak ada identifier, coba tingkatkan crawl depth atau gunakan Playwright untuk discover API/XHR.")

        final, html_file, json_file, csv_file = finalize_and_export(output, report_base_name, SCAN_ID)

        print("\n✔ Testing complete!")
        print(f"📄 Reports saved:\n - HTML: {html_file}\n - JSON: {json_file}\n - CSV: {csv_file}")
        print("\nSelesai. Ingat: jangan menyimpan kredensial di file; tool ini tidak menyimpan kredensial ke output.")
    except KeyboardInterrupt:
        print("\nInterrupted by user. Exiting.")
    except Exception as e:
        logger.exception(f"Fatal error in main: {e}")
        print(f"[-] Fatal error: {e}")

if __name__ == "__main__":
    main()
