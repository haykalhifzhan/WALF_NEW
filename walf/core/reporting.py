# walf/core/reporting.py
import os, json, time, csv
from walf.utils.helpers import ensure_reports_dir, gen_finding_id, redact_text, build_poc_curl
from walf.utils.logger import get_logger
import walf.config as _cfg

logger = get_logger()

def export_csv(findings, fname):
    keys=["id","title","scenario","severity","score","confidence","status","owner","estimated_fix_days","poc_curl","repro_steps","target"]
    try:
        with open(fname,"w",newline="",encoding="utf-8") as fh:
            w=csv.writer(fh)
            w.writerow(keys)
            for f in findings:
                row=[
                    f.get("id",""),
                    f.get("title",""),
                    f.get("scenario",""),
                    f.get("severity",""),
                    f.get("score",""),
                    f.get("confidence",""),
                    f.get("status",""),
                    f.get("owner",""),
                    f.get("estimated_fix_days",""),
                    f.get("poc_curl",""),
                    " | ".join(f.get("repro_steps",[])),
                    f.get("target","")
                ]
                w.writerow(row)
        logger.info(f"[+] CSV exported -> {fname}")
    except Exception as e:
        logger.error(f"[-] CSV export failed: {e}")

def render_html_report(final_data, filename):
    ensure_reports_dir()
    now = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    scan_id = final_data.get("scan_id","")
    findings = final_data.get("findings", []) or []
    html = f"""<!doctype html><html><head><meta charset="utf-8"><title>WALF Report {scan_id}</title></head><body>
    <h1>WALF Report</h1>
    <div>Target: {final_data.get('url')}</div>
    <div>Generated: {now}</div>
    <h2>Findings ({len(findings)})</h2>
    <ul>"""
    for f in findings:
        html += f"<li><strong>{f.get('id')}</strong> - {f.get('title')} - {f.get('severity')} - PoC: <pre>{f.get('poc_curl')}</pre></li>"
    html += "</ul></body></html>"
    try:
        with open(filename, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info(f"Laporan HTML berhasil disimpan -> {filename}")
    except Exception as e:
        logger.error(f"Gagal menyimpan laporan HTML: {e}")

def finalize_and_export(output, report_base_name, scan_id):
    ensure_reports_dir()
    raw_findings = output.get("findings", []) or []
    seen=set(); deduped=[]
    for f in raw_findings:
        key=(f.get("scenario"), f.get("target"), str(f.get("value")), f.get("action"), f.get("field"))
        if key in seen: continue
        seen.add(key); deduped.append(f)
    enriched=[]; seq=1
    for f in deduped:
        ff = dict(f)
        ff.setdefault("timestamp", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        ff.setdefault("id", gen_finding_id(seq, scan_id)); seq+=1
        ff.setdefault("severity","Unknown"); ff.setdefault("score", 0); ff.setdefault("confidence","Medium"); ff.setdefault("status","Open")
        ff.setdefault("owner",None); ff.setdefault("estimated_fix_days",1)
        ff["poc_curl"] = ff.get("poc_curl") or build_poc_curl(ff)
        ff["repro_steps"] = ff.get("repro_steps", ["See PoC curl above (replace session cookie)"])
        if "response" in ff:
            ff["response"]["sample_redacted"] = redact_text(ff["response"].get("sample",""))
            ff["detection_sample"] = ff["response"].get("sample","")
        if not ff.get("title"):
            ff["title"] = str(ff.get("scenario") or "Finding")
        enriched.append(ff)
    final = {
        "scan_id": scan_id,
        "url": output.get("url"),
        "login_detected_paths": output.get("login_detected_paths"),
        "auth_type_candidates": output.get("auth_type_candidates"),
        "login_path_used": output.get("login_path_used"),
        "auth_type_used": output.get("auth_type_used"),
        "login_success": output.get("login_success"),
        "found_urls_count": len(output.get("found_urls", [])),
        "found_forms_count": len(output.get("found_forms", [])),
        "found_ids": output.get("found_ids"),
        "findings": enriched,
        "errors": output.get("errors"),
        "recommendations": output.get("recommendations"),
        "logs": output.get("logs"),
        "meta": output.get("meta", {})
    }
    safe_base = f"{scan_id}_{report_base_name}"
    html_file = os.path.join(getattr(_cfg,'REPORT_DIR','reports'), f"{safe_base}.html")
    json_file = os.path.join(getattr(_cfg,'REPORT_DIR','reports'), f"{safe_base}.json")
    csv_file = os.path.join(getattr(_cfg,'REPORT_DIR','reports'), f"{safe_base}.csv")
    try:
        with open(json_file, "w", encoding="utf-8") as fh:
            json.dump(final, fh, indent=2, ensure_ascii=False)
        logger.info(f"[+] Hasil JSON berhasil disimpan -> {json_file}")
    except Exception as e:
        logger.error(f"[-] Gagal menyimpan JSON: {e}")
    try:
        export_csv(final["findings"], csv_file)
    except Exception as e:
        logger.error(f"[-] Gagal menyimpan CSV: {e}")
    try:
        render_html_report(final, html_file)
    except Exception as e:
        logger.error(f"[-] Gagal render HTML: {e}")
    return final, html_file, json_file, csv_file
