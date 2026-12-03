#!/usr/bin/env python3
"""Fetch the 7 standard IP reputation / network diagnostics in one parallel pass."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import html
import ipaddress
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def fetch_url(
    url: str,
    timeout: int = 10,
    headers: dict[str, str] | None = None,
    user_agent: str = "Mozilla/5.0",
) -> dict[str, Any]:
    curl_bin = shutil.which("curl.exe") or shutil.which("curl")
    if curl_bin:
        cmd = [curl_bin, "-sS", "-L", "--max-time", str(timeout), "-A", user_agent, "-w", "\n__HTTP_CODE__:%{http_code}"]
        for k, v in (headers or {}).items():
            cmd.extend(["-H", f"{k}: {v}"])
        cmd.append(url)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout + 2)
            out = proc.stdout or ""
            code = None
            body = out
            marker = "\n__HTTP_CODE__:"
            if marker in out:
                body, code_str = out.rsplit(marker, 1)
                try:
                    code = int(code_str.strip())
                except ValueError:
                    code = None
            ok = proc.returncode == 0 and code is not None and 200 <= code < 400
            return {
                "ok": ok,
                "status": code,
                "url": url,
                "body": body,
                "error": None if ok else (proc.stderr.strip() or f"HTTP {code}"),
            }
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "status": None, "url": url, "error": str(exc), "body": ""}

    req_headers = {"User-Agent": user_agent}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {"ok": True, "status": resp.status, "url": resp.geturl(), "body": raw}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
        return {"ok": False, "status": exc.code, "url": url, "error": str(exc), "body": raw}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": None, "url": url, "error": str(exc), "body": ""}


def parse_json_safe(body: str) -> Any:
    try:
        return json.loads(body)
    except Exception:  # noqa: BLE001
        return None


def check_ptr(ip: str) -> dict[str, Any]:
    rev_name = ipaddress.ip_address(ip).reverse_pointer
    doh = fetch_url(f"https://dns.google/resolve?name={rev_name}&type=PTR", headers={"Accept": "application/json"})
    ptr_doh = []
    doh_status = None
    if doh["ok"]:
        data = parse_json_safe(doh["body"]) or {}
        doh_status = data.get("Status")
        for ans in data.get("Answer") or []:
            if ans.get("type") == 12 and ans.get("data"):
                ptr_doh.append(str(ans["data"]).rstrip("."))

    return {
        "reverse_pointer": rev_name,
        "google_doh_status": doh_status,
        "google_doh_ptr": ptr_doh,
    }


def extract_vcard_summary(entity: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"handle": entity.get("handle"), "roles": entity.get("roles")}
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if not isinstance(item, list) or len(item) < 4:
                continue
            key = item[0]
            if key == "fn":
                out["name"] = item[3]
            elif key == "adr" and isinstance(item[1], dict) and item[1].get("label"):
                out["address"] = str(item[1]["label"]).replace("\n", ", ")
            elif key == "email":
                out["email"] = item[3]
    nested = entity.get("entities") or []
    if nested:
        out["nested"] = [extract_vcard_summary(n) for n in nested]
    return out


def check_arin(ip: str) -> dict[str, Any]:
    res = fetch_url(f"https://rdap.arin.net/registry/ip/{ip}", headers={"Accept": "application/rdap+json, application/json"})
    data = parse_json_safe(res["body"])
    if not res["ok"] or not isinstance(data, dict):
        return {"ok": False, "status": res["status"], "error": res.get("error")}

    cidrs = [
        f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
        for c in (data.get("cidr0_cidrs") or [])
        if isinstance(c, dict)
    ]
    parent_handle = data.get("parentHandle")
    parent_summary = None
    if parent_handle:
        pres = fetch_url(
            f"https://whois.arin.net/rest/net/{parent_handle}.json",
            headers={"Accept": "application/json"},
        )
        pdata = parse_json_safe(pres["body"])
        if isinstance(pdata, dict) and isinstance(pdata.get("net"), dict):
            pnet = pdata["net"]
            nb = (pnet.get("netBlocks") or {}).get("netBlock")
            if isinstance(nb, dict):
                nb = [nb]
            parent_summary = {
                "handle": (pnet.get("handle") or {}).get("$"),
                "name": (pnet.get("name") or {}).get("$"),
                "startAddress": (pnet.get("startAddress") or {}).get("$"),
                "endAddress": (pnet.get("endAddress") or {}).get("$"),
                "orgRef": (pnet.get("orgRef") or {}).get("@name"),
                "orgHandle": (pnet.get("orgRef") or {}).get("@handle"),
                "netBlockDescriptions": [
                    f"{b.get('startAddress', {}).get('$')}/{b.get('cidrLength', {}).get('$')} ({b.get('description', {}).get('$')})"
                    for b in (nb or [])
                    if isinstance(b, dict)
                ],
            }

    events = {e.get("eventAction"): e.get("eventDate") for e in (data.get("events") or []) if isinstance(e, dict)}
    return {
        "ok": True,
        "rdap_url": res["url"],
        "handle": data.get("handle"),
        "name": data.get("name"),
        "type": data.get("type"),
        "startAddress": data.get("startAddress"),
        "endAddress": data.get("endAddress"),
        "cidrs": cidrs,
        "events": events,
        "parentHandle": parent_handle,
        "parentNet": parent_summary,
        "entities": [extract_vcard_summary(e) for e in (data.get("entities") or []) if isinstance(e, dict)],
    }


def check_ipinfo(ip: str) -> dict[str, Any]:
    basic = fetch_url(f"https://ipinfo.io/{ip}/json", headers={"Accept": "application/json"})
    widget = fetch_url(f"https://ipinfo.io/widget/demo/{ip}", headers={"Accept": "application/json"})
    return {
        "basic_ok": basic["ok"],
        "basic": parse_json_safe(basic["body"]) if basic["ok"] else basic.get("error"),
        "widget_ok": widget["ok"],
        "widget": (parse_json_safe(widget["body"]) or {}).get("data") if widget["ok"] else widget.get("error"),
    }


def check_ip_api(ip: str) -> dict[str, Any]:
    fields = "status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
    res = fetch_url(f"http://ip-api.com/json/{ip}?fields={fields}")
    return {"ok": res["ok"], "data": parse_json_safe(res["body"]) or res.get("error")}


def check_proxycheck(ip: str) -> dict[str, Any]:
    res = fetch_url(f"http://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1")
    data = parse_json_safe(res["body"])
    return {"ok": res["ok"], "data": data if data is not None else res.get("error")}


def check_scamalytics(ip: str) -> dict[str, Any]:
    res = fetch_url(f"https://scamalytics.com/ip/{ip}", user_agent=BROWSER_UA)
    if not res["ok"]:
        return {"ok": False, "status": res["status"], "error": res.get("error")}

    body = res["body"]
    plain = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", body, flags=re.I | re.S))).split())
    score_m = re.search(r"Fraud Score:\s*(\d+)", plain, re.I)
    risk_m = re.search(r'<div[^>]*class=["\'][^"\']*risk[^"\']*["\'][^>]*>\s*([^<]+?)\s*</div>', body, re.I)
    avg_note_m = re.search(r"(We have no visibility into the web traffic directly from .*?where we do have visibility\.)", plain, re.I)
    if not avg_note_m:
        avg_note_m = re.search(r"(We have no visibility into the web traffic directly from .*?\.\s)", plain, re.I)
    server_note_m = re.search(rf"({re.escape(ip)} is not a standard domestic connection.*?(?:\.\s|$))", plain, re.I)

    table: dict[str, str] = {}
    for th, td in re.findall(r"<tr>\s*<th[^>]*>(.*?)</th>\s*<td[^>]*>(.*?)</td>", body, re.I | re.S):
        k = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", th)).split())
        v = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", td)).split())
        if k:
            table[k] = v

    return {
        "ok": True,
        "url": res["url"],
        "fraud_score": int(score_m.group(1)) if score_m else None,
        "risk_label": html.unescape(risk_m.group(1).strip()) if risk_m else None,
        "isp_average_fallback_note": avg_note_m.group(1) if avg_note_m else None,
        "server_note": server_note_m.group(1) if server_note_m else None,
        "table": table,
    }


def check_ipqs_static(ip: str) -> dict[str, Any]:
    url = f"https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/{ip}"
    res = fetch_url(url, user_agent=BROWSER_UA)
    has_ip_report = res["ok"] and (f"Proxy Detection Test for {ip}" in res["body"] or f"{ip} Report" in res["body"])
    return {
        "url": url,
        "http_status": res["status"],
        "needs_browser": not has_ip_report,
        "note": (
            "Static HTML rendered IP report"
            if has_ip_report
            else "IPQS lookup page requires real browser / CDP rendering to inspect score, Proxy, VPN, TOR, and Recent Abuse."
        ),
    }


def check_shodan(ip: str) -> dict[str, Any]:
    res = fetch_url(f"https://internetdb.shodan.io/{ip}", headers={"Accept": "application/json"})
    return {
        "ok": res["ok"],
        "status": res["status"],
        "data": parse_json_safe(res["body"]) if res["body"] else res.get("error"),
    }


def check_greynoise(ip: str) -> dict[str, Any]:
    api = fetch_url(f"https://api.greynoise.io/v3/community/{ip}", headers={"Accept": "application/json"})
    return {
        "ok": api["ok"] or api["status"] == 404,
        "status": api["status"],
        "viz_url": f"https://viz.greynoise.io/ip/{ip}",
        "data": parse_json_safe(api["body"]) if api["body"] else api.get("error"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run single-pass 7-site IP reputation and network check.")
    parser.add_argument("ip", help="Target IPv4 or IPv6 address")
    args = parser.parse_args()

    try:
        ip_obj = ipaddress.ip_address(args.ip.strip())
    except ValueError:
        print(json.dumps({"error": f"Invalid IP address: {args.ip}"}, ensure_ascii=False, indent=2))
        return 1

    ip = str(ip_obj)
    tasks = {
        "1_arin": (check_arin, ip),
        "2_ptr": (check_ptr, ip),
        "3_ipinfo": (check_ipinfo, ip),
        "3_ip_api": (check_ip_api, ip),
        "3_proxycheck": (check_proxycheck, ip),
        "4_scamalytics": (check_scamalytics, ip),
        "5_ipqs": (check_ipqs_static, ip),
        "6_shodan": (check_shodan, ip),
        "7_greynoise": (check_greynoise, ip),
    }

    results: dict[str, Any] = {"ip": ip}
    with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
        future_map = {name: pool.submit(fn, arg) for name, (fn, arg) in tasks.items()}
        for name, fut in future_map.items():
            try:
                results[name] = fut.result()
            except Exception as exc:  # noqa: BLE001
                results[name] = {"ok": False, "error": str(exc)}

    print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
