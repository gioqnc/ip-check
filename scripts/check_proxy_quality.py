#!/usr/bin/env python3
"""Run IP.Check.Place (xykt/IPQuality) reputation, AI/media unlock, and DNSBL checks via proxy."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any
from urllib.parse import urlparse, urlunparse

DEFAULT_PROXY = "socks5h://127.0.0.1:7900"
CURL_BIN = shutil.which("curl.exe") or shutil.which("curl") or "curl"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
RAW_GITHUB_CANDIDATES = [
    "https://github.com/xykt/IPQuality/raw/",
    "https://testingcf.jsdelivr.net/gh/xykt/IPQuality@",
]


def normalize_proxy(proxy: str) -> str:
    """Upgrade plain socks5:// to socks5h:// so curl resolves DNS through the proxy."""
    if proxy.startswith("socks5://"):
        return "socks5h://" + proxy[len("socks5://") :]
    return proxy


def redact_proxy(proxy: str) -> str:
    """Mask embedded proxy credentials before serializing or printing."""
    try:
        parsed = urlparse(proxy)
        if parsed.username or parsed.password:
            host_port = parsed.hostname or ""
            if parsed.port:
                host_port = f"{host_port}:{parsed.port}"
            return urlunparse(parsed._replace(netloc=f"***:***@{host_port}"))
    except Exception:  # noqa: BLE001
        pass
    return proxy


def curl_req(
    url: str,
    *,
    proxy: str | None = None,
    method: str = "GET",
    headers: list[str] | None = None,
    data: str | None = None,
    timeout: int = 15,
    include_meta: bool = False,
    cookies: str | None = None,
) -> tuple[int, str, str, str]:
    """Execute curl and return (returncode, status_code, effective_url, body)."""
    cmd = [CURL_BIN, "-4", "-sL", "--max-time", str(timeout)]
    if proxy:
        cmd.extend(["-x", proxy])
    if method != "GET":
        cmd.extend(["-X", method])
    for h in headers or []:
        cmd.extend(["-H", h])
    if cookies:
        cmd.extend(["-b", cookies])
    if data is not None:
        cmd.extend(["--data-raw", data])
    if include_meta:
        cmd.extend(["-w", "\n__CURL_META__:%{http_code}|%{url_effective}"])
    cmd.append(url)

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = proc.stdout or ""
    status_code = ""
    effective_url = url
    if include_meta and "\n__CURL_META__:" in out:
        body, meta = out.rsplit("\n__CURL_META__:", 1)
        parts = meta.strip().split("|", 1)
        status_code = parts[0] if parts else ""
        effective_url = parts[1] if len(parts) > 1 else url
    else:
        body = out
    return proc.returncode, status_code, effective_url, body


def fetch_json(
    url: str,
    *,
    proxy: str,
    headers: list[str] | None = None,
    data: str | None = None,
    method: str = "GET",
) -> dict[str, Any]:
    """Fetch a JSON endpoint through the proxy."""
    rc, status, eff_url, body = curl_req(
        url, proxy=proxy, method=method, headers=headers, data=data, include_meta=True
    )
    parsed: Any = None
    if body:
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            parsed = None
    return {
        "rc": rc,
        "status": status,
        "url": eff_url,
        "json": parsed,
        "raw_preview": None if parsed is not None else body[:400],
    }


def detect_exit_ip(proxy: str) -> tuple[str, dict[str, str]]:
    """Detect current proxy exit IPv4 from multiple IP endpoints."""
    endpoints = [
        "https://ipinfo.io/ip",
        "https://myip.check.place",
        "https://api64.ipify.org",
        "https://ip.sb",
        "https://icanhazip.com",
    ]
    seen: dict[str, str] = {}
    ipv4_re = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
    chosen = ""
    for ep in endpoints:
        rc, status, _, body = curl_req(ep, proxy=proxy, include_meta=True, timeout=10)
        val = body.strip()
        seen[ep] = val if rc == 0 else f"ERR(rc={rc},http={status})"
        if not chosen and ipv4_re.match(val):
            chosen = val
    return chosen, seen


def pick_rawgithub(proxy: str) -> str:
    """Resolve reachable xykt/IPQuality raw base URL."""
    for base in RAW_GITHUB_CANDIDATES:
        rc, status, _, body = curl_req(f"{base}main/ref/dnsbl.list", proxy=proxy, include_meta=True, timeout=12)
        if rc == 0 and status.startswith("2") and len(body.splitlines()) > 10:
            return base
    return RAW_GITHUB_CANDIDATES[0]


def query_databases(ip: str, proxy: str) -> dict[str, Any]:
    """Query the 10 IP.Check.Place reputation and geolocation databases."""
    results: dict[str, Any] = {
        "maxmind_cn": fetch_json(f"https://ipinfo.check.place/{ip}?lang=cn", proxy=proxy),
        "maxmind_en": fetch_json(f"https://ipinfo.check.place/{ip}?lang=en", proxy=proxy),
        "ipinfo_demo": fetch_json(f"https://ipinfo.io/widget/demo/{ip}", proxy=proxy),
        "scamalytics": fetch_json(f"https://ipinfo.check.place/{ip}?db=scamalytics", proxy=proxy),
    }

    _, _, _, ipreg_html = curl_req("https://ipregistry.co", proxy=proxy, timeout=12)
    key_match = re.search(r'apiKey="([a-zA-Z0-9]+)"', ipreg_html)
    ipreg_key = key_match.group(1) if key_match else "sb69ksjcajfs4c"
    results["ipregistry"] = fetch_json(
        f"https://api.ipregistry.co/{ip}?hostname=true&key={ipreg_key}",
        proxy=proxy,
        headers=["origin: https://ipregistry.co", "referer: https://ipregistry.co/"],
    )

    results["ipapi"] = fetch_json(f"https://ipinfo.check.place/{ip}?db=ipapi", proxy=proxy)
    results["abuseipdb"] = fetch_json(f"https://ipinfo.check.place/{ip}?db=abuseipdb", proxy=proxy)
    results["ip2location"] = fetch_json(f"https://ipinfo.check.place/{ip}?db=ip2location", proxy=proxy)

    _, _, _, dbip_html = curl_req("https://db-ip.com/api/core/", proxy=proxy, timeout=12)
    dbip_match = re.search(r'data-api-key="([^"]+)"', dbip_html)
    dbip_key = dbip_match.group(1) if dbip_match else ""
    if dbip_key:
        results["dbip"] = fetch_json(
            f"https://api.db-ip.com/v2/{dbip_key}/self?convertCurrencies",
            proxy=proxy,
            method="POST",
            headers=[
                "content-type: text/plain;charset=UTF-8",
                "origin: https://db-ip.com",
                "referer: https://db-ip.com/",
            ],
            data='[["11.49","EUR"],["139.90","EUR"],["699.90","EUR"]]',
        )
    else:
        results["dbip"] = {"error": "failed to extract data-api-key", "html_preview": dbip_html[:250]}

    results["ipdata"] = fetch_json(f"https://ipinfo.check.place/{ip}?db=ipdata", proxy=proxy)
    results["ipqs"] = fetch_json(f"https://ipinfo.check.place/{ip}?db=ipqualityscore", proxy=proxy)
    return results


def test_media_and_ai(cookies_lines: list[str], proxy: str) -> dict[str, Any]:
    """Run TikTok, Disney+, Netflix, YouTube, Prime Video, Reddit, ChatGPT, and Claude trace tests."""
    media: dict[str, Any] = {}

    _, tt_status, _, tt_body = curl_req(
        "https://www.tiktok.com/",
        proxy=proxy,
        headers=[f"User-Agent: {UA}", "Accept-Language: en-US,en;q=0.9"],
        include_meta=True,
    )
    if "Please wait..." in tt_body or '"region":' not in tt_body:
        _, tt_status2, _, tt_body2 = curl_req(
            "https://www.tiktok.com/explore",
            proxy=proxy,
            headers=[f"User-Agent: {UA}", "Accept-Language: en-US,en;q=0.9"],
            include_meta=True,
        )
        tt_reg = re.search(r'"region":"([A-Z]{2})"', tt_body2)
        media["tiktok"] = {"status": tt_status2, "endpoint": "/explore", "region": tt_reg.group(1) if tt_reg else None}
    else:
        tt_reg = re.search(r'"region":"([A-Z]{2})"', tt_body)
        media["tiktok"] = {"status": tt_status, "endpoint": "/", "region": tt_reg.group(1) if tt_reg else None}

    disney_auth = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
    _, d1_status, _, d1_body = curl_req(
        "https://disney.api.edge.bamgrid.com/devices",
        proxy=proxy,
        method="POST",
        headers=[f"Authorization: Bearer {disney_auth}", "Content-Type: application/json", f"User-Agent: {UA}"],
        data='{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}',
        include_meta=True,
    )
    assertion = ""
    try:
        assertion = json.loads(d1_body).get("assertion", "")
    except json.JSONDecodeError:
        assertion = ""

    d_info: dict[str, Any] = {"devices_status": d1_status, "has_assertion": bool(assertion)}
    if assertion and len(cookies_lines) >= 8:
        line1 = cookies_lines[0].replace("DISNEYASSERTION", assertion)
        _, d2_status, _, d2_body = curl_req(
            "https://disney.api.edge.bamgrid.com/token",
            proxy=proxy,
            method="POST",
            headers=[f"Authorization: Bearer {disney_auth}", "Content-Type: application/json", f"User-Agent: {UA}"],
            data=line1,
            include_meta=True,
        )
        d_info["token_status"] = d2_status
        d_info["forbidden_location"] = "forbidden-location" in d2_body
        refresh_token = ""
        try:
            refresh_token = json.loads(d2_body).get("refresh_token", "")
        except json.JSONDecodeError:
            refresh_token = ""
        if refresh_token:
            line8 = cookies_lines[7].replace("ILOVEDISNEY", refresh_token)
            _, d3_status, _, d3_body = curl_req(
                "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
                proxy=proxy,
                method="POST",
                headers=[f"Authorization: {disney_auth}", "Content-Type: application/json", f"User-Agent: {UA}"],
                data=line8,
                include_meta=True,
            )
            d_info["graphql_status"] = d3_status
            try:
                sess = json.loads(d3_body).get("extensions", {}).get("sdk", {}).get("session", {})
                d_info["countryCode"] = sess.get("location", {}).get("countryCode")
                d_info["inSupportedLocation"] = sess.get("inSupportedLocation")
            except json.JSONDecodeError:
                d_info["graphql_raw"] = d3_body[:200]
    media["disney_plus"] = d_info

    nf_titles = {}
    for tid in ("81280792", "70143836"):
        _, s_nf, u_nf, b_nf = curl_req(
            f"https://www.netflix.com/title/{tid}",
            proxy=proxy,
            headers=[f"User-Agent: {UA}", "Accept-Language: en-US,en;q=0.9"],
            include_meta=True,
        )
        m_cc = re.search(r'"id":"([A-Z]{2})"[^}]*"countryName":', b_nf)
        nf_titles[tid] = {
            "status": s_nf,
            "url": u_nf,
            "oh_no": "Oh no!" in b_nf,
            "country": m_cc.group(1) if m_cc else None,
        }
    media["netflix"] = nf_titles

    yt_cookies = (
        "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1; "
        "VISITOR_INFO1_LIVE=4VwPMkB7W5A; PREF=tz=Asia.Shanghai; "
        "_gcl_au=1.1.1809531354.1646633279"
    )
    _, yt_status, yt_url, yt_body = curl_req(
        "https://www.youtube.com/premium",
        proxy=proxy,
        headers=[f"User-Agent: {UA}", "Accept-Language: en"],
        cookies=yt_cookies,
        include_meta=True,
    )
    yt_reg = re.search(r'"contentRegion":"([A-Z]{2})"', yt_body)
    media["youtube"] = {
        "status": yt_status,
        "url": yt_url,
        "not_available": "Premium is not available in your country" in yt_body,
        "ad_free": "ad-free" in yt_body,
        "contentRegion": yt_reg.group(1) if yt_reg else None,
    }

    _, pv_status, pv_url, pv_body = curl_req(
        "https://www.primevideo.com",
        proxy=proxy,
        headers=[f"User-Agent: {UA}", "Accept-Language: en-US,en;q=0.9"],
        include_meta=True,
    )
    pv_reg = re.search(r'"currentTerritory":\s*"([A-Z]{2})"', pv_body)
    media["prime_video"] = {"status": pv_status, "url": pv_url, "territory": pv_reg.group(1) if pv_reg else None}

    _, rd_status, rd_url, rd_body = curl_req(
        "https://www.reddit.com/svc/shreddit/reddit-chat",
        proxy=proxy,
        headers=[
            f"User-Agent: {UA}",
            "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language: en-US,en;q=0.9",
        ],
        include_meta=True,
    )
    rd_cc = re.search(r'country="([A-Z]{2})"', rd_body)
    media["reddit"] = {
        "status": rd_status,
        "url": rd_url,
        "country": rd_cc.group(1) if rd_cc else None,
        "blocked": rd_status == "403",
    }

    _, oai1_status, _, oai1_body = curl_req(
        "https://api.openai.com/compliance/cookie_requirements",
        proxy=proxy,
        headers=["Authorization: Bearer null", "Origin: https://platform.openai.com", f"User-Agent: {UA}"],
        include_meta=True,
    )
    _, fav_status, _, _ = curl_req(
        "https://chatgpt.com/favicon.ico", proxy=proxy, headers=[f"User-Agent: {UA}"], include_meta=True
    )
    _, oai2_status, _, oai2_body = curl_req(
        "https://ios.chat.openai.com/", proxy=proxy, headers=[f"User-Agent: {UA}"], include_meta=True
    )
    _, trace_status, _, trace_body = curl_req("https://chat.openai.com/cdn-cgi/trace", proxy=proxy, include_meta=True)
    trace_loc = re.search(r"^loc=([A-Z]{2})$", trace_body, re.MULTILINE)
    media["chatgpt"] = {
        "cookie_req_status": oai1_status,
        "unsupported_country": "unsupported_country" in oai1_body,
        "favicon_status": fav_status,
        "ios_status": oai2_status,
        "ios_vpn": "VPN" in oai2_body,
        "ios_dc_flagged": '"type":"dc"' in oai2_body or '"type": "dc"' in oai2_body,
        "ios_preview": oai2_body[:250],
        "trace_status": trace_status,
        "trace_loc": trace_loc.group(1) if trace_loc else None,
    }

    _, cl_status, _, cl_trace = curl_req("https://claude.ai/cdn-cgi/trace", proxy=proxy, include_meta=True)
    cl_kv = dict(line.split("=", 1) for line in cl_trace.splitlines() if "=" in line)
    media["claude_trace"] = {
        "status": cl_status,
        "ip": cl_kv.get("ip"),
        "loc": cl_kv.get("loc"),
        "colo": cl_kv.get("colo"),
    }
    return media


def check_one_dnsbl(rev_ip: str, domain: str) -> dict[str, Any]:
    """Query one DNSBL domain via direct Google DoH."""
    qname = f"{rev_ip}.{domain}"
    rc, status, _, body = curl_req(f"https://dns.google/resolve?name={qname}&type=A", include_meta=True, timeout=8)
    if rc != 0 or status != "200":
        return {"bl": domain, "state": "error", "http": status}
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return {"bl": domain, "state": "error", "http": status}

    rcode = payload.get("Status")
    answers = [a.get("data", "") for a in payload.get("Answer", []) if a.get("type") == 1]
    if rcode == 3 or not answers:
        return {"bl": domain, "state": "clean"}
    if any(ip.startswith("127.255.255.") for ip in answers):
        return {"bl": domain, "state": "clean", "note": answers}
    if "127.0.0.2" in answers:
        return {"bl": domain, "state": "blacklisted", "answers": answers}
    return {"bl": domain, "state": "marked", "answers": answers}


def run_dnsbl(ip: str, rawgithub: str, proxy: str) -> dict[str, Any]:
    """Check exit IP against IPQuality's DNSBL list via DoH."""
    rc, status, _, body = curl_req(f"{rawgithub}main/ref/dnsbl.list", proxy=proxy, include_meta=True, timeout=15)
    if rc != 0 or not status.startswith("2"):
        return {"error": f"Failed to fetch dnsbl.list (rc={rc}, status={status})"}

    domains = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        dom = line.split()[0].strip()
        if "." in dom:
            domains.append(dom)

    rev_ip = ".".join(reversed(ip.split(".")))
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=24) as pool:
        for fut in as_completed(pool.submit(check_one_dnsbl, rev_ip, d) for d in domains):
            results.append(fut.result())

    counts = {"clean": 0, "blacklisted": 0, "marked": 0, "error": 0}
    blacklisted: list[dict[str, Any]] = []
    marked: list[dict[str, Any]] = []
    for item in results:
        st = item["state"]
        counts[st] = counts.get(st, 0) + 1
        if st == "blacklisted":
            blacklisted.append(item)
        elif st == "marked":
            marked.append(item)

    return {
        "total": len(domains),
        "counts": counts,
        "blacklisted": blacklisted,
        "marked": marked,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run IP.Check.Place checks through a proxy.")
    parser.add_argument("--proxy", default=DEFAULT_PROXY, help="Proxy URL (default socks5h://127.0.0.1:7900)")
    parser.add_argument("--out", help="Optional JSON output path")
    parser.add_argument("--skip-dnsbl", action="store_true", help="Skip 423-DNSBL check")
    args = parser.parse_args()

    proxy = normalize_proxy(args.proxy)
    ip, ip_sources = detect_exit_ip(proxy)
    if not ip:
        print(json.dumps({"error": "Could not detect exit IPv4", "ip_sources": ip_sources}, ensure_ascii=False, indent=2))
        return 1

    rawgithub = pick_rawgithub(proxy)
    _, _, _, cookies_body = curl_req(f"{rawgithub}main/ref/cookies.txt", proxy=proxy, timeout=12)
    cookies_lines = [line.rstrip("\r") for line in cookies_body.splitlines()]

    databases = query_databases(ip, proxy)
    media = test_media_and_ai(cookies_lines, proxy)
    dnsbl = {"skipped": True} if args.skip_dnsbl else run_dnsbl(ip, rawgithub, proxy)

    report = {
        "proxy": redact_proxy(proxy),
        "detected_ipv4": ip,
        "ip_sources": ip_sources,
        "rawgithub": rawgithub,
        "databases": databases,
        "media": media,
        "dnsbl": dnsbl,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"SAVED: {out_path}")
        print(f"IP: {ip}")
        print(f"DBs ok: {[k for k, v in databases.items() if isinstance(v, dict) and v.get('json') is not None]}")
        print(f"ChatGPT ios_status={media['chatgpt'].get('ios_status')} dc_flagged={media['chatgpt'].get('ios_dc_flagged')}")
        print(f"DNSBL: {dnsbl.get('counts', dnsbl)}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
