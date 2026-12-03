#!/usr/bin/env python3
"""Run complementary host/proxy anti-leak and Clash fail-closed audits modeled after Claude Cage."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
from typing import Any
from urllib.parse import urlparse, urlunparse

DEFAULT_PROXY = "socks5h://127.0.0.1:7900"
CURL_BIN = shutil.which("curl.exe") or shutil.which("curl") or "curl"


def _default_clash_yaml() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "io.github.clash-verge-rev.clash-verge-rev" / "clash-verge.yaml"
    if sys.platform == "win32":
        return Path.home() / "AppData" / "Roaming" / "io.github.clash-verge-rev.clash-verge-rev" / "clash-verge.yaml"
    return Path.home() / ".config" / "io.github.clash-verge-rev.clash-verge-rev" / "clash-verge.yaml"


DEFAULT_CLASH_YAML = _default_clash_yaml()


def redact_proxy(proxy: str) -> str:
    """Mask embedded credentials before printing."""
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


def _curl(
    url: str,
    *,
    use_proxy: bool = True,
    ipv6: bool = False,
    proxy: str = DEFAULT_PROXY,
    timeout: int = 10,
) -> tuple[int, str, str]:
    cmd = [CURL_BIN, "-6" if ipv6 else "-4", "-sL", "--max-time", str(timeout)]
    if use_proxy:
        cmd.extend(["-x", proxy])
    cmd.append(url)
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _parse_trace(body: str) -> dict[str, str]:
    wanted = ("ip", "loc", "colo", "warp", "uag", "tls")
    res: dict[str, str] = {}
    for line in body.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if k in wanted:
                res[k] = v.strip()
    return res


def _build_stun_request() -> bytes:
    return struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, os.urandom(12))


def _parse_stun_response(data: bytes) -> str | None:
    if len(data) < 20:
        return None
    pos = 20
    while pos + 4 <= len(data):
        atype, alen = struct.unpack("!HH", data[pos : pos + 4])
        val = data[pos + 4 : pos + 4 + alen]
        if atype == 0x0020 and len(val) >= 8 and val[1] == 1:
            xip = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
            return socket.inet_ntoa(struct.pack("!I", xip))
        if atype == 0x0001 and len(val) >= 8 and val[1] == 1:
            return socket.inet_ntoa(val[4:8])
        pos += 4 + ((alen + 3) & ~3)
    return None


def probe_stun_direct(host: str, port: int) -> str:
    """Send an unproxied UDP STUN request (passes through OS/TUN routing)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(4)
    try:
        s.sendto(_build_stun_request(), (host, port))
        data, _ = s.recvfrom(2048)
        return _parse_stun_response(data) or "no_mapped_addr"
    except Exception as exc:  # noqa: BLE001
        return f"ERR:{exc}"
    finally:
        s.close()


def probe_stun_socks5(proxy_url: str, target_host: str, target_port: int) -> str:
    """Send a UDP STUN request via SOCKS5 UDP ASSOCIATE (supports No-Auth and RFC 1929)."""
    parsed = urlparse(proxy_url)
    if not parsed.scheme.startswith("socks5") or not parsed.hostname or not parsed.port:
        return "SKIP:not_socks5_proxy"

    proxy_host = parsed.hostname
    proxy_port = parsed.port
    user = parsed.username
    passwd = parsed.password

    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp.settimeout(5)
    udp.settimeout(5)
    try:
        tcp.connect((proxy_host, proxy_port))
        methods = b"\x00\x02" if (user is not None and passwd is not None) else b"\x00"
        tcp.sendall(bytes([5, len(methods)]) + methods)
        resp = tcp.recv(2)
        if len(resp) < 2 or resp[0] != 5:
            return f"ERR:invalid_socks5_greeting({resp!r})"
        chosen = resp[1]
        if chosen == 0x02:
            ub = (user or "").encode("utf-8")
            pb = (passwd or "").encode("utf-8")
            tcp.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aresp = tcp.recv(2)
            if aresp != b"\x01\x00":
                return f"ERR:socks5_auth_failed({aresp!r})"
        elif chosen != 0x00:
            return f"ERR:unsupported_socks5_method({chosen})"

        tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = tcp.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            return f"ERR:udp_associate_rejected(rep={hdr[1] if len(hdr) >= 2 else hdr!r})"
        atyp = hdr[3]
        if atyp == 1:
            addr = socket.inet_ntoa(tcp.recv(4))
        elif atyp == 3:
            ln = tcp.recv(1)[0]
            addr = tcp.recv(ln).decode("utf-8", "replace")
        elif atyp == 4:
            tcp.recv(16)
            addr = proxy_host
        else:
            return f"ERR:unknown_atyp({atyp})"
        rport = struct.unpack("!H", tcp.recv(2))[0]
        if addr == "0.0.0.0":
            addr = proxy_host

        host_bytes = target_host.encode("ascii")
        socks_dgram = (
            b"\x00\x00\x00\x03"
            + bytes([len(host_bytes)])
            + host_bytes
            + struct.pack("!H", target_port)
            + _build_stun_request()
        )
        udp.sendto(socks_dgram, (addr, rport))
        pkt, _ = udp.recvfrom(4096)
        if len(pkt) < 10:
            return f"ERR:short_udp_pkt({len(pkt)})"
        p_atyp = pkt[3]
        offset = 4
        if p_atyp == 1:
            offset += 6
        elif p_atyp == 3:
            offset += 1 + pkt[4] + 2
        elif p_atyp == 4:
            offset += 18
        return _parse_stun_response(pkt[offset:]) or "no_mapped_addr"
    except Exception as exc:  # noqa: BLE001
        return f"ERR:{exc}"
    finally:
        tcp.close()
        udp.close()


def check_proxy_transport(proxy: str) -> dict[str, Any]:
    """Compare explicit proxy port egress vs OS TUN egress across endpoints."""
    _, ip_proxy, _ = _curl("https://api.ipify.org", use_proxy=True, proxy=proxy)
    _, ip_tun, _ = _curl("https://api.ipify.org", use_proxy=False)
    _, trace_proxy_raw, _ = _curl("https://claude.ai/cdn-cgi/trace", use_proxy=True, proxy=proxy)
    _, trace_tun_raw, _ = _curl("https://claude.ai/cdn-cgi/trace", use_proxy=False)
    _, unmatched_tun, _ = _curl("https://api64.ipify.org", use_proxy=False)
    return {
        "proxy_port_ipify": ip_proxy,
        "tun_ipify": ip_tun,
        "tun_api64_ipify": unmatched_tun,
        "claude_trace_via_proxy": _parse_trace(trace_proxy_raw),
        "claude_trace_via_tun": _parse_trace(trace_tun_raw),
    }


def check_exit_consistency(proxy: str) -> dict[str, Any]:
    """Verify exit IP, country/city consistency, and mainland China guard."""
    _, raw_ipwho, _ = _curl("https://ipwho.is/", use_proxy=True, proxy=proxy)
    _, raw_ipinfo, _ = _curl("https://ipinfo.io/json", use_proxy=True, proxy=proxy)
    _, raw_trace, _ = _curl("https://claude.ai/cdn-cgi/trace", use_proxy=True, proxy=proxy)

    ipwho_summary: dict[str, Any] = {}
    try:
        j = json.loads(raw_ipwho)
        ipwho_summary = {
            "ip": j.get("ip"),
            "country_code": j.get("country_code"),
            "region": j.get("region"),
            "city": j.get("city"),
            "timezone": (j.get("timezone") or {}).get("id"),
            "isp": (j.get("connection") or {}).get("isp"),
            "org": (j.get("connection") or {}).get("org"),
        }
    except json.JSONDecodeError:
        ipwho_summary = {"error": raw_ipwho[:200]}

    ipinfo_summary: dict[str, Any] = {}
    try:
        j2 = json.loads(raw_ipinfo)
        ipinfo_summary = {
            "ip": j2.get("ip"),
            "country": j2.get("country"),
            "region": j2.get("region"),
            "city": j2.get("city"),
            "timezone": j2.get("timezone"),
            "org": j2.get("org"),
        }
    except json.JSONDecodeError:
        ipinfo_summary = {"error": raw_ipinfo[:200]}

    trace = _parse_trace(raw_trace)
    ips = {ipwho_summary.get("ip"), ipinfo_summary.get("ip"), trace.get("ip")} - {None, ""}
    countries = {ipwho_summary.get("country_code"), ipinfo_summary.get("country"), trace.get("loc")} - {None, ""}
    cities = {ipwho_summary.get("city"), ipinfo_summary.get("city")} - {None, ""}

    return {
        "ipwho": ipwho_summary,
        "ipinfo": ipinfo_summary,
        "cloudflare_trace": trace,
        "all_ips_match": len(ips) == 1,
        "not_cn_mainland": "CN" not in countries and bool(countries),
        "city_consistent": len(cities) <= 1,
        "observed_cities": sorted(cities),
    }


def check_ipv6_policy(proxy: str) -> dict[str, Any]:
    """Check host interfaces for global IPv6 addresses and test IPv6 egress."""
    global_v6: list[str] = []
    if sys.platform == "win32":
        netsh = subprocess.run(
            ["netsh", "interface", "ipv6", "show", "addresses"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout
        for line in netsh.splitlines():
            parts = line.split()
            if not parts:
                continue
            candidate = parts[-1].split("%", 1)[0]
            if re.fullmatch(r"[23][0-9a-fA-F:]+", candidate) and ":" in candidate:
                global_v6.append(candidate)
    else:
        cmd = ["ifconfig"] if shutil.which("ifconfig") else ["ip", "-6", "addr", "show"]
        out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
        for line in out.splitlines():
            m = re.search(r"\binet6\s+([0-9a-fA-F:]+)", line)
            if m:
                candidate = m.group(1).split("%", 1)[0].split("/", 1)[0]
                if re.fullmatch(r"[23][0-9a-fA-F:]+", candidate) and ":" in candidate:
                    global_v6.append(candidate)

    rc_tun, out_tun, _ = _curl("https://api6.ipify.org", use_proxy=False, ipv6=True, timeout=5)
    rc_proxy, out_proxy, _ = _curl("https://api6.ipify.org", use_proxy=True, ipv6=True, proxy=proxy, timeout=5)
    return {
        "host_global_ipv6_addrs": global_v6,
        "tun_ipv6_egress_ok": rc_tun == 0 and bool(out_tun),
        "tun_ipv6_out": out_tun,
        "proxy_ipv6_egress_ok": rc_proxy == 0 and bool(out_proxy),
        "proxy_ipv6_out": out_proxy,
        "ipv6_leak_blocked": not global_v6 and rc_tun != 0 and rc_proxy != 0,
    }


def check_dns_transport() -> dict[str, Any]:
    """Check host DNS servers and verify whether claude.ai resolves via Clash fake-ip."""
    if sys.platform == "win32":
        ps_cmd = (
            "Get-DnsClientServerAddress -AddressFamily IPv4 | "
            "Where-Object {$_.ServerAddresses} | "
            "Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json"
        )
        dns_raw = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout.strip()
        try:
            dns_adapters = json.loads(dns_raw) if dns_raw else []
        except json.JSONDecodeError:
            dns_adapters = dns_raw[:400]

        res_raw = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Resolve-DnsName claude.ai | Select-Object Name,Type,IPAddress | ConvertTo-Json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout.strip()
        try:
            resolved = json.loads(res_raw) if res_raw else {}
        except json.JSONDecodeError:
            resolved = res_raw[:300]

        fake_ip_used = False
        if isinstance(resolved, dict):
            fake_ip_used = str(resolved.get("IPAddress", "")).startswith("198.18.")
        elif isinstance(resolved, list):
            fake_ip_used = any(
                str(item.get("IPAddress", "")).startswith("198.18.")
                for item in resolved
                if isinstance(item, dict)
            )

        return {
            "platform": sys.platform,
            "host_ipv4_dns_adapters": dns_adapters,
            "resolve_claude_ai": resolved,
            "clash_fake_ip_active": fake_ip_used,
        }

    dns_servers: list[str] = []
    if sys.platform == "darwin" and shutil.which("scutil"):
        sc = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
        for line in sc.splitlines():
            m = re.search(r"nameserver\[\d+\]\s*:\s*(\S+)", line)
            if m and m.group(1) not in dns_servers:
                dns_servers.append(m.group(1))
    elif Path("/etc/resolv.conf").exists():
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in dns_servers:
                dns_servers.append(parts[1])

    resolved_ips: list[str] = []
    try:
        infos = socket.getaddrinfo("claude.ai", 443, socket.AF_INET, socket.SOCK_STREAM)
        resolved_ips = sorted({info[4][0] for info in infos})
    except Exception as exc:  # noqa: BLE001
        resolved_ips = [f"ERR:{exc}"]

    fake_ip_used = any(ip.startswith("198.18.") for ip in resolved_ips)
    return {
        "platform": sys.platform,
        "host_dns_servers": dns_servers,
        "resolve_claude_ai": resolved_ips,
        "clash_fake_ip_active": fake_ip_used,
    }


def check_udp_policy(proxy: str) -> dict[str, Any]:
    """Probe STUN over OS TUN vs SOCKS5 UDP ASSOCIATE to detect WebRTC/UDP bypass."""
    return {
        "tun_stun_cloudflare_3478": probe_stun_direct("stun.cloudflare.com", 3478),
        "tun_stun_sipgate_3478_match_rule": probe_stun_direct("stun.sipgate.net", 3478),
        "proxy_stun_cloudflare_3478": probe_stun_socks5(proxy, "stun.cloudflare.com", 3478),
        "proxy_stun_sipgate_3478": probe_stun_socks5(proxy, "stun.sipgate.net", 3478),
    }


def audit_clash_fail_closed(clash_yaml: Path | None, proxy: str) -> dict[str, Any]:
    """Read-only structural audit of Clash Verge YAML without exposing credentials."""
    if not clash_yaml or not clash_yaml.exists():
        return {"exists": False}

    try:
        import yaml  # type: ignore[import-untyped]

        cfg = yaml.safe_load(clash_yaml.read_text(encoding="utf-8", errors="replace")) or {}
    except Exception as exc:  # noqa: BLE001
        return {"exists": True, "parse_error": str(exc)}

    parsed = urlparse(proxy)
    target_port = parsed.port

    dns = cfg.get("dns") or {}
    tun = cfg.get("tun") or {}
    listeners = cfg.get("listeners") or []
    groups = cfg.get("proxy-groups") or []
    proxies = cfg.get("proxies") or []
    rules = cfg.get("rules") or []

    listener_match = None
    for lst in listeners:
        if isinstance(lst, dict) and lst.get("port") == target_port:
            listener_match = {"name": lst.get("name"), "port": lst.get("port"), "type": lst.get("type"), "proxy": lst.get("proxy")}
            break

    target_group_name = listener_match["proxy"] if listener_match else None
    group_map = {g.get("name"): g for g in groups if isinstance(g, dict) and g.get("name")}
    target_group = group_map.get(target_group_name) if target_group_name else None

    proxy_map = {p.get("name"): p for p in proxies if isinstance(p, dict) and p.get("name")}
    chain_summary = []
    if target_group and isinstance(target_group.get("proxies"), list):
        for member_name in target_group["proxies"]:
            node = proxy_map.get(member_name)
            if node:
                chain_summary.append(
                    {
                        "name": member_name,
                        "type": node.get("type"),
                        "udp": node.get("udp"),
                        "dialer-proxy": node.get("dialer-proxy"),
                    }
                )
            elif member_name in group_map:
                chain_summary.append({"name": member_name, "group_type": group_map[member_name].get("type")})
            else:
                chain_summary.append({"name": member_name})

    match_rule = next((r for r in rules if isinstance(r, str) and r.startswith("MATCH,")), None)
    claude_rules = [r for r in rules if isinstance(r, str) and ("claude" in r.lower() or "anthropic" in r.lower())]

    return {
        "exists": True,
        "global_ipv6": cfg.get("ipv6"),
        "dns_enable": dns.get("enable"),
        "dns_enhanced_mode": dns.get("enhanced-mode"),
        "dns_respect_rules": dns.get("respect-rules"),
        "dns_ipv6": dns.get("ipv6"),
        "tun_enable": tun.get("enable"),
        "tun_stack": tun.get("stack"),
        "listener": listener_match,
        "target_group_type": target_group.get("type") if target_group else None,
        "target_group_members": chain_summary,
        "listener_fail_closed_select": bool(target_group and target_group.get("type") == "select"),
        "claude_rules_count": len(claude_rules),
        "claude_rules": claude_rules,
        "match_rule": match_rule,
    }


def check_system_alignment() -> dict[str, Any]:
    """Compare host timezone & locale against US exit expectations."""
    if sys.platform == "win32":
        tz = subprocess.run(["tzutil", "/g"], capture_output=True, text=True).stdout.strip()
        ps = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "@{culture=(Get-Culture).Name; system_locale=(Get-WinSystemLocale).Name} | ConvertTo-Json",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout.strip()
        loc: dict[str, Any] = {}
        try:
            loc = json.loads(ps) if ps else {}
        except json.JSONDecodeError:
            loc = {"raw": ps}
        return {
            "platform": sys.platform,
            "host_timezone": tz,
            "host_locale": loc,
            "host_matches_us_exit": ("Pacific" in tz or "Eastern" in tz or "Central" in tz or "Mountain" in tz)
            and str(loc.get("culture", "")).startswith("en-US"),
            "note": "BitBrowser overrides JS timezone/language in-browser; local CLI/desktop apps see the host values above.",
        }

    tz = ""
    localtime = Path("/etc/localtime")
    if localtime.is_symlink():
        target = os.readlink(localtime)
        if "zoneinfo/" in target:
            tz = target.split("zoneinfo/", 1)[1]
    if not tz:
        tz = os.environ.get("TZ", "")

    loc_info: dict[str, Any] = {}
    if sys.platform == "darwin" and shutil.which("defaults"):
        apple_loc = subprocess.run(
            ["defaults", "read", "-g", "AppleLocale"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout.strip()
        apple_langs = subprocess.run(
            ["defaults", "read", "-g", "AppleLanguages"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        ).stdout.strip()
        loc_info = {"apple_locale": apple_loc, "apple_languages": apple_langs, "lang_env": os.environ.get("LANG", "")}
        is_en_us = apple_loc.startswith("en_US") or apple_loc.startswith("en-US")
    else:
        lang_env = os.environ.get("LANG", "")
        loc_info = {"lang_env": lang_env}
        is_en_us = lang_env.startswith("en_US") or lang_env.startswith("en-US")

    us_tz_markers = ("America/Los_Angeles", "America/New_York", "America/Chicago", "America/Denver", "America/Phoenix", "US/")
    return {
        "platform": sys.platform,
        "host_timezone": tz,
        "host_locale": loc_info,
        "host_matches_us_exit": any(m in tz for m in us_tz_markers) and is_en_us,
        "note": "BitBrowser overrides JS timezone/language in-browser; local CLI/desktop apps see the host values above.",
    }


def run_leak_checks(proxy: str = DEFAULT_PROXY, clash_yaml: Path | None = DEFAULT_CLASH_YAML) -> dict[str, Any]:
    """Run all host/proxy anti-leak and isolation checks."""
    return {
        "proxy": redact_proxy(proxy),
        "proxy_transport": check_proxy_transport(proxy),
        "exit_consistency": check_exit_consistency(proxy),
        "ipv6_policy": check_ipv6_policy(proxy),
        "dns_transport": check_dns_transport(),
        "udp_policy": check_udp_policy(proxy),
        "fail_closed_audit": audit_clash_fail_closed(clash_yaml, proxy),
        "system_alignment": check_system_alignment(),
        "vm_only_boundaries": {
            "egress_policy": "N/A (普通宿主 Windows/macOS 无沙箱内核强制断网，关闭 Clash 后会恢复直连)",
            "filesystem_boundary": "N/A (仅 Claude Cage 等虚拟机/容器沙箱支持目录边界隔离)",
            "management_boundary": "N/A (仅 Claude Cage 等虚拟机沙箱隔离宿主管理端口)",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Claude Cage complementary leak/Clash audit checks.")
    parser.add_argument("--proxy", default=DEFAULT_PROXY, help="Proxy URL (default socks5h://127.0.0.1:7900)")
    parser.add_argument("--clash-yaml", default=str(DEFAULT_CLASH_YAML), help="Path to clash-verge.yaml")
    parser.add_argument("--out", help="Optional JSON output path")
    args = parser.parse_args()

    clash_path = Path(args.clash_yaml) if args.clash_yaml else None
    res = run_leak_checks(args.proxy, clash_path)
    text = json.dumps(res, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"SAVED: {out_path}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
