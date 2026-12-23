"""
OSINT Commander — Custom Network, DNS, WHOIS, RDAP & Proxy Helpers
Supports custom DNS servers (e.g., local Pi-hole, Unbound, AdGuard, Quad9),
custom WHOIS servers & per-TLD overrides, custom RDAP endpoints, and outbound proxies.

Copyright (c) 2026 Joerg 'PD8JO' Stephan
SPDX-License-Identifier: Apache-2.0
"""

import asyncio
import ipaddress
import socket
import time
from typing import Any, Dict, List, Optional, Tuple
import dns.resolver
import httpx


def parse_dns_server_entry(entry: str) -> Optional[Tuple[str, int]]:
    """
    Parses a DNS server entry like:
      - '192.168.1.2'
      - '192.168.1.2:5335'
      - '[2001:4860:4860::8888]:53'
      - 'pihole.lan' or 'host.containers.internal:53'
    Returns (ip_string, port) or None if unresolvable.
    """
    raw = (entry or "").strip()
    if not raw or raw.startswith("#"):
        return None

    host = raw
    port = 53

    if raw.startswith("["):
        # Bracketed IPv6 [addr]:port
        if "]:" in raw:
            h, p = raw[1:].rsplit("]:", 1)
            host = h.strip()
            try:
                port = int(p.strip())
            except ValueError:
                return None
        else:
            host = raw.strip("[]")
    else:
        # Check if raw is bare IPv6 (multiple colons)
        if raw.count(":") == 1:
            h, p = raw.rsplit(":", 1)
            if p.isdigit():
                host = h.strip()
                port = int(p)

    # Validate IP or resolve hostname via system DNS
    try:
        ip_str = str(ipaddress.ip_address(host))
        return ip_str, port
    except ValueError:
        try:
            ip_str = socket.gethostbyname(host)
            return ip_str, port
        except Exception:
            return None


def build_resolver(
    custom_servers: Optional[List[str]] = None,
    timeout: float = 3.5,
) -> Tuple[dns.resolver.Resolver, List[str]]:
    """Builds a dnspython Resolver configured with optional custom IP[:port] servers."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = max(0.5, float(timeout))
    resolver.lifetime = max(1.0, float(timeout) * 1.5)
    resolver.use_edns(0, 0, 4096)

    resolved_labels: List[str] = []
    if custom_servers:
        ips: List[str] = []
        ports: Dict[str, int] = {}
        for entry in custom_servers:
            parsed = parse_dns_server_entry(entry)
            if parsed:
                ip_str, port = parsed
                if ip_str not in ips:
                    ips.append(ip_str)
                if port != 53:
                    ports[ip_str] = port
                resolved_labels.append(f"{ip_str}:{port}" if port != 53 else ip_str)
        if ips:
            resolver.nameservers = ips
            if ports:
                resolver.nameserver_ports = ports
            return resolver, resolved_labels

    return resolver, [str(ns) for ns in resolver.nameservers]


def _doh_query_sync(doh_url: str, name: str, rdtype: str, timeout: float = 3.5, proxy: str = "") -> List[str]:
    """Queries a DNS-over-HTTPS (JSON API) endpoint such as Cloudflare, Google, or AdGuard Home."""
    kwargs: Dict[str, Any] = {"timeout": max(1.0, float(timeout)), "follow_redirects": True}
    if proxy:
        kwargs["proxy"] = proxy
    with httpx.Client(**kwargs) as client:
        resp = client.get(
            doh_url,
            params={"name": name, "type": rdtype},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"DoH HTTP {resp.status_code}")
        j = resp.json()
        if j.get("Status", 0) not in (0,):
            return []
        answers = j.get("Answer") or []
        out = []
        for ans in answers:
            val = str(ans.get("data") or "").strip()
            if rdtype == "TXT":
                val = val.strip('"').replace('" "', "")
            if val:
                out.append(val)
        return out


def resolve_records_sync(
    name: str,
    rdtype: str,
    net_cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Resolves DNS records using custom DNS servers (Do53 IP[:port] or DoH https://...)
    with optional fallback (1.1.1.1/8.8.8.8 Do53 -> Cloudflare DoH).
    Returns {records, servers_used, fallback_used, latency_ms, error}.
    """
    cfg = net_cfg or {}
    custom_servers = [s.strip() for s in (cfg.get("custom_dns_servers") or []) if str(s).strip()]
    allow_fallback = cfg.get("dns_fallback_enabled", True)
    timeout = float(cfg.get("dns_timeout_seconds") or 3.5)
    proxy = str(cfg.get("http_proxy") or "").strip()

    doh_servers = [s for s in custom_servers if s.lower().startswith(("https://", "http://"))]
    do53_servers = [s for s in custom_servers if not s.lower().startswith(("https://", "http://"))]

    def _run_do53(servers: Optional[List[str]]) -> Tuple[List[str], List[str]]:
        resolver, labels = build_resolver(servers, timeout=timeout)
        answers = resolver.resolve(name, rdtype)
        if rdtype == "TXT":
            out = []
            for r in answers:
                if hasattr(r, "strings"):
                    out.append("".join(s.decode("utf-8", errors="replace") for s in r.strings))
                else:
                    out.append(str(r).strip('"'))
            return out, labels
        return [str(r).strip() for r in answers], labels

    t0 = time.perf_counter()

    # 1. If user configured DoH URL(s) first (or only DoH), try DoH
    if doh_servers and not do53_servers:
        for doh in doh_servers:
            try:
                recs = _doh_query_sync(doh, name, rdtype, timeout=timeout, proxy=proxy)
                return {
                    "records": recs,
                    "servers_used": [doh],
                    "fallback_used": False,
                    "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                    "error": None,
                }
            except Exception as exc:
                last_err = str(exc)
        if not allow_fallback:
            return {
                "records": [],
                "servers_used": doh_servers,
                "fallback_used": False,
                "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                "error": last_err,
            }

    # 2. Try Do53 (custom servers if given, else system/container default)
    try:
        recs, labels = _run_do53(do53_servers if do53_servers else None)
        return {
            "records": recs,
            "servers_used": labels,
            "fallback_used": False,
            "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
            "error": None,
        }
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        return {
            "records": [],
            "servers_used": do53_servers or ["system"],
            "fallback_used": False,
            "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
            "error": type(exc).__name__,
        }
    except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout, Exception) as exc:
        # Try any secondary custom DoH servers before public fallback
        for doh in doh_servers:
            try:
                recs = _doh_query_sync(doh, name, rdtype, timeout=timeout, proxy=proxy)
                return {
                    "records": recs,
                    "servers_used": [doh],
                    "fallback_used": False,
                    "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                    "error": None,
                }
            except Exception:
                pass

        if allow_fallback:
            # Try DoH fallback (works even when outbound UDP 53 is firewalled)
            try:
                doh_fb = "https://cloudflare-dns.com/dns-query"
                recs = _doh_query_sync(doh_fb, name, rdtype, timeout=timeout, proxy=proxy)
                return {
                    "records": recs,
                    "servers_used": [doh_fb],
                    "fallback_used": True,
                    "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                    "error": None,
                }
            except Exception:
                try:
                    recs, labels = _run_do53(["1.1.1.1", "8.8.8.8"])
                    return {
                        "records": recs,
                        "servers_used": labels,
                        "fallback_used": True,
                        "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                        "error": None,
                    }
                except Exception as fb_exc:
                    return {
                        "records": [],
                        "servers_used": custom_servers or ["cloudflare-doh"],
                        "fallback_used": True,
                        "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                        "error": str(fb_exc),
                    }
        return {
            "records": [],
            "servers_used": custom_servers or ["system"],
            "fallback_used": False,
            "latency_ms": max(1, int((time.perf_counter() - t0) * 1000)),
            "error": str(exc),
        }


async def test_dns_server(server: str, query_domain: str = "github.com", rdtype: str = "A") -> Dict[str, Any]:
    """Tests a custom DNS server (Pi-hole IP[:port] or DoH https://...) and detects sinkholing."""
    srv = (server or "").strip()
    is_doh = srv.lower().startswith(("https://", "http://"))
    if not is_doh and not parse_dns_server_entry(srv):
        return {
            "ok": False,
            "message": f"Invalid or unresolvable DNS server '{srv}'. Use IP, IP:PORT (e.g. 192.168.1.2:5335), or DoH URL (https://cloudflare-dns.com/dns-query).",
        }

    net_cfg = {
        "custom_dns_servers": [srv],
        "dns_fallback_enabled": False,
        "dns_timeout_seconds": 3.5,
    }
    res = await asyncio.to_thread(resolve_records_sync, query_domain.strip(), rdtype.upper(), net_cfg)
    recs = res["records"]
    sinkholed = any(r in ("0.0.0.0", "::", "127.0.0.1") for r in recs)

    if res["error"] and res["error"] not in ("NXDOMAIN", "NoAnswer"):
        return {
            "ok": False,
            "server": res["servers_used"][0],
            "latency_ms": res["latency_ms"],
            "message": f"DNS server {srv} unreachable or timed out: {res['error']}",
        }

    if sinkholed:
        msg = f"Reachable ({res['latency_ms']}ms) — SINKHOLED / BLOCKED by DNS ({', '.join(recs)})"
    elif recs:
        msg = f"Reachable ({res['latency_ms']}ms) — {query_domain} ({rdtype}) → {', '.join(recs[:4])}"
    else:
        msg = f"Reachable ({res['latency_ms']}ms) — {res['error'] or 'No records'} for {query_domain}"

    return {
        "ok": True,
        "server": res["servers_used"][0],
        "query": query_domain,
        "rdtype": rdtype.upper(),
        "records": recs,
        "sinkholed": sinkholed,
        "latency_ms": res["latency_ms"],
        "message": msg,
    }


async def test_whois_server(server: str, query: str = "1.1.1.1") -> Dict[str, Any]:
    """Tests connectivity to a custom WHOIS server via the native `whois -h` binary."""
    srv = (server or "").strip()
    if not srv:
        return {"ok": False, "message": "Please enter a WHOIS server hostname or IP (e.g. whois.ripe.net)."}
    # Allow host or host:port
    cmd = ["whois", "-h", srv, query.strip()]
    if ":" in srv and srv.count(":") == 1:
        host, port = srv.rsplit(":", 1)
        if port.isdigit():
            cmd = ["whois", "-h", host, "-p", port, query.strip()]

    t0 = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=6.0)
        latency_ms = max(1, int((time.perf_counter() - t0) * 1000))
        out_txt = stdout.decode("utf-8", errors="replace").strip()
        err_txt = stderr.decode("utf-8", errors="replace").strip()
        if out_txt:
            first_line = next(
                (ln.strip() for ln in out_txt.splitlines() if ln.strip() and not ln.strip().startswith(("%", "#"))),
                out_txt.splitlines()[0],
            )
            return {
                "ok": True,
                "server": srv,
                "latency_ms": latency_ms,
                "excerpt": out_txt[:500],
                "message": f"WHOIS {srv} responded in {latency_ms}ms — {first_line[:90]}",
            }
        return {
            "ok": False,
            "server": srv,
            "latency_ms": latency_ms,
            "message": f"WHOIS {srv} returned empty output ({err_txt or 'connection error'})",
        }
    except asyncio.TimeoutError:
        return {"ok": False, "server": srv, "message": f"WHOIS server {srv} timed out after 6s"}
    except Exception as exc:
        return {"ok": False, "server": srv, "message": f"WHOIS test error: {exc}"}


def get_httpx_kwargs(net_cfg: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Dict[str, Any]:
    """Adds configured outbound HTTP proxy to httpx.AsyncClient kwargs if set."""
    proxy = str((net_cfg or {}).get("http_proxy") or "").strip()
    if proxy:
        kwargs["proxy"] = proxy
    return kwargs
