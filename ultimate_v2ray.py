#!/usr/bin/env python3
"""Build a small v2rayN subscription from public config lists."""

from __future__ import annotations

import argparse
import base64
import html
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

TIMEOUT = 5
MAX_DOWNLOAD = 8 * 1024 * 1024
UA = "v2ray-sub-updater/1.1"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://")

SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
]


def log(msg: str) -> None:
    print(msg, flush=True)


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=25) as resp:
        raw = resp.read(MAX_DOWNLOAD)
    return raw.decode("utf-8", errors="ignore")


def b64_bytes(data: str) -> bytes | None:
    s = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    if len(s) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=]+", s):
        return None
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=False)
    except Exception:
        return None


def b64_text(data: str) -> str | None:
    raw = b64_bytes(data)
    if not raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def extract_links(payload: str) -> list[str]:
    payload = html.unescape(payload.strip().lstrip("\ufeff"))
    decoded = b64_text(re.sub(r"\s+", "", payload))
    if decoded and any(scheme in decoded for scheme in SCHEMES):
        payload = decoded

    found: list[str] = []
    for line in payload.splitlines():
        line = html.unescape(line.strip())
        if not line or line.startswith("#"):
            continue
        if not line.startswith(SCHEMES):
            inner = b64_text(line)
            if not inner or not any(scheme in inner for scheme in SCHEMES):
                continue
            line = inner.strip()
        for part in line.split():
            if part.startswith(SCHEMES):
                found.append(part)
    return found


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def public_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def allowed_host(host: str) -> bool:
    host = host.strip().strip("[]")
    if not host or host.lower() == "localhost" or "." not in host and ":" not in host:
        return False
    if is_ip(host):
        return public_ip(host)
    if len(host) > 253 or " " in host:
        return False
    return True


def split_host_port(hostport: str, default: int = 443) -> tuple[str, int] | None:
    hostport = urllib.parse.unquote(hostport.strip())
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return None
        host = hostport[1:end]
        rest = hostport[end + 1 :]
        if rest.startswith(":"):
            try:
                port = int(rest[1:].split("/")[0].split("?")[0])
            except ValueError:
                return None
        else:
            port = default
        return host, port
    hostport = hostport.split("/")[0].split("?")[0]
    if hostport.count(":") == 1:
        host, port_s = hostport.rsplit(":", 1)
        try:
            return host, int(port_s)
        except ValueError:
            return None
    if ":" not in hostport and hostport:
        return hostport, default
    return None


def endpoint(host: str, port: int, security: str, sni: str, link: str, kind: str) -> dict | None:
    if not (1 <= port <= 65535) or not allowed_host(host):
        return None
    return {
        "link": link,
        "type": kind,
        "host": host,
        "port": port,
        "sni": sni or host,
        "security": (security or "none").lower(),
    }


def parse_url_proxy(link: str, kind: str, default_security: str) -> dict | None:
    parsed = urllib.parse.urlparse(link)
    if "@" not in parsed.netloc:
        return None
    hostport = parsed.netloc.split("@", 1)[1]
    hp = split_host_port(hostport)
    if not hp:
        return None
    host, port = hp
    query = urllib.parse.parse_qs(parsed.query)
    security = (query.get("security") or [default_security])[0]
    sni = (query.get("sni") or query.get("peer") or query.get("host") or [host])[0]
    return endpoint(host, port, security, sni, link, kind)


def parse_vmess(link: str) -> dict | None:
    body = link[len("vmess://") :]
    if "#" in body:
        body = body.split("#", 1)[0]
    body = body.strip()
    if "@" in body:
        return parse_url_proxy("vmess://" + body, "vmess", "none")

    text = b64_text(body)
    if not text:
        return None
    data = json.loads(text)
    host = str(data.get("add") or "").strip()
    port = int(data.get("port") or 0)
    tls = str(data.get("tls") or "").lower()
    if tls in {"tls", "xtls"}:
        security = "tls"
    elif tls == "reality":
        security = "reality"
    else:
        security = "none"
    sni = str(data.get("sni") or data.get("host") or host)
    return endpoint(host, port, security, sni, link, "vmess")


def parse_ss(link: str) -> dict | None:
    body = link[len("ss://") :].split("#", 1)[0].strip()
    if "@" in body:
        _, hostport = body.rsplit("@", 1)
        hp = split_host_port(hostport)
    else:
        text = b64_text(body)
        if not text or "@" not in text:
            return None
        _, hostport = text.rsplit("@", 1)
        hp = split_host_port(hostport)
    if not hp:
        return None
    host, port = hp
    return endpoint(host, port, "none", host, link, "ss")


def parse_link(link: str) -> dict | None:
    try:
        if link.startswith("vless://"):
            return parse_url_proxy(link, "vless", "none")
        if link.startswith("trojan://"):
            return parse_url_proxy(link, "trojan", "tls")
        if link.startswith("vmess://"):
            return parse_vmess(link)
        if link.startswith("ss://"):
            return parse_ss(link)
    except Exception:
        return None
    return None


def canonical(cfg: dict) -> str:
    return f"{cfg['type']}|{cfg['host'].lower()}|{cfg['port']}"


def resolve_ip(host: str) -> str:
    if is_ip(host):
        return host if public_ip(host) else ""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return ""
    for info in infos:
        ip = info[4][0]
        if public_ip(ip):
            return ip
    return ""


def probe(cfg: dict) -> tuple[bool, float]:
    ip = resolve_ip(cfg["host"])
    if not ip:
        return False, 9999.0
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT)
    try:
        sock.connect((ip, cfg["port"]))
        if cfg["security"] in {"tls", "reality", "xtls"}:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sni = cfg["sni"] if cfg["sni"] and not is_ip(str(cfg["sni"])) else None
            wrapped = ctx.wrap_socket(sock, server_hostname=sni)
            wrapped.close()
        else:
            sock.close()
        return True, (time.perf_counter() - start) * 1000
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        return False, 9999.0


def self_test() -> None:
    vless = parse_link(
        "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls&sni=example.com#hi"
    )
    assert vless and vless["port"] == 443 and vless["security"] == "tls"
    trojan = parse_link("trojan://secret@1.1.1.1:8443?security=tls&sni=example.com#name")
    assert trojan and trojan["port"] == 8443
    vmess_raw = base64.b64encode(
        json.dumps({"add": "1.1.1.1", "port": "2053", "ps": "a", "tls": "tls", "sni": "example.com"}).encode()
    ).decode()
    vmess = parse_link(f"vmess://{vmess_raw}")
    assert vmess and vmess["port"] == 2053 and vmess["security"] == "tls"
    blob = base64.b64encode(b"vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=none#a\n").decode()
    assert extract_links(blob)[0].startswith("vless://")
    assert parse_link("vless://u@127.0.0.1:443") is None
    assert parse_link("trojan://s@10.1.1.1:443") is None


def write_outputs(links: list[str]) -> None:
    plain = "\n".join(links) + "\n"
    encoded = base64.b64encode(plain.encode("utf-8")).decode("ascii")
    with open("good_configs.txt", "w", encoding="utf-8") as handle:
        handle.write(plain)
    with open("sub.txt", "w", encoding="utf-8") as handle:
        handle.write(encoded + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a v2rayN subscription")
    parser.add_argument("--threads", type=int, default=30)
    parser.add_argument("--limit", type=int, default=200, help="how many unique nodes to probe")
    parser.add_argument("--keep", type=int, default=60, help="how many working nodes to publish")
    parser.add_argument("--max-latency", type=int, default=900)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--all", action="store_true", help="probe a larger batch")
    args = parser.parse_args()

    if args.all:
        args.limit = max(args.limit, 400)
        args.keep = max(args.keep, 80)

    if args.self_test:
        self_test()
        log("self-test ok")
        return 0

    links: list[str] = []
    for url in SOURCES:
        try:
            got = extract_links(fetch(url))
            log(f"ok  {len(got):5d}  {url}")
            links.extend(got)
        except Exception as exc:
            log(f"fail {url} ({exc.__class__.__name__})")

    configs: list[dict] = []
    seen: set[str] = set()
    pool_cap = max(args.limit, 1)
    for link in links:
        cfg = parse_link(link)
        if not cfg:
            continue
        key = canonical(cfg)
        if key in seen:
            continue
        seen.add(key)
        configs.append(cfg)
        if len(configs) >= pool_cap:
            break

    log(f"unique nodes to probe: {len(configs)}")
    if not configs:
        log("no configs parsed; leaving existing files untouched")
        return 0

    good: list[tuple[float, str]] = []
    workers = max(1, min(args.threads, 60))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe, cfg): cfg for cfg in configs}
        done = 0
        total = len(futures)
        for future in as_completed(futures):
            done += 1
            cfg = futures[future]
            try:
                ok, latency = future.result()
            except Exception:
                ok, latency = False, 9999.0
            if ok and latency <= args.max_latency:
                good.append((latency, cfg["link"]))
            if done % 40 == 0 or done == total:
                log(f"probed {done}/{total}  alive {len(good)}")

    good.sort(key=lambda item: item[0])
    picked = [link for _, link in good[: max(args.keep, 1)]]
    if not picked:
        log("no working nodes; leaving existing files untouched")
        return 0

    write_outputs(picked)
    log(f"wrote {len(picked)} nodes, fastest {good[0][0]:.0f} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
