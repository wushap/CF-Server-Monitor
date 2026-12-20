#!/usr/bin/env python3
"""
CF-Server-Monitor 三网回程路由定时采集脚本（纯标准库，零第三方依赖）。
自动读取现有 cf-probe/config.conf 中的 SERVER_ID / SECRET / WORKER_URL / CT_NODE / CU_NODE / CM_NODE，
并发执行 mtr 回程探测，识别具体中转商与三网主干线路名称并上报至 Worker /update-route。
"""

import argparse
import glob
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DEFAULT_TARGETS = {
    "ct": "gd-ct-dualstack.ip.zstaticcdn.com",
    "cu": "gd-cu-dualstack.ip.zstaticcdn.com",
    "cm": "gd-cm-dualstack.ip.zstaticcdn.com",
}

# 国内三网骨干 ASN
CN_BACKBONE_ASN = {
    "AS4809": "电信CN2",
    "AS23764": "电信CTGNet",
    "AS4134": "电信163",
    "AS9929": "联通9929",
    "AS10099": "联通CUG",
    "AS4837": "联通4837",
    "AS58807": "移动CMIN2",
    "AS58453": "移动CMI",
    "AS9808": "移动CMNET",
    "AS4538": "教育网CERNET",
    "AS7497": "科技网CSTNET",
}

# 常见国际中转 / 运营商 / 云厂商名称词典
KNOWN_ASN = {
    **CN_BACKBONE_ASN,
    "AS174": "Cogent",
    "AS3356": "Lumen",
    "AS1299": "Arelion",
    "AS2914": "NTT",
    "AS6453": "TATA",
    "AS3257": "GTT",
    "AS6762": "Sparkle",
    "AS3491": "PCCW",
    "AS6939": "HE",
    "AS6461": "Zayo",
    "AS4637": "Telstra",
    "AS2516": "KDDI",
    "AS4713": "OCN",
    "AS17676": "SoftBank",
    "AS2497": "IIJ",
    "AS9304": "HGC",
    "AS4760": "HKT",
    "AS9269": "HKBN",
    "AS7473": "Singtel",
    "AS4657": "StarHub",
    "AS3462": "HiNet",
    "AS63956": "Zenlayer",
    "AS21859": "Zenlayer",
    "AS9002": "RETN",
    "AS7018": "AT&T",
    "AS701": "Verizon",
    "AS7922": "Comcast",
    "AS3320": "DTAG",
    "AS5511": "Orange",
    "AS1273": "Vodafone",
    "AS16509": "AWS",
    "AS14618": "AWS",
    "AS31898": "Oracle",
    "AS15169": "Google",
    "AS8075": "Microsoft",
    "AS13335": "Cloudflare",
    "AS45102": "Alibaba",
    "AS132203": "Tencent",
    "AS35916": "Multacom",
    "AS20473": "Vultr",
    "AS14061": "DigitalOcean",
    "AS24940": "Hetzner",
    "AS16276": "OVH",
    "AS63949": "Akamai/Linode",
}

# 源机房自有云 ASN（不作为“第三方国际中转商”计入，仅在完整路径里展示）
ORIGIN_CLOUD_ASNS = {
    "AS16509", "AS14618", "AS31898", "AS15169", "AS8075", "AS13335",
    "AS45102", "AS132203", "AS35916", "AS20473", "AS14061", "AS24940",
    "AS16276", "AS63949",
}

# 常见省网 / 落地 IDC ASN 关键字（遇到国内主干后再出现的省网不再覆写主干）
CN_ORG_KEYWORDS = ("CHINANET", "CHINA169", "CMNET", "UNICOM", "CHINATELECOM", "CHINAMOBILE")

_asn_dns_cache = {}


def parse_cf_probe_config(path):
    cfg = {}
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                v = v[1:-1]
            cfg[k] = v
    return cfg


def find_default_config():
    candidates = [
        os.path.expanduser("~/.cf-probe/config.conf"),
        "/root/.cf-probe/config.conf",
    ] + sorted(glob.glob("/home/*/.cf-probe/config.conf"))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def query_cymru_txt_udp(domain, dns_server="1.1.1.1", timeout=2.0):
    """纯标准库最小 DNS TXT 查询，无需安装 dig/nslookup。"""
    txid = os.urandom(2)
    header = txid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    question = qname + struct.pack(">HH", 16, 1)  # QTYPE=TXT, QCLASS=IN
    packet = header + question

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (dns_server, 53))
        resp, _ = sock.recvfrom(2048)
    finally:
        sock.close()

    if len(resp) < 12 or resp[:2] != txid:
        return ""
    ancount = struct.unpack(">H", resp[6:8])[0]
    if ancount == 0:
        return ""

    # Skip question section
    idx = 12
    while idx < len(resp) and resp[idx] != 0:
        if (resp[idx] & 0xC0) == 0xC0:
            idx += 2
            break
        idx += 1 + resp[idx]
    else:
        idx += 1
    idx += 4  # QTYPE + QCLASS

    for _ in range(ancount):
        if idx >= len(resp):
            break
        if (resp[idx] & 0xC0) == 0xC0:
            idx += 2
        else:
            while idx < len(resp) and resp[idx] != 0:
                idx += 1 + resp[idx]
            idx += 1
        if idx + 10 > len(resp):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", resp[idx : idx + 10])
        idx += 10
        rdata = resp[idx : idx + rdlength]
        idx += rdlength
        if rtype == 16 and len(rdata) > 1:
            parts = []
            p = 0
            while p < len(rdata):
                ln = rdata[p]
                p += 1
                parts.append(rdata[p : p + ln].decode("utf-8", errors="replace"))
                p += ln
            return "".join(parts)
    return ""


def lookup_asn_name(asn):
    if not asn or asn == "AS???":
        return ""
    asn = asn.upper()
    if asn in KNOWN_ASN:
        return KNOWN_ASN[asn]
    if asn in _asn_dns_cache:
        return _asn_dns_cache[asn]

    name = asn
    for server in ("1.1.1.1", "8.8.8.8"):
        try:
            txt = query_cymru_txt_udp(f"{asn}.asn.cymru.com", dns_server=server, timeout=1.8)
            if "|" in txt:
                org = txt.split("|")[-1].strip()
                org = org.split(",")[0].strip()
                if org:
                    name = org[:36]
                    break
        except Exception:
            continue
    _asn_dns_cache[asn] = name
    return name


def infer_backbone_from_ip(ip_str, asn):
    if ip_str.startswith("59.43.") or asn == "AS4809":
        return "AS4809", "电信CN2"
    if ip_str.startswith("202.97.") or asn == "AS4134":
        return "AS4134", "电信163"
    if asn == "AS23764":
        return "AS23764", "电信CTGNet"
    if ip_str.startswith(("218.105.", "210.51.")) or asn == "AS9929":
        return "AS9929", "联通9929"
    if asn == "AS10099":
        return "AS10099", "联通CUG"
    if ip_str.startswith("219.158.") or asn == "AS4837":
        return "AS4837", "联通4837"
    if asn == "AS58807":
        return "AS58807", "移动CMIN2"
    if ip_str.startswith("223.120.") or asn == "AS58453":
        return "AS58453", "移动CMI"
    if ip_str.startswith(("221.183.", "221.176.")) or asn == "AS9808":
        return "AS9808", "移动CMNET"
    if asn in CN_BACKBONE_ASN:
        return asn, CN_BACKBONE_ASN[asn]
    return None, None


def resolve_target_ip(host_spec):
    host = host_spec.strip()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif ":" in host and host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    ip_str = infos[0][4][0]
    ipaddress.ip_address(ip_str)
    return ip_str


def run_mtr(mtr_bin, ip_str, count=3, max_hops=16):
    interval = "0.2" if hasattr(os, "geteuid") and os.geteuid() == 0 else "1"
    # 优先 --json；若老版本 mtr 不支持 -j，回退解析 -rw
    cmd_json = [mtr_bin, "-n", "-z", "-j", "-c", str(count), "-i", interval, "-m", str(max_hops), ip_str]
    proc = subprocess.run(cmd_json, capture_output=True, text=True, timeout=25, shell=False)
    if proc.returncode == 0 and proc.stdout.strip().startswith("{"):
        data = json.loads(proc.stdout)
        hubs = data.get("report", {}).get("hubs", [])
        parsed = []
        for h in hubs:
            hip = str(h.get("host", "???")).strip()
            asn = str(h.get("ASN", "AS???")).strip()
            if hip == "???" or not hip:
                continue
            parsed.append({
                "hop": int(h.get("count", 0)),
                "ip": hip,
                "asn": "" if asn == "AS???" else asn.upper(),
                "rtt": round(float(h.get("Avg", 0.0)), 1),
                "loss": round(float(h.get("Loss%", 0.0)), 1),
            })
        return parsed

    cmd_txt = [mtr_bin, "-n", "-z", "-r", "-w", "-c", str(count), "-i", interval, "-m", str(max_hops), ip_str]
    proc = subprocess.run(cmd_txt, capture_output=True, text=True, timeout=25, shell=False)
    parsed = []
    for line in proc.stdout.splitlines():
        m = re.match(
            r"^\s*(\d+)\.\|--\s+(AS\S+)\s+(\S+)\s+([\d.]+)%\s+\d+\s+[\d.]+\s+([\d.]+)",
            line,
        )
        if not m:
            continue
        hop, asn, hip, loss, avg = int(m.group(1)), m.group(2), m.group(3), float(m.group(4)), float(m.group(5))
        if hip == "???":
            continue
        parsed.append({
            "hop": hop,
            "ip": hip,
            "asn": "" if asn == "AS???" else asn.upper(),
            "rtt": round(avg, 1),
            "loss": round(loss, 1),
        })
    return parsed


def analyze_route(carrier, target_ip, raw_hops):
    hops = []
    as_path = []

    has_59_43 = False
    has_202_97 = False
    backbone = ""
    backbone_asn = ""
    backbone_hop_idx = None

    for item in raw_hops:
        ip_str = item["ip"]
        asn = item["asn"]
        bb_asn, bb_name = infer_backbone_from_ip(ip_str, asn)
        if ip_str.startswith("59.43.") or asn == "AS4809":
            has_59_43 = True
        if ip_str.startswith("202.97.") or asn == "AS4134":
            has_202_97 = True

        eff_asn = bb_asn or asn
        name = bb_name or lookup_asn_name(eff_asn)

        hop_rec = {
            "hop": item["hop"],
            "ip": ip_str,
            "asn": eff_asn,
            "name": name,
            "rtt": item["rtt"],
            "loss": item["loss"],
        }
        hops.append(hop_rec)

        if eff_asn and (not as_path or as_path[-1]["asn"] != eff_asn):
            as_path.append({"asn": eff_asn, "name": name or eff_asn, "rtt": item["rtt"]})

        if bb_asn and backbone_hop_idx is None:
            backbone_hop_idx = len(hops) - 1
            backbone_asn = bb_asn
            backbone = bb_name

    # 细分电信 CN2 GIA / GT
    if has_59_43:
        backbone_asn = "AS4809"
        backbone = "电信CN2 GT" if has_202_97 else "电信CN2 GIA"
        for h in hops:
            if h["asn"] == "AS4809":
                h["name"] = backbone
        for s in as_path:
            if s["asn"] == "AS4809":
                s["name"] = backbone

    # 提取进入国内主干前的国际中转商（排除源机房自有云 ASN 与内网/未知 ASN）
    pre_hops = hops[:backbone_hop_idx] if backbone_hop_idx is not None else hops
    transit_list = []
    for h in pre_hops:
        asn = h["asn"]
        if not asn or asn in ORIGIN_CLOUD_ASNS or asn in CN_BACKBONE_ASN:
            continue
        if any(kw in h["name"].upper() for kw in CN_ORG_KEYWORDS):
            continue
        if not transit_list or transit_list[-1]["asn"] != asn:
            transit_list.append({"asn": asn, "name": h["name"] or asn, "min_rtt": h["rtt"], "max_rtt": h["rtt"]})
        else:
            transit_list[-1]["min_rtt"] = min(transit_list[-1]["min_rtt"], h["rtt"])
            transit_list[-1]["max_rtt"] = max(transit_list[-1]["max_rtt"], h["rtt"])

    transit = " → ".join(t["name"] for t in transit_list[:2])
    transit_asn = transit_list[0]["asn"] if transit_list else ""

    # 绕路检测：如果在进入中国主干之前，某个国际中转内部出现 >= 80ms 的跨洲大跃迁（如日/港/新经 Cogent 绕美西）
    detour = False
    detour_reason = ""
    if pre_hops:
        prev_foreign_rtt = None
        for h in pre_hops:
            if not h["asn"] or h["asn"] in ORIGIN_CLOUD_ASNS:
                prev_foreign_rtt = h["rtt"]
                continue
            if prev_foreign_rtt is not None:
                jump = h["rtt"] - prev_foreign_rtt
                if jump >= 80.0 and h["rtt"] >= 100.0:
                    detour = True
                    detour_reason = f"{h['name']} 跨洲绕路 (+{int(round(jump))}ms)"
                    break
            prev_foreign_rtt = h["rtt"]

    # 拼装具体线路名称
    if transit and backbone:
        line = f"{transit} → {backbone}"
    elif backbone:
        if backbone in ("电信CN2 GIA", "电信CN2 GT", "电信CTGNet", "联通9929", "移动CMIN2"):
            line = backbone
        else:
            line = f"{backbone}直连"
    elif transit:
        line = transit
    elif as_path:
        line = " → ".join(s["name"] for s in as_path[:3])
    else:
        line = "未知线路"

    # 取最后有效跳或国内入口跳 RTT
    final_rtt = None
    if hops:
        final_rtt = hops[-1]["rtt"]

    return {
        "target": target_ip,
        "line": line[:80],
        "backbone": backbone,
        "backbone_asn": backbone_asn,
        "transit": transit,
        "transit_asn": transit_asn,
        "detour": detour,
        "detour_reason": detour_reason,
        "rtt": final_rtt,
        "as_path": as_path[:16],
        "hops": hops[:30],
    }


def post_route_report(worker_url, server_id, secret, routes, timeout=15):
    endpoint = re.sub(r"/update/?$", "/update-route", worker_url.rstrip("/"))
    if not endpoint.endswith("/update-route"):
        endpoint = worker_url.rstrip("/") + "/update-route"

    payload = json.dumps({
        "id": server_id,
        "secret": secret,
        "updated_at": int(time.time() * 1000),
        "routes": routes,
    }, ensure_ascii=False).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": "cfsm-route-reporter/1.0",
        },
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return resp.status, resp.read().decode("utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description="CF-Server-Monitor three-carrier return-route reporter")
    parser.add_argument("-c", "--config", help="Path to cf-probe config.conf")
    parser.add_argument("--dry-run", action="store_true", help="Probe and print result without uploading")
    args = parser.parse_args()

    cfg_path = args.config or find_default_config()
    if not cfg_path or not os.path.isfile(cfg_path):
        print("[cf-route-report] config.conf not found", file=sys.stderr)
        return 1

    mtr_bin = shutil.which("mtr")
    if not mtr_bin:
        print("[cf-route-report] mtr binary not found; please install mtr-tiny or mtr", file=sys.stderr)
        return 1

    cfg = parse_cf_probe_config(cfg_path)
    server_id = cfg.get("SERVER_ID", "").strip()
    secret = cfg.get("SECRET", "").strip()
    worker_url = cfg.get("WORKER_URL", "").strip()

    if not server_id or not secret or not worker_url:
        print("[cf-route-report] SERVER_ID / SECRET / WORKER_URL missing in config", file=sys.stderr)
        return 1

    targets = {
        "ct": cfg.get("CT_NODE", "").strip() or DEFAULT_TARGETS["ct"],
        "cu": cfg.get("CU_NODE", "").strip() or DEFAULT_TARGETS["cu"],
        "cm": cfg.get("CM_NODE", "").strip() or DEFAULT_TARGETS["cm"],
    }

    def probe_one(item):
        carrier, host_spec = item
        try:
            ip_str = resolve_target_ip(host_spec)
            raw_hops = run_mtr(mtr_bin, ip_str)
            return carrier, analyze_route(carrier, ip_str, raw_hops)
        except Exception as e:
            print(f"[cf-route-report] probe {carrier} failed: {e}", file=sys.stderr)
            return carrier, None

    routes = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for carrier, result in pool.map(probe_one, targets.items()):
            if result:
                routes[carrier] = result

    if not routes:
        print("[cf-route-report] no routes collected", file=sys.stderr)
        return 1

    summary_str = " | ".join(
        f"{k.upper()}: {v['line']}" + (" [绕路]" if v["detour"] else "") + (f" ({v['rtt']}ms)" if v["rtt"] is not None else "")
        for k, v in routes.items()
    )
    print(f"[cf-route-report] probed {server_id[:8]} -> {summary_str}")

    if args.dry_run:
        print(json.dumps(routes, ensure_ascii=False, indent=2))
        return 0

    try:
        status, body = post_route_report(worker_url, server_id, secret, routes)
        print(f"[cf-route-report] uploaded status={status} body={body[:160]}")
        return 0 if 200 <= status < 300 else 1
    except urllib.error.HTTPError as e:
        print(f"[cf-route-report] upload HTTP error status={e.code}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"[cf-route-report] upload failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
