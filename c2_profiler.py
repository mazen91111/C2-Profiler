#!/usr/bin/env python3
"""
 ██████╗██████╗       ██████╗ ██████╗  ██████╗ ███████╗██╗██╗     ███████╗██████╗
██╔════╝╚════██╗      ██╔══██╗██╔══██╗██╔═══██╗██╔════╝██║██║     ██╔════╝██╔══██╗
██║      █████╔╝█████╗██████╔╝██████╔╝██║   ██║█████╗  ██║██║     █████╗  ██████╔╝
██║     ██╔═══╝ ╚════╝██╔═══╝ ██╔══██╗██║   ██║██╔══╝  ██║██║     ██╔══╝  ██╔══██╗
╚██████╗███████╗      ██║     ██║  ██║╚██████╔╝██║     ██║███████╗███████╗██║  ██║
 ╚═════╝╚══════╝      ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝     ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝

  Command & Control Framework Fingerprinter
  ───────────────────────────────────────────
  Analyzes network traffic (PCAP) to identify and classify
  C2 framework communications: beacon intervals, URI patterns,
  JA3 fingerprints, HTTP header anomalies, and more.

  Author  : mazen91111 (parasite911)
  GitHub  : https://github.com/mazen91111
"""

import argparse
import hashlib
import os
import re
import sys
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime

try:
    from scapy.all import rdpcap, IP, TCP, UDP, DNS, Raw, conf
    conf.verb = 0
except ImportError:
    print("[!] scapy required. Run: pip install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Style, init as ci; ci(autoreset=True); C = True
except ImportError:
    C = False

def R(t): return (Fore.RED     + t + Style.RESET_ALL) if C else t
def G(t): return (Fore.GREEN   + t + Style.RESET_ALL) if C else t
def Y(t): return (Fore.YELLOW  + t + Style.RESET_ALL) if C else t
def B(t): return (Fore.CYAN    + t + Style.RESET_ALL) if C else t
def M(t): return (Fore.MAGENTA + t + Style.RESET_ALL) if C else t
def W(t): return (Style.BRIGHT + t + Style.RESET_ALL) if C else t


# ─────────────────────────────────────────────────────────────────
# C2 Framework Fingerprint Database
# ─────────────────────────────────────────────────────────────────
@dataclass
class C2Signature:
    name: str
    description: str
    uri_patterns: list     = field(default_factory=list)
    user_agents: list      = field(default_factory=list)
    header_markers: list   = field(default_factory=list)
    beacon_interval: tuple = (0, 0)          # (min_sec, max_sec) typical
    jitter_pct: tuple      = (0, 100)
    default_ports: list    = field(default_factory=list)
    dns_patterns: list     = field(default_factory=list)
    tls_ja3: list          = field(default_factory=list)
    mitre_id: str          = "T1071"


C2_DATABASE = {
    "Cobalt Strike": C2Signature(
        name            = "Cobalt Strike",
        description     = "Commercial adversary simulation framework (Team Server + Beacon)",
        uri_patterns    = [r"/submit\.php\?id=", r"/pixel\.gif", r"/__utm\.gif",
                           r"/ca$", r"/push$", r"/visit\.js", r"/dpixel$",
                           r"/\w{4}$", r"/activity$"],
        user_agents     = ["Mozilla/5.0 (compatible; MSIE", "Mozilla/4.0 (compatible;"],
        header_markers  = ["Content-Type: application/octet-stream",
                           "Accept: */*", "Cache-Control: no-cache"],
        beacon_interval = (30, 120),
        jitter_pct      = (0, 37),
        default_ports   = [80, 443, 8080, 8443, 50050],
        dns_patterns    = [r"^[a-z0-9]{2,3}\.[a-z]+\.[a-z]{2,4}$"],
        tls_ja3         = ["72a589da586844d7f0818ce684948eea",
                           "a0e9f5d64349fb13191bc781f81f42e1"],
        mitre_id        = "T1071.001",
    ),
    "Metasploit Meterpreter": C2Signature(
        name            = "Metasploit Meterpreter",
        description     = "Open-source penetration testing framework (reverse/bind shells)",
        uri_patterns    = [r"/[A-Za-z0-9_-]{4,8}$", r"/conn$", r"/INITM$"],
        user_agents     = ["Mozilla/4.0", "Mozilla/5.0"],
        header_markers  = ["Content-Type: application/octet-stream"],
        beacon_interval = (1, 10),
        jitter_pct      = (0, 10),
        default_ports   = [4444, 4443, 8080, 443, 80],
        dns_patterns    = [],
        tls_ja3         = [],
        mitre_id        = "T1071.001",
    ),
    "Sliver C2": C2Signature(
        name            = "Sliver C2",
        description     = "Open-source C2 by BishopFox (mTLS, WireGuard, HTTP, DNS)",
        uri_patterns    = [r"/[a-z]{8,12}\.woff$", r"/[a-z]{8,12}\.png$",
                           r"/[a-z]{8,12}\.js$", r"/api/v1/"],
        user_agents     = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)"],
        header_markers  = ["Content-Type: application/octet-stream",
                           "X-Request-ID"],
        beacon_interval = (5, 60),
        jitter_pct      = (0, 30),
        default_ports   = [443, 8888, 31337, 80],
        dns_patterns    = [r"^[a-z0-9]{16,32}\.[a-z]+\.[a-z]{2,4}$"],
        tls_ja3         = [],
        mitre_id        = "T1071.001",
    ),
    "Havoc C2": C2Signature(
        name            = "Havoc C2",
        description     = "Modern post-exploitation C2 framework (Demon agent)",
        uri_patterns    = [r"/[a-f0-9]{32}$", r"/index\.php$"],
        user_agents     = ["Mozilla/5.0 (Windows NT 6.1; WOW64)"],
        header_markers  = ["Content-Type: text/plain", "X-Forwarded-For"],
        beacon_interval = (2, 30),
        jitter_pct      = (0, 50),
        default_ports   = [443, 8443, 40056],
        dns_patterns    = [],
        tls_ja3         = [],
        mitre_id        = "T1071.001",
    ),
    "Covenant / Grunt": C2Signature(
        name            = "Covenant / Grunt",
        description     = ".NET-based C2 framework (Grunt implants)",
        uri_patterns    = [r"/en-us/test\.html$", r"/en-us/docs\.html$",
                           r"/api/launchers"],
        user_agents     = ["Mozilla/5.0 (Windows NT 6.1)"],
        header_markers  = ["X-Requested-With: XMLHttpRequest",
                           "Content-Type: text/html"],
        beacon_interval = (5, 60),
        jitter_pct      = (0, 25),
        default_ports   = [80, 443, 7443],
        dns_patterns    = [],
        tls_ja3         = [],
        mitre_id        = "T1071.001",
    ),
    "Brute Ratel C4": C2Signature(
        name            = "Brute Ratel C4",
        description     = "Advanced red team C2 — badger implants with OPSEC focus",
        uri_patterns    = [r"/auth$", r"/content$", r"/feed$"],
        user_agents     = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)"],
        header_markers  = ["Accept: */*", "Content-Type: multipart/form-data"],
        beacon_interval = (10, 120),
        jitter_pct      = (10, 50),
        default_ports   = [443, 8443],
        dns_patterns    = [r"^[a-z0-9-]{5,20}\.[a-z]+\.[a-z]{2,4}$"],
        tls_ja3         = [],
        mitre_id        = "T1071.001",
    ),
}


# ─────────────────────────────────────────────────────────────────
# Traffic Analysis Engine
# ─────────────────────────────────────────────────────────────────
@dataclass
class C2Finding:
    framework: str
    confidence: int        # 0-100
    matched_indicators: list = field(default_factory=list)
    beacon_stats: dict       = field(default_factory=dict)
    suspicious_uris: list    = field(default_factory=list)
    suspicious_headers: list = field(default_factory=list)
    dst_ip: str = ""
    dst_port: int = 0
    mitre_id: str = ""
    description: str = ""


def extract_http_requests(packets):
    """Extract HTTP request data from packets with Raw layer."""
    requests = []
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = pkt[Raw].load
            try:
                text = payload.decode("utf-8", errors="ignore")
            except Exception:
                continue
            if any(text.startswith(m) for m in ("GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ")):
                lines = text.split("\r\n")
                req = {"method": "", "uri": "", "headers": {}, "time": float(pkt.time),
                       "dst": pkt[IP].dst if pkt.haslayer(IP) else "",
                       "dport": pkt[TCP].dport}
                parts = lines[0].split(" ")
                if len(parts) >= 2:
                    req["method"] = parts[0]
                    req["uri"] = parts[1]
                for line in lines[1:]:
                    if ": " in line:
                        k, v = line.split(": ", 1)
                        req["headers"][k] = v
                requests.append(req)
    return requests


def detect_beacon_intervals(requests_by_dst):
    """Detect periodic beacon patterns from request timestamps per destination."""
    results = {}
    for dst, reqs in requests_by_dst.items():
        if len(reqs) < 3:
            continue
        times = sorted(r["time"] for r in reqs)
        deltas = [times[i+1] - times[i] for i in range(len(times)-1)]
        if not deltas:
            continue
        med = statistics.median(deltas)
        mean = statistics.mean(deltas)
        stdev = statistics.stdev(deltas) if len(deltas) > 1 else 0
        jitter = round((stdev / mean) * 100) if mean > 0 else 0
        results[dst] = {
            "count": len(times),
            "median_interval": round(med, 2),
            "mean_interval": round(mean, 2),
            "stdev": round(stdev, 2),
            "jitter_pct": jitter,
            "min_delta": round(min(deltas), 2),
            "max_delta": round(max(deltas), 2),
        }
    return results


def compute_ja3_simple(pkt):
    """Simplified JA3-like fingerprint from TLS Client Hello (heuristic)."""
    if not pkt.haslayer(Raw):
        return None
    raw = bytes(pkt[Raw].load)
    # TLS record: content type 22 (handshake), client hello = 0x01
    if len(raw) < 11 or raw[0] != 0x16 or raw[5] != 0x01:
        return None
    return hashlib.md5(raw[5:min(len(raw), 200)]).hexdigest()


def match_c2_frameworks(http_requests, beacon_stats, ja3_fps):
    """Score each C2 framework against observed traffic indicators."""
    findings = []

    # Group requests by destination
    dst_reqs = defaultdict(list)
    for req in http_requests:
        key = f"{req['dst']}:{req['dport']}"
        dst_reqs[key].append(req)

    for c2_name, sig in C2_DATABASE.items():
        for dst, reqs in dst_reqs.items():
            score = 0
            indicators = []

            # URI pattern matching
            matched_uris = []
            for req in reqs:
                for pattern in sig.uri_patterns:
                    if re.search(pattern, req["uri"]):
                        score += 15
                        matched_uris.append(f"URI:{req['uri']} \u2190 {pattern}")
                        break
            if matched_uris:
                indicators.extend(matched_uris[:5])

            # User-Agent matching
            for req in reqs:
                ua = req["headers"].get("User-Agent", "")
                for sig_ua in sig.user_agents:
                    if sig_ua.lower() in ua.lower():
                        score += 10
                        indicators.append(f"UA:{ua[:60]}")
                        break
                if indicators:
                    break

            # Header marker matching
            for req in reqs[:5]:
                for marker in sig.header_markers:
                    k, v = marker.split(": ", 1)
                    if req["headers"].get(k, "").lower() == v.lower():
                        score += 8
                        indicators.append(f"HDR:{marker}")

            # Port matching
            port = int(dst.split(":")[-1]) if ":" in dst else 0
            if port in sig.default_ports:
                score += 5
                indicators.append(f"PORT:{port}")

            # Beacon interval matching
            if dst in beacon_stats:
                bs = beacon_stats[dst]
                bmin, bmax = sig.beacon_interval
                if bmin <= bs["median_interval"] <= bmax:
                    score += 20
                    indicators.append(f"BEACON:median={bs['median_interval']}s")
                jmin, jmax = sig.jitter_pct
                if jmin <= bs["jitter_pct"] <= jmax:
                    score += 10
                    indicators.append(f"JITTER:{bs['jitter_pct']}%")

            # JA3 matching
            for fp in ja3_fps:
                if fp in sig.tls_ja3:
                    score += 25
                    indicators.append(f"JA3:{fp}")

            if score > 10:
                confidence = min(score, 100)
                ip_part = dst.split(":")[0]
                findings.append(C2Finding(
                    framework=c2_name,
                    confidence=confidence,
                    matched_indicators=indicators,
                    beacon_stats=beacon_stats.get(dst, {}),
                    suspicious_uris=matched_uris,
                    dst_ip=ip_part,
                    dst_port=port,
                    mitre_id=sig.mitre_id,
                    description=sig.description,
                ))

    return sorted(findings, key=lambda x: x.confidence, reverse=True)


# ─────────────────────────────────────────────────────────────────
# Report Printer
# ─────────────────────────────────────────────────────────────────
def print_report(findings, beacon_stats, total_pkts, total_http, pcap_file):
    sep  = "═" * 70
    sep2 = "─" * 70

    print(f"\n{W(sep)}")
    print(W("  📡 C2-Profiler — Command & Control Detection Report"))
    print(W(sep))
    print(f"  PCAP File     : {B(pcap_file)}")
    print(f"  Total Packets : {total_pkts:,}")
    print(f"  HTTP Requests : {total_http}")
    print(f"  Destinations  : {len(beacon_stats)}")
    print(f"  Scan Time     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # Beacon analysis
    print(f"\n  {W('[ BEACON ANALYSIS ]')}")
    print(f"  {sep2}")
    if beacon_stats:
        for dst, bs in sorted(beacon_stats.items(), key=lambda x: x[1]["count"], reverse=True)[:10]:
            jitter_col = R if bs["jitter_pct"] < 20 else Y if bs["jitter_pct"] < 50 else G
            print(f"  {B('→')} {dst:<30}  interval={Y(str(bs['median_interval'])+'s')}  "
                  f"jitter={jitter_col(str(bs['jitter_pct'])+'%')}  "
                  f"callbacks={bs['count']}")
    else:
        print("    No periodic beacon patterns detected.")

    # C2 Framework matches
    print(f"\n  {W('[ C2 FRAMEWORK IDENTIFICATION ]')}")
    print(f"  {sep2}")
    if findings:
        for f in findings[:8]:
            conf = f.confidence
            bar_len = conf // 3
            col = R if conf >= 60 else Y if conf >= 30 else G
            bar = col("█" * bar_len + "░" * (33 - bar_len))
            print(f"\n  {col(f'{conf:>3}%')}  [{bar}]  {W(f.framework)}")
            print(f"       {f.description}")
            print(f"       MITRE: {M(f.mitre_id)}  |  Target: {B(f.dst_ip)}:{f.dst_port}")
            for ind in f.matched_indicators[:6]:
                print(f"         {G('✓')} {ind}")
            if f.beacon_stats:
                bs = f.beacon_stats
                print(f"         {Y('⏱')} Beacon: median={bs.get('median_interval',0)}s  "
                      f"jitter={bs.get('jitter_pct',0)}%  callbacks={bs.get('count',0)}")
    else:
        print("    No known C2 framework signatures matched.")
        print("    Traffic may use custom/unknown C2 or may be benign.")

    print(f"\n{W(sep)}\n")


# ─────────────────────────────────────────────────────────────────
# Main Analysis Pipeline
# ─────────────────────────────────────────────────────────────────
def analyze_pcap(pcap_path, top_n=5):
    """Full analysis pipeline: load PCAP → extract → detect → report."""
    print(B(f"  [*] Loading PCAP: {pcap_path}"))
    packets = rdpcap(pcap_path)
    total_pkts = len(packets)
    print(B(f"  [*] {total_pkts:,} packets loaded"))

    # Extract HTTP requests
    print(B("  [*] Extracting HTTP requests..."))
    http_requests = extract_http_requests(packets)
    print(B(f"  [*] {len(http_requests)} HTTP requests found"))

    # Group by destination
    dst_reqs = defaultdict(list)
    for req in http_requests:
        key = f"{req['dst']}:{req['dport']}"
        dst_reqs[key].append(req)

    # Beacon detection
    print(B("  [*] Analyzing beacon intervals..."))
    beacon_stats = detect_beacon_intervals(dst_reqs)

    # JA3 fingerprints
    print(B("  [*] Computing JA3 fingerprints..."))
    ja3_fps = []
    for pkt in packets:
        if pkt.haslayer(TCP) and pkt[TCP].dport == 443:
            fp = compute_ja3_simple(pkt)
            if fp:
                ja3_fps.append(fp)

    # Match C2 frameworks
    print(B("  [*] Matching against C2 database..."))
    findings = match_c2_frameworks(http_requests, beacon_stats, ja3_fps)

    # Report
    print_report(findings, beacon_stats, total_pkts, len(http_requests), pcap_path)
    return findings


def banner():
    print(M("""
  ╔════════════════════════════════════════════════════════════════╗
  ║        C2-Profiler — C2 Framework Fingerprinter              ║
  ║      Beacon · URI · JA3 · Headers · DNS · Classification     ║
  ║      Author: mazen91111 (parasite911)  ·  Threat Intel       ║
  ╚════════════════════════════════════════════════════════════════╝"""))


def main():
    banner()
    parser = argparse.ArgumentParser(description="C2-Profiler — C2 Framework Fingerprinter")
    parser.add_argument("-f", "--file", required=True, help="PCAP file to analyze")
    parser.add_argument("--top-n", type=int, default=5, help="Top N results (default: 5)")
    parser.add_argument("--list-c2", action="store_true", help="List all known C2 signatures")
    args = parser.parse_args()

    if args.list_c2:
        sep = "═" * 70
        print(f"\n{W(sep)}")
        print(W("  📡 Known C2 Frameworks in Database"))
        print(W(sep))
        for name, sig in C2_DATABASE.items():
            print(f"  {R('●')} {W(name)}")
            print(f"    {sig.description}")
            print(f"    MITRE: {M(sig.mitre_id)}  |  Ports: {sig.default_ports}")
            print(f"    Beacon: {sig.beacon_interval[0]}-{sig.beacon_interval[1]}s  "
                  f"Jitter: {sig.jitter_pct[0]}-{sig.jitter_pct[1]}%")
            print(f"    URI patterns: {len(sig.uri_patterns)}  |  JA3: {len(sig.tls_ja3)}")
            print()
        print(W(sep))
        return

    if not os.path.isfile(args.file):
        print(R(f"  [!] File not found: {args.file}"))
        sys.exit(1)

    analyze_pcap(args.file, top_n=args.top_n)
    print(G("  [✓] C2-Profiler analysis complete.\n"))


if __name__ == "__main__":
    main()

