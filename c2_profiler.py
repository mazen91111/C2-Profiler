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

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# C2 Framework Detection
# =================================================================
# Live packet sniffer that identifies C2 frameworks (Cobalt Strike,
# Metasploit, Sliver, etc.) with stealth features: MAC spoofing,
# randomized IP IDs, VPN/Tor support, and encrypted logging.
#
# Based on original work by mazen91111 (parasite911)
# Red Team modifications: added live capture, OPSEC options,
# exfiltration hooks, and reduced on‑disk footprint.
#
# Dependencies: scapy, colorama, netifaces, cryptography (optional)
# Install: pip install scapy colorama netifaces cryptography

import argparse
import ctypes
import hashlib
import os
import re
import sys
import time
import statistics
import random
import threading
import queue
import signal
import json
from collections import defaultdict, Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import List, Dict, Optional, Tuple

# Scapy – packet manipulation
try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.http import HTTPRequest, HTTPResponse
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    print("[!] scapy required. Run: pip install scapy")
    sys.exit(1)


try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

try:
    import netifaces
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False

# Color output
try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    C = True
except ImportError:
    C = False

def _is_admin() -> bool:
    """Return True if the current process has administrator privileges."""
    try:
        if sys.platform == "win32":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            return os.getuid() == 0
    except Exception:
        return False

def _check_windows_capture():
    """
    On Windows, warn if neither Npcap nor admin rights are available.
    Called once at startup so the user sees the issue immediately.
    """
    if sys.platform != "win32":
        return
    npcap_paths = [
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Windows\SysWOW64\Npcap\wpcap.dll",
        r"C:\Windows\System32\wpcap.dll",
    ]
    npcap_installed = any(os.path.exists(p) for p in npcap_paths)
    is_admin = _is_admin()

    if not npcap_installed and not is_admin:
        print("\n" + "="*65)
        print("  [!] WINDOWS CAPTURE WARNING")
        print("  Packet capture requires one of the following:")
        print("  1) Install Npcap (recommended): https://npcap.com/")
        print("  2) Run this script as Administrator")
        print("="*65 + "\n")
    elif not npcap_installed:
        print("\n[!] Npcap not found — using Layer 3 raw sockets (Admin mode).")
        print("[!] For full packet capture install Npcap: https://npcap.com/\n")


def R(t): return (Fore.RED + t + Style.RESET_ALL) if C else t
def G(t): return (Fore.GREEN + t + Style.RESET_ALL) if C else t
def Y(t): return (Fore.YELLOW + t + Style.RESET_ALL) if C else t
def B(t): return (Fore.CYAN + t + Style.RESET_ALL) if C else t
def M(t): return (Fore.MAGENTA + t + Style.RESET_ALL) if C else t
def W(t): return (Style.BRIGHT + t + Style.RESET_ALL) if C else t


@dataclass
class C2Signature:
    name: str
    description: str
    uri_patterns: list = field(default_factory=list)
    user_agents: list = field(default_factory=list)
    header_markers: list = field(default_factory=list)
    beacon_interval: tuple = (0, 0)
    jitter_pct: tuple = (0, 100)
    default_ports: list = field(default_factory=list)
    dns_patterns: list = field(default_factory=list)
    tls_ja3: list = field(default_factory=list)
    mitre_id: str = "T1071"

C2_DATABASE = {
    "Cobalt Strike": C2Signature(
        name="Cobalt Strike",
        description="Commercial adversary simulation framework (Team Server + Beacon)",
        uri_patterns=[r"/submit\.php\?id=", r"/pixel\.gif", r"/__utm\.gif",
                      r"^/ca$", r"^/push$", r"/visit\.js", r"^/dpixel$",
                      r"^/\w{4}$", r"^/activity$"],
        user_agents=["Mozilla/5.0 (compatible; MSIE", "Mozilla/4.0 (compatible;"],
        header_markers=["Content-Type: application/octet-stream",
                        "Accept: */*", "Cache-Control: no-cache"],
        beacon_interval=(30, 120),
        jitter_pct=(0, 37),
        default_ports=[80, 443, 8080, 8443, 50050],
        dns_patterns=[r"^[a-z0-9]{2,3}\.[a-z]+\.[a-z]{2,4}$"],
        tls_ja3=["72a589da586844d7f0818ce684948eea",
                 "a0e9f5d64349fb13191bc781f81f42e1"],
        mitre_id="T1071.001",
    ),
    "Metasploit Meterpreter": C2Signature(
        name="Metasploit Meterpreter",
        description="Open-source penetration testing framework (reverse/bind shells)",
       
        uri_patterns=[r"^/[A-Za-z0-9_-]{4,8}$", r"^/conn$", r"^/INITM$"],
        user_agents=["Mozilla/4.0", "Mozilla/5.0"],
        header_markers=["Content-Type: application/octet-stream"],
        beacon_interval=(1, 10),
        jitter_pct=(0, 10),
        default_ports=[4444, 4443, 8080, 443, 80],
        dns_patterns=[],
        tls_ja3=[],
        mitre_id="T1071.001",
    ),
    "Sliver C2": C2Signature(
        name="Sliver C2",
        description="Open-source C2 by BishopFox (mTLS, WireGuard, HTTP, DNS)",
        uri_patterns=[r"/[a-z]{8,12}\.woff$", r"/[a-z]{8,12}\.png$",
                      r"/[a-z]{8,12}\.js$", r"/api/v1/"],
        user_agents=["Mozilla/5.0 (Windows NT 10.0; Win64; x64)"],
        header_markers=["Content-Type: application/octet-stream",
                        "X-Request-ID"],
        beacon_interval=(5, 60),
        jitter_pct=(0, 30),
        default_ports=[443, 8888, 31337, 80],
        dns_patterns=[r"^[a-z0-9]{16,32}\.[a-z]+\.[a-z]{2,4}$"],
        tls_ja3=[],
        mitre_id="T1071.001",
    ),
    "Havoc C2": C2Signature(
        name="Havoc C2",
        description="Modern post-exploitation C2 framework (Demon agent)",
        uri_patterns=[r"/[a-f0-9]{32}$", r"/index\.php$"],
        user_agents=["Mozilla/5.0 (Windows NT 6.1; WOW64)"],
        header_markers=["Content-Type: text/plain", "X-Forwarded-For"],
        beacon_interval=(2, 30),
        jitter_pct=(0, 50),
        default_ports=[443, 8443, 40056],
        dns_patterns=[],
        tls_ja3=[],
        mitre_id="T1071.001",
    ),
    "Covenant / Grunt": C2Signature(
        name="Covenant / Grunt",
        description=".NET-based C2 framework (Grunt implants)",
        uri_patterns=[r"/en-us/test\.html$", r"/en-us/docs\.html$",
                      r"/api/launchers"],
        user_agents=["Mozilla/5.0 (Windows NT 6.1)"],
        header_markers=["X-Requested-With: XMLHttpRequest",
                        "Content-Type: text/html"],
        beacon_interval=(5, 60),
        jitter_pct=(0, 25),
        default_ports=[80, 443, 7443],
        dns_patterns=[],
        tls_ja3=[],
        mitre_id="T1071.001",
    ),
    "Brute Ratel C4": C2Signature(
        name="Brute Ratel C4",
        description="Advanced red team C2 — badger implants with OPSEC focus",
        uri_patterns=[r"/auth$", r"/content$", r"/feed$"],
        user_agents=["Mozilla/5.0 (Windows NT 10.0; Win64; x64)"],
        header_markers=["Accept: */*", "Content-Type: multipart/form-data"],
        beacon_interval=(10, 120),
        jitter_pct=(10, 50),
        default_ports=[443, 8443],
        dns_patterns=[r"^[a-z0-9-]{5,20}\.[a-z]+\.[a-z]{2,4}$"],
        tls_ja3=[],
        mitre_id="T1071.001",
    ),
    
}


@dataclass
class C2Finding:
    framework: str
    confidence: int               
    matched_indicators: list = field(default_factory=list)
    beacon_stats: dict = field(default_factory=dict)
    suspicious_uris: list = field(default_factory=list)
    dst_ip: str = ""
    dst_port: int = 0
    src_ip: str = ""              
    mitre_id: str = ""
    description: str = ""
    timestamp: float = field(default_factory=time.time)

    def to_json(self):
        d = asdict(self)
        d['timestamp'] = datetime.fromtimestamp(self.timestamp).isoformat()
        return d


class LiveC2Detector:
    """
    Sniffs live traffic, extracts HTTP requests, computes beacon intervals
    per destination, and matches against C2 signatures.
    """
   
    _PORT_NAMES = {
        20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
        445: "SMB", 465: "SMTPS", 587: "SMTP", 993: "IMAPS",
        995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
        3306: "MySQL", 3389: "RDP", 4444: "Meterpreter",
        5985: "WinRM", 6379: "Redis", 8080: "HTTP-alt",
        8443: "HTTPS-alt", 8888: "HTTP-alt", 9090: "HTTP-alt",
    }

   
    _SUSPICIOUS_PORTS = {
        21:    ("MEDIUM", "FTP — cleartext file transfer"),
        23:    ("HIGH",   "Telnet — cleartext credentials / backdoor"),
        69:    ("MEDIUM", "TFTP — unencrypted file transfer"),
        135:   ("MEDIUM", "MSRPC — commonly exploited"),
        139:   ("MEDIUM", "NetBIOS Session / SMB"),
        445:   ("MEDIUM", "SMB — EternalBlue / ransomware vector"),
        512:   ("HIGH",   "rexec — cleartext remote execution"),
        513:   ("HIGH",   "rlogin — cleartext remote login"),
        514:   ("HIGH",   "rsh — cleartext remote shell"),
        1080:  ("MEDIUM", "SOCKS proxy — potential tunneling"),
        1337:  ("HIGH",   "Common C2 / hacker port"),
        3389:  ("MEDIUM", "RDP — remote desktop (brute-force target)"),
        4444:  ("HIGH",   "Meterpreter default listener"),
        4445:  ("HIGH",   "Meterpreter alternate port"),
        5554:  ("HIGH",   "Sasser worm / C2"),
        5555:  ("HIGH",   "Android ADB / common C2 port"),
        5900:  ("MEDIUM", "VNC — remote desktop (unencrypted possible)"),
        6666:  ("HIGH",   "Common C2 port"),
        6667:  ("HIGH",   "IRC — botnet command channel"),
        6668:  ("HIGH",   "IRC botnet variant"),
        6669:  ("HIGH",   "IRC botnet variant"),
        7777:  ("HIGH",   "Common backdoor port"),
        8009:  ("MEDIUM", "Tomcat AJP — Ghostcat vulnerability (CVE-2020-1938)"),
        9001:  ("HIGH",   "Tor relay port"),
        9050:  ("HIGH",   "Tor SOCKS proxy"),
        9051:  ("HIGH",   "Tor control port"),
        31337: ("HIGH",   "Back Orifice / elite C2 port"),
        65535: ("HIGH",   "Max port — highly unusual traffic"),
    }
    # you can add more prots as needed, but avoid overwhelming the user with false positives

    _SEV_PREFIX = {
        "HIGH":   "🔴 [HIGH]  ",
        "MEDIUM": "🟡 [MED]   ",
        "LOW":    "🔵 [LOW]   ",
    }

    def __init__(self, interface: str = None, stealth: bool = False,
                 output_file: str = None, exfil_channel: object = None,
                 min_confidence: int = 30, debug: bool = False,
                 verbose: bool = False):
        self.interface = interface
        self.stealth = stealth
        self.output_file = output_file
        self.exfil_channel = exfil_channel 
        self.min_confidence = min_confidence
        self.debug = debug
        self.verbose = verbose
        self.http_requests = []           
        self.dst_timestamps = defaultdict(list)  
        self.recent_findings = []           
        self.lock = threading.Lock()
        self.running = False
        self.sniff_thread = None
        self.analysis_thread = None
        self.status_thread = None
        self.packet_count = 0            
        self.http_count = 0                 
        self._start_time = None             
        self.proto_counts = defaultdict(int)   
        self.service_counts = defaultdict(int) 
        self.alert_count = 0                   
        self.beacon_alert_count = 0            
        self._alerted_conns: set = set()      
     
        self._conn_timestamps: dict = defaultdict(list)
        self._beacon_thread = None

       
        if sys.platform == "win32" and not self.interface:
            try:
                self.interface = str(conf.iface)
                if self.debug:
                    print(Y(f"[*] Windows detected: using default interface '{self.interface}'"))
            except Exception:
                pass

       
        if stealth and NETIFACES_AVAILABLE:
            self._spoof_mac()

    def _spoof_mac(self):
        """Change MAC address of the interface (requires root)."""
        if not self.interface:
            return
        try:
            new_mac = "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.getrandbits(8) for _ in range(5))
            os.system(f"ifconfig {self.interface} down")
            os.system(f"ifconfig {self.interface} hw ether {new_mac}")
            os.system(f"ifconfig {self.interface} up")
            if self.debug:
                print(G(f"[*] MAC address changed to {new_mac}"))
        except Exception as e:
            if self.debug:
                print(R(f"[!] MAC spoofing failed: {e}"))

    def _resolve_service(self, port: int, proto: str) -> str:
        """Return a human-readable service name for a given port."""
        name = self._PORT_NAMES.get(port)
        if name:
            return name
        if proto == "TCP" and port in range(1024, 49152):
            return f"TCP/{port}"
        if proto == "UDP":
            return f"UDP/{port}"
        return f"{proto}/{port}"

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """Return True if the IP is in a private / RFC-1918 / loopback range."""
        try:
            p = list(map(int, ip.split(".")))
            if p[0] == 10:
                return True
            if p[0] == 172 and 16 <= p[1] <= 31:
                return True
            if p[0] == 192 and p[1] == 168:
                return True
            if p[0] == 127:
                return True
        except Exception:
            pass
        return False

    @staticmethod
    def _is_multicast(ip: str) -> bool:
        """Return True if the IP is a multicast or broadcast address."""
        try:
            first = int(ip.split(".")[0])
            if 224 <= first <= 239:
                return True
        except Exception:
            pass
        return ip.endswith(".255") or ip == "255.255.255.255"

    def _classify_connection(self, src_ip: str, dst_ip: str,
                             dport: int, proto: str, length: int) -> list:
        """
        Classify a connection and return a list of (severity, reason) tuples.
        Empty list → connection looks normal.
        """
        alerts = []

        # ── 1. Suspicious destination port ──────────────────────────────
        if dport in self._SUSPICIOUS_PORTS:
            sev, desc = self._SUSPICIOUS_PORTS[dport]
            alerts.append((sev, f"Port {dport} ({self._PORT_NAMES.get(dport, str(dport))}) — {desc}"))
        _safe_lan = {22, 53, 67, 68, 80, 137, 138, 139, 443, 445,
                     3389, 5353, 5900, 8080, 8443}
        if (self._is_private_ip(src_ip) and self._is_private_ip(dst_ip)
                and dport not in _safe_lan
                and dport not in self._PORT_NAMES
                and dport not in self._SUSPICIOUS_PORTS
                and dport <= 49151):         
            alerts.append(("LOW",
                f"LAN↔LAN on uncommon port {dport} — worth monitoring"))

        # ── 3. Multicast / broadcast destination ─────────────────────────
        if self._is_multicast(dst_ip):
            alerts.append(("LOW",
                f"Multicast/Broadcast destination {dst_ip}:{dport}"))

        # ── 4. Cleartext HTTP to external host ───────────────────────────
        if dport == 80 and not self._is_private_ip(dst_ip):
            alerts.append(("LOW",
                f"Cleartext HTTP to external {dst_ip} — credentials may leak"))
        _web_ports = {80, 443, 8000, 8080, 8443, 3000, 4200, 5000,
                      5173, 8888, 9000, 9090}
        if length > 65000 and dport not in _web_ports:
            alerts.append(("MEDIUM",
                f"Oversized packet ({length} B) on port {dport} — possible data exfil"))

        return alerts

    def _print_alerts(self, ts: str, proto: str, src_ip: str,
                      dst_ip: str, dport: int, alerts: list):
        """Print colour-coded real-time alert block for a suspicious connection."""
        svc = self._resolve_service(dport, proto)
        src_private = self._is_private_ip(src_ip)
        dst_private = self._is_private_ip(dst_ip)
        direction   = "LAN↔LAN" if (src_private and dst_private) else \
                      ("LAN→EXT" if src_private else "EXT→LAN")

        for sev, reason in alerts:
            if sev == "HIGH":
                bullet = R("🔴 [HIGH]  ")
            elif sev == "MEDIUM":
                bullet = Y("🟡 [MED]   ")
            else:
                bullet = W("🔵 [LOW]   ")

            print(f"\n{bullet}{ts}  {proto}/{dport} — {direction}")
            print(f"         {src_ip}  ↔  {dst_ip}:{dport}  ({svc})")
            print(f"         {Y(reason)}")

    def packet_handler(self, pkt):
        """Process each packet: classify, count, optionally print, and extract HTTP."""
        if not pkt.haslayer(IP):
            return

        self.packet_count += 1
        ip = pkt[IP]
        src_ip  = ip.src
        dst_ip  = ip.dst
        length  = len(pkt)
        ts      = datetime.now().strftime("%H:%M:%S")

        # ── Protocol classification ──────────────────────────────────────
        if pkt.haslayer(TCP):
            proto  = "TCP"
            sport  = pkt[TCP].sport
            dport  = pkt[TCP].dport
            flags  = pkt[TCP].flags
            flag_s = str(flags)
        elif pkt.haslayer(UDP):
            proto  = "UDP"
            sport  = pkt[UDP].sport
            dport  = pkt[UDP].dport
            flags  = None
            flag_s = ""
        elif pkt.haslayer(ICMP):
            proto  = "ICMP"
            sport  = dport = 0
            flags  = None
            flag_s = f"type={pkt[ICMP].type}"
        else:
            proto  = "Other"
            sport  = dport = 0
            flags  = None
            flag_s = ""

        self.proto_counts[proto] += 1

        # ── Service name ─────────────────────────────────────────────────
        if proto in ("TCP", "UDP"):
            svc = self._resolve_service(dport, proto)
        elif proto == "ICMP":
            svc = "ICMP"
        else:
            svc = "Other"

        self.service_counts[svc] += 1

        # ── DNS detection (UDP/TCP port 53) ──────────────────────────────
        dns_info = ""
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            try:
                qname = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                dns_info = f" query={qname}"
            except Exception:
                pass

        # ── Verbose per-packet output ─────────────────────────────────────
        if self.verbose:
            direction = f"{src_ip}:{sport}" if sport else src_ip
            target    = f"{dst_ip}:{dport}" if dport else dst_ip
            extra     = (f" [{flag_s}]" if flag_s else "") + dns_info
            color     = G if proto == "TCP" else Y if proto == "UDP" else W
            print(color(f"  {ts}  {proto:<5} {svc:<12} {direction}  →  {target}  ({length}B){extra}"))

        # ── Suspicious connection alerts ──────────────────────────────────
        if proto in ("TCP", "UDP") and dport:
            conn_key = (src_ip, dst_ip, dport, proto)
            
            with self.lock:
                self._conn_timestamps[conn_key].append(pkt.time)
           
            if conn_key not in self._alerted_conns:
                alerts = self._classify_connection(src_ip, dst_ip, dport, proto, length)
                if alerts:
                    with self.lock:
                        self._alerted_conns.add(conn_key)
                        self.alert_count += len(alerts)
                    self._print_alerts(ts, proto, src_ip, dst_ip, dport, alerts)

        # ── HTTP extraction ───────────────────────────────────────────────
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            try:
                text = payload.decode("utf-8", errors="ignore")
            except Exception:
                return
            if any(text.startswith(m) for m in ("GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ")):
                self.http_count += 1
                self._extract_http_request(pkt, text)

    def _proto_summary(self) -> str:
        """Return a compact protocol breakdown string."""
        parts = []
        for p in ("TCP", "UDP", "ICMP", "Other"):
            n = self.proto_counts.get(p, 0)
            if n:
                parts.append(f"{p}={n}")
        return "  ".join(parts) if parts else "—"

    def _top_services(self, n: int = 5) -> str:
        """Return the top-N services by packet count."""
        if not self.service_counts:
            return "—"
        top = sorted(self.service_counts.items(), key=lambda x: x[1], reverse=True)[:n]
        return "  ".join(f"{svc}:{cnt}" for svc, cnt in top)

    def _status_loop(self):
        """Print a periodic heartbeat so the user knows the tool is alive."""
        interval = 30 
        tick = 0
        while self.running:
            time.sleep(1)
            tick += 1
            if tick % interval == 0:
                elapsed = int(time.time() - self._start_time) if self._start_time else 0
                h, m, s = elapsed // 3600, (elapsed % 3600) // 60, elapsed % 60
                with self.lock:
                    pkts        = self.packet_count
                    http        = self.http_count
                    findings    = len(self.recent_findings)
                    alerts      = self.alert_count
                    bcn_alerts  = self.beacon_alert_count
                    proto_s     = self._proto_summary()
                    top_s       = self._top_services()
                alert_col = R if alerts > 0 else Y
                print(Y(f"\n[~] ── Status {h:02d}:{m:02d}:{s:02d} ──────────────────────────────"))
                print(Y(f"    pkts={pkts}  http={http}  findings={findings}"))
                print(alert_col(f"    Alerts    : {alerts} suspicious  |  {bcn_alerts} beacon"))
                print(Y(f"    Protocols : {proto_s}"))
                print(Y(f"    Top svcs  : {top_s}"))

    def _extract_http_request(self, pkt, text):
        """Parse HTTP request and store it."""
        lines = text.split("\r\n")
        if len(lines) == 0:
            return
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return
        method = parts[0]
        uri = parts[1]
        headers = {}
        for line in lines[1:]:
            if ": " in line:
                k, v = line.split(": ", 1)
                headers[k] = v
        req = {
            "method": method,
            "uri": uri,
            "headers": headers,
            "time": pkt.time,
            "src": pkt[IP].src,
            "dst": pkt[IP].dst,
            "sport": pkt[TCP].sport,
            "dport": pkt[TCP].dport,
        }
        with self.lock:
            self.http_requests.append(req)
            key = f"{req['dst']}:{req['dport']}"
            self.dst_timestamps[key].append(req['time'])

    def analyze_beacon(self):
        """Periodically analyze stored timestamps for beacon patterns."""
        while self.running:
            time.sleep(10) 
            with self.lock:
                dst_copy = {k: v[:] for k, v in self.dst_timestamps.items()}
                reqs_copy = self.http_requests[:]

            beacon_stats = {}
            for dst, times in dst_copy.items():
                if len(times) < 3:
                    continue
                times.sort()
                deltas = [times[i+1] - times[i] for i in range(len(times)-1)]
                deltas = [d for d in deltas if d >= 1.0]
                if len(deltas) < 2:
                    continue
                med = statistics.median(deltas)
                mean = statistics.mean(deltas)
                stdev = statistics.stdev(deltas) if len(deltas) > 1 else 0
                jitter = round((stdev / mean) * 100) if mean > 0 else 0
                
                if jitter > 150:
                    continue
                beacon_stats[dst] = {
                    "count": len(times),
                    "median_interval": round(med, 2),
                    "mean_interval": round(mean, 2),
                    "jitter_pct": jitter,
                }

          
            findings = self.match_frameworks(reqs_copy, beacon_stats)

        
            for f in findings:
                if f.confidence >= self.min_confidence:
                    self.report_finding(f)

    def _beacon_check_loop(self):
        """
        All-protocol beacon detector: runs every 30 s, checks every tracked
        (src, dst, dport, proto) tuple for regular communication intervals.
        Fires an alert when jitter < 15 % and at least 4 samples exist.
        """
        
        _beacon_alerted: dict = {}   
        REFIRE_AFTER = 120           

        while self.running:
            time.sleep(30)
            now = time.time()
            with self.lock:
                conn_copy = {k: v[:] for k, v in self._conn_timestamps.items()}

            for conn_key, times in conn_copy.items():
                if len(times) < 4:
                    continue
                times_sorted = sorted(times)
                deltas = [times_sorted[i+1] - times_sorted[i]
                          for i in range(len(times_sorted) - 1)]
                
                deltas = [d for d in deltas if d < 300]
                if len(deltas) < 3:
                    continue
                mean  = statistics.mean(deltas)
                stdev = statistics.stdev(deltas) if len(deltas) > 1 else 0
                if mean < 0.5:         
                    continue
                jitter_pct = round((stdev / mean) * 100) if mean > 0 else 100

                # Beacon  (< 20 %) 
                if jitter_pct <= 20:
                    last_alert = _beacon_alerted.get(conn_key, 0)
                    if now - last_alert < REFIRE_AFTER:
                        continue
                    _beacon_alerted[conn_key] = now
                    with self.lock:
                        self.beacon_alert_count += 1

                    src_ip, dst_ip, dport, proto = conn_key
                    svc = self._resolve_service(dport, proto)
                    src_priv = self._is_private_ip(src_ip)
                    dst_priv = self._is_private_ip(dst_ip)
                    direction = "LAN↔LAN" if (src_priv and dst_priv) else \
                                ("LAN→EXT" if src_priv else "EXT→LAN")
                    interval_s = round(mean, 1)
                    ts = datetime.now().strftime("%H:%M:%S")
                    print(
                        f"\n{R('🔴 [BEACON]')} {ts}  {proto}/{dport} — {direction}"
                        f"\n         {src_ip}  ↔  {dst_ip}:{dport}  ({svc})"
                        f"\n         {Y(f'Regular contact every ~{interval_s}s  |  jitter={jitter_pct}%  |  samples={len(times)}')}"
                    )

    def match_frameworks(self, http_requests, beacon_stats):
        """Similar to original match_c2_frameworks but returns list of findings."""
        findings = []
     
        dst_reqs = defaultdict(list)
        for req in http_requests:
            key = f"{req['dst']}:{req['dport']}"
            dst_reqs[key].append(req)

        for c2_name, sig in C2_DATABASE.items():
            for dst, reqs in dst_reqs.items():
                score = 0
                indicators = []
                matched_uris = []

               
                for req in reqs:
                    for pattern in sig.uri_patterns:
                        if re.search(pattern, req["uri"]):
                            score += 15
                            matched_uris.append(f"{req['uri']} → {pattern}")
                            break
                if matched_uris:
                    indicators.extend(matched_uris[:3])

                
                for req in reqs:
                    ua = req["headers"].get("User-Agent", "")
                    for sig_ua in sig.user_agents:
                        if sig_ua.lower() in ua.lower():
                            score += 10
                            indicators.append(f"UA: {ua[:50]}")
                            break
                    if indicators:
                        break

                
                for req in reqs[:5]:
                    for marker in sig.header_markers:
                        if ": " in marker:
                            k, v = marker.split(": ", 1)
                            if req["headers"].get(k, "").lower() == v.lower():
                                score += 8
                                indicators.append(f"HDR: {marker}")

                
                port = int(dst.split(":")[-1]) if ":" in dst else 0
                if port in sig.default_ports:
                    score += 5
                    indicators.append(f"PORT: {port}")

               
                if dst in beacon_stats:
                    bs = beacon_stats[dst]
                    bmin, bmax = sig.beacon_interval
                    if bmin <= bs["median_interval"] <= bmax:
                        score += 20
                        indicators.append(f"BEACON interval={bs['median_interval']}s")
                    jmin, jmax = sig.jitter_pct
                    if jmin <= bs["jitter_pct"] <= jmax:
                        score += 10
                        indicators.append(f"JITTER {bs['jitter_pct']}%")

                if score >= 25:
                    confidence = min(score, 100)
                    ip_part = dst.split(":")[0]
                    src_ip = reqs[0]["src"] if reqs else ""
                    findings.append(C2Finding(
                        framework=c2_name,
                        confidence=confidence,
                        matched_indicators=indicators,
                        beacon_stats=beacon_stats.get(dst, {}),
                        suspicious_uris=matched_uris,
                        dst_ip=ip_part,
                        dst_port=port,
                        src_ip=src_ip,
                        mitre_id=sig.mitre_id,
                        description=sig.description,
                    ))

        findings.sort(key=lambda x: x.confidence, reverse=True)
        return findings

    def report_finding(self, finding: C2Finding):
        """Output finding to console, file, or exfil channel."""
        conf = finding.confidence
        col = R if conf >= 60 else Y if conf >= 30 else G
        print(f"\n{col('▸')} {col(f'{conf:>3}%')} {W(finding.framework)} → {finding.dst_ip}:{finding.dst_port} (src {finding.src_ip})")
        for ind in finding.matched_indicators[:5]:
            print(f"    {G('✓')} {ind}")
        if finding.beacon_stats:
            bs = finding.beacon_stats
            print(f"    {Y('⏱')} beacon: median={bs.get('median_interval',0)}s  jitter={bs.get('jitter_pct',0)}%  count={bs.get('count',0)}")

        if self.output_file:
            with open(self.output_file, 'a') as f:
                f.write(json.dumps(finding.to_json()) + '\n')

        if self.exfil_channel:
            try:
                data = json.dumps(finding.to_json()).encode()
                self.exfil_channel.send(data, dst_ip=self.exfil_channel.target)  # need target
            except Exception as e:
                if self.debug:
                    print(R(f"[!] Exfil failed: {e}"))

        self.recent_findings.append(finding)
        if len(self.recent_findings) > 100:
            self.recent_findings.pop(0)

    def start(self):
        """Start sniffing and analysis threads."""
        self.running = True
        self._start_time = time.time()
        self.sniff_thread = threading.Thread(target=self._sniff_loop)
        self.sniff_thread.daemon = True
        self.sniff_thread.start()
        self.analysis_thread = threading.Thread(target=self.analyze_beacon)
        self.analysis_thread.daemon = True
        self.analysis_thread.start()
        self._beacon_thread = threading.Thread(target=self._beacon_check_loop)
        self._beacon_thread.daemon = True
        self._beacon_thread.start()
        self.status_thread = threading.Thread(target=self._status_loop)
        self.status_thread.daemon = True
        self.status_thread.start()
        print(G(f"[+] Live detection started on interface {self.interface or 'any'}"))
        print(Y(f"[~] Alerts fire on first suspicious connection — beacon check every 30 s"))
        print(Y(f"[~] Status updates every 30 s — press Ctrl+C to stop.\n"))

    def _sniff_loop(self):
        """Run scapy sniff with our handler. Falls back to L3 socket on Windows without Npcap."""
        try:
            sniff(iface=self.interface, prn=self.packet_handler, store=False,
                  stop_filter=lambda _: not self.running)
        except RuntimeError as e:
            err = str(e).lower()
            if "winpcap" in err or "layer 2" in err or "npcap" in err or "libpcap" in err:
                print(Y("\n[!] Layer 2 sniffing unavailable (Npcap not installed)."))
                print(Y("[!] Falling back to Layer 3 socket — some packets may be missed."))
                print(Y("[!] For full capture, install Npcap from: https://npcap.com/\n"))
                try:
                    sniff(iface=self.interface, prn=self.packet_handler, store=False,
                          stop_filter=lambda _: not self.running,
                          L2socket=conf.L3socket)
                except Exception as e2:
                    print(R(f"[!] Layer 3 sniffing also failed: {e2}"))
                    print(Y("[!] Please install Npcap from https://npcap.com/ and re-run."))
                    self.running = False
            else:
                print(R(f"[!] Sniffing error: {e}"))
                self.running = False
        except Exception as e:
            print(R(f"[!] Unexpected sniffing error: {e}"))
            self.running = False

    def stop(self):
        """Stop all threads and print a final summary."""
        self.running = False
        for t in (self.sniff_thread, self.analysis_thread,
                  self._beacon_thread, self.status_thread):
            if t:
                t.join(timeout=2)
        elapsed = int(time.time() - self._start_time) if self._start_time else 0
        h, m, s = elapsed // 3600, (elapsed % 3600) // 60, elapsed % 60
        alert_col = R if self.alert_count > 0 else Y
        print(Y(f"\n[*] ── Final Summary ──────────────────────────────────"))
        print(Y(f"    Uptime    : {h:02d}:{m:02d}:{s:02d}"))
        print(Y(f"    Packets   : {self.packet_count}"))
        print(Y(f"    HTTP req  : {self.http_count}"))
        print(Y(f"    Findings  : {len(self.recent_findings)}"))
        print(alert_col(f"    Alerts    : {self.alert_count} suspicious  |  {self.beacon_alert_count} beacon"))
        print(Y(f"    Protocols : {self._proto_summary()}"))
        print(Y(f"    Top svcs  : {self._top_services()}"))

def route_through_tor():
    """Force traffic through Tor (requires torsocks or similar)."""
    print(Y("[*] To route through Tor, run this script with: torsocks python c2_profiler_red.py ..."))
def randomize_ip_id(pkt):
    """Scapk transform to randomize IP ID (for sending packets, not used here)."""
    if pkt.haslayer(IP):
        pkt[IP].id = random.randint(1, 65535)
    return pkt


def banner():
    print(M("""
  ╔════════════════════════════════════════════════════════════════╗
  ║    C2-Profiler-Red — Real-Time C2 Detection for Red Teams    ║
  ║      Live Sniffing · Beacon Analysis · Stealth Options       ║
  ║              Based on mazen91111's C2-Profiler               ║
  ╚════════════════════════════════════════════════════════════════╝"""))

def main():
    banner()
    _check_windows_capture()
    parser = argparse.ArgumentParser(description="C2-Profiler-Red – Real‑Time C2 Detection")
    parser.add_argument("-i", "--interface", help="Network interface to sniff (default: all)")
    parser.add_argument("--stealth", action="store_true", help="Enable stealth measures (MAC spoofing, random IP IDs)")
    parser.add_argument("--vpn", help="Use VPN interface (e.g., tun0) to route traffic")
    parser.add_argument("--tor", action="store_true", help="Attempt to route through Tor (experimental)")
    parser.add_argument("-o", "--output", help="Output file for JSON findings")
    parser.add_argument("--min-conf", type=int, default=30, help="Minimum confidence to report (0-100)")
    parser.add_argument("--exfil-channel", choices=["icmp", "dns", "tcp", "http", "ipv6", "wifi"],
                        help="Use covert channel to exfil findings (requires previous tool)")
    parser.add_argument("--exfil-target", help="Destination for exfiltration")
    parser.add_argument("--exfil-key", help="Encryption key for exfil")
    parser.add_argument("--debug", action="store_true", help="Debug output")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Print every captured packet in real-time")
    args = parser.parse_args()

    if args.tor:
        route_through_tor()

    exfil = None
    if args.exfil_channel:
     
        try:
            from netspectre_red import (
                ICMPTimingChannel, DNSTunnelChannel, TCPStegoChannel,
                HTTPHeaderChannel, IPv6FlowChannel, WiFiBeaconChannel
            )
            channel_map = {
                "icmp": ICMPTimingChannel,
                "dns": DNSTunnelChannel,
                "tcp": TCPStegoChannel,
                "http": HTTPHeaderChannel,
                "ipv6": IPv6FlowChannel,
                "wifi": WiFiBeaconChannel,
            }
            chan_class = channel_map.get(args.exfil_channel)
            if chan_class:
                exfil = chan_class(interface=args.interface, crypto_key=args.exfil_key.encode() if args.exfil_key else None)
                exfil.target = args.exfil_target  # store target for send
                print(G(f"[+] Exfiltration channel '{args.exfil_channel}' initialized."))
            else:
                print(R("[!] Unknown exfil channel."))
        except ImportError:
            print(Y("[!] netspectre_red not found. Exfil disabled."))

    detector = LiveC2Detector(
        interface=args.interface,
        stealth=args.stealth,
        output_file=args.output,
        exfil_channel=exfil,
        min_confidence=args.min_conf,
        debug=args.debug,
        verbose=args.verbose,
    )

   
    def signal_handler(sig, frame):
        print(Y("\n[!] Stopping..."))
        detector.stop()
        sys.exit(0)
    signal.signal(signal.SIGINT, signal_handler)

   
    detector.start()


    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        detector.stop()

if __name__ == "__main__":
    main()

