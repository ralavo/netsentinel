"""
NetSentinel - Cybersecurity Learning & Pentesting Dashboard
Main FastAPI application with REST endpoints and WebSocket support.
"""

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("netsentinel")

# ---------------------------------------------------------------------------
# Global state for tracking long-running operations
# ---------------------------------------------------------------------------
global_state: dict[str, Any] = {
    "active_sniffers": {},       # iface -> True
    "active_arp_spoofs": {},     # key   -> asyncio.Task
    "blocked_devices": {},       # target_ip -> {gateway_ip, interface, blocked_at}
    "traffic_monitor": None,     # asyncio.Task | None
    "captured_packets": [],      # recent captured packet summaries
}

# ---------------------------------------------------------------------------
# WebSocket connection manager
# ---------------------------------------------------------------------------

class ConnectionManager:
    """Manages active WebSocket connections and broadcasts messages."""

    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("WebSocket client connected (%d total)", len(self.active_connections))

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.remove(websocket)
        logger.info("WebSocket client disconnected (%d total)", len(self.active_connections))

    async def broadcast(self, message: dict) -> None:
        """Send a JSON message to every connected client."""
        payload = json.dumps(message)
        stale: list[WebSocket] = []
        for conn in self.active_connections:
            try:
                await conn.send_text(payload)
            except Exception:
                stale.append(conn)
        for conn in stale:
            self.active_connections.remove(conn)

    async def send_personal(self, websocket: WebSocket, message: dict) -> None:
        await websocket.send_text(json.dumps(message))


ws_manager = ConnectionManager()

# ---------------------------------------------------------------------------
# Lazy module imports (so the app can start even if scapy is missing)
# ---------------------------------------------------------------------------

def _import_module(name: str):
    """Import a sub-module from modules by name, returning None on failure."""
    try:
        import importlib
        # Try absolute import first (when running from backend/ directory)
        return importlib.import_module(f"modules.{name}")
    except Exception:
        try:
            # Fall back to relative import (when running as package)
            import importlib
            return importlib.import_module(f".modules.{name}", package="backend")
        except Exception as exc:
            logger.warning("Could not import module %s: %s", name, exc)
            return None


def _import_lessons():
    try:
        import importlib
        return importlib.import_module("learn.lessons")
    except Exception:
        try:
            import importlib
            return importlib.import_module(".learn.lessons", package="backend")
        except Exception as exc:
            logger.warning("Could not import lessons module: %s", exc)
            return None

# ---------------------------------------------------------------------------
# Pydantic request models
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    target: str = Field("", description="IP, CIDR range, or hostname")
    network: str = Field("", description="Alias for target (used by frontend)")
    ports: str = Field("1-1024", description="Port range, e.g. '22,80,443' or '1-1024'")
    scan_type: str = Field("syn", description="Scan type: syn, tcp, udp, ping")

    @property
    def effective_target(self) -> str:
        return self.target or self.network

class SnifferRequest(BaseModel):
    interface: str = Field(..., description="Network interface to capture on")
    filter_expr: str = Field("", description="BPF filter expression")
    count: int = Field(0, description="Number of packets (0 = continuous)")

class ArpRequest(BaseModel):
    target_ip: str
    interface: str = ""

class ArpSpoofRequest(BaseModel):
    target_ip: str
    gateway_ip: str
    interface: str = ""

class DnsRequest(BaseModel):
    target: str = ""
    domain: str = ""
    ip: str = ""
    record_type: str = Field("A", description="DNS record type")

    @property
    def effective_target(self) -> str:
        return self.target or self.domain or self.ip

class DnsEnumRequest(BaseModel):
    domain: str
    wordlist: Optional[str] = None

class OsintWhoisRequest(BaseModel):
    target: str = ""
    ip: str = ""

    @property
    def effective_target(self) -> str:
        return self.target or self.ip

class OsintHeadersRequest(BaseModel):
    url: str

class OsintSubdomainRequest(BaseModel):
    domain: str

class OsintEmailRequest(BaseModel):
    domain: str

class VulnBannerRequest(BaseModel):
    target: str
    port: int

class VulnCheckRequest(BaseModel):
    target: str
    ports: str = "1-1024"

class CrafterRequest(BaseModel):
    dst_ip: str
    dst_port: int = 80
    protocol: str = Field("TCP", description="TCP, UDP, ICMP")
    flags: str = Field("S", description="TCP flags string, e.g. 'S', 'SA', 'F'")
    payload: str = ""

class WifiScanRequest(BaseModel):
    interface: str = ""

class PasswordHashRequest(BaseModel):
    hash_value: str = ""
    hash: str = ""

    @property
    def effective_hash(self) -> str:
        return self.hash_value or self.hash

class PasswordStrengthRequest(BaseModel):
    password: str

class LessonRequest(BaseModel):
    module: str

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ok(data: Any = None, learn: str = "", code: str = "") -> dict:
    return {"status": "success", "data": data, "learn": learn, "code": code}


def _err(msg: str, learn: str = "") -> dict:
    return {"status": "error", "data": msg, "learn": learn}


# ---------------------------------------------------------------------------
# Educational code snippets — show the user what code is being executed
# ---------------------------------------------------------------------------

def _code_snippet(action: str, **kwargs) -> str:
    """Generate an educational Python code snippet for the given action."""
    snippets = {
        # Scanner
        "arp_scan": lambda: f"""# ARP Scan — Discover live hosts on the local network
from scapy.all import ARP, Ether, srp

# Create ARP request broadcast
arp_request = ARP(pdst="{kwargs.get('target', '192.168.1.0/24')}")
broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
packet = broadcast / arp_request

# Send packet and capture responses (timeout=2s)
answered, unanswered = srp(packet, timeout=2, verbose=False)

# Extract IP and MAC from each response
for sent, received in answered:
    print(f"IP: {{received.psrc}}  MAC: {{received.hwsrc}}")""",

        "port_scan": lambda: f"""# Port Scan — Find open ports on a target
import nmap

scanner = nmap.PortScanner()
# -sS = SYN scan (stealthy), -sV = version detection
scanner.scan("{kwargs.get('target', '192.168.1.1')}", "{kwargs.get('ports', '1-1024')}", arguments="-sS -sV")

for host in scanner.all_hosts():
    for port in scanner[host]["tcp"]:
        state = scanner[host]["tcp"][port]["state"]
        service = scanner[host]["tcp"][port]["name"]
        print(f"Port {{port}}: {{state}} ({{service}})") """,

        "ping_sweep": lambda: f"""# Ping Sweep — Find live hosts using ICMP
from scapy.all import IP, ICMP, sr1

target_network = "{kwargs.get('target', '192.168.1.0/24')}"
# Send ICMP echo request to each host
for ip in IPNetwork(target_network):
    pkt = IP(dst=str(ip)) / ICMP()
    resp = sr1(pkt, timeout=1, verbose=False)
    if resp:
        print(f"Host {{ip}} is alive")""",

        "traceroute": lambda: f"""# Traceroute — Map the path packets take to a destination
from scapy.all import IP, ICMP, sr1

target = "{kwargs.get('target', '8.8.8.8')}"
# Increment TTL from 1 to 30 to discover each hop
for ttl in range(1, 31):
    pkt = IP(dst=target, ttl=ttl) / ICMP()
    reply = sr1(pkt, timeout=2, verbose=False)
    if reply:
        print(f"Hop {{ttl}}: {{reply.src}}")
        if reply.src == target:
            break  # Reached destination""",

        # Sniffer
        "sniffer_start": lambda: f"""# Packet Capture — Sniff network traffic in real-time
from scapy.all import sniff

def packet_handler(pkt):
    # Decode each captured packet
    print(pkt.summary())

# Start capturing on interface '{kwargs.get('interface', 'en0')}'
# BPF filter: '{kwargs.get('filter', '')}'
sniff(
    iface="{kwargs.get('interface', 'en0')}",
    filter="{kwargs.get('filter', '')}",
    prn=packet_handler,
    count={kwargs.get('count', 0)},  # 0 = capture indefinitely
    store=False
)""",

        # ARP
        "arp_table": lambda: """# Read ARP Table — View IP-to-MAC mappings
from scapy.all import ARP, conf
import subprocess

# Method 1: Read system ARP cache
result = subprocess.run(["arp", "-a"], capture_output=True, text=True)
print(result.stdout)

# Method 2: Using scapy to inspect ARP cache
# Each entry maps an IP address to a hardware (MAC) address""",

        "arp_spoof": lambda: f"""# ARP Spoofing — MITM attack (EDUCATIONAL ONLY)
from scapy.all import ARP, send, getmacbyip

target_ip = "{kwargs.get('target_ip', '192.168.1.100')}"
gateway_ip = "{kwargs.get('gateway_ip', '192.168.1.1')}"

# Get real MAC addresses
target_mac = getmacbyip(target_ip)
gateway_mac = getmacbyip(gateway_ip)

# Forge ARP replies:
# Tell target: "I am the gateway" (associate our MAC with gateway IP)
pkt_to_target = ARP(op=2, pdst=target_ip, hwdst=target_mac, psrc=gateway_ip)
# Tell gateway: "I am the target" (associate our MAC with target IP)
pkt_to_gateway = ARP(op=2, pdst=gateway_ip, hwdst=gateway_mac, psrc=target_ip)

# Send spoofed ARP replies continuously
send(pkt_to_target, verbose=False)
send(pkt_to_gateway, verbose=False)""",

        "arp_block": lambda: f"""# Block Device — Deny network access via ARP poisoning
from scapy.all import ARP, send

target_ip = "{kwargs.get('target_ip', '192.168.1.100')}"
gateway_ip = "{kwargs.get('gateway_ip', '192.168.1.1')}"

# Send ARP reply with a fake MAC, so the target can't reach the gateway
# This effectively disconnects the device from the network
fake_mac = "00:00:00:00:00:00"
pkt = ARP(op=2, pdst=target_ip, hwdst="ff:ff:ff:ff:ff:ff",
          psrc=gateway_ip, hwsrc=fake_mac)
send(pkt, count=5, verbose=False)""",

        # DNS
        "dns_lookup": lambda: f"""# DNS Lookup — Resolve domain to IP addresses
import dns.resolver

domain = "{kwargs.get('target', 'example.com')}"
record_type = "{kwargs.get('record_type', 'A')}"

# Query DNS server for records
answers = dns.resolver.resolve(domain, record_type)
for rdata in answers:
    print(f"{{record_type}} Record: {{rdata}}")""",

        "dns_reverse": lambda: f"""# Reverse DNS Lookup — Find hostname from IP
import dns.reversename, dns.resolver

ip = "{kwargs.get('target', '8.8.8.8')}"
# Convert IP to reverse DNS name (e.g., 8.8.8.8 -> 8.8.8.8.in-addr.arpa)
rev_name = dns.reversename.from_address(ip)
# Query PTR record
answers = dns.resolver.resolve(rev_name, "PTR")
for rdata in answers:
    print(f"Hostname: {{rdata}}")""",

        "dns_zone_transfer": lambda: f"""# DNS Zone Transfer (AXFR) — Attempt to download entire DNS zone
import dns.zone, dns.query

domain = "{kwargs.get('target', 'example.com')}"
# First, find the nameservers
ns_records = dns.resolver.resolve(domain, "NS")
for ns in ns_records:
    try:
        # Attempt zone transfer from each nameserver
        zone = dns.zone.from_xfr(dns.query.xfr(str(ns), domain))
        for name, node in zone.nodes.items():
            print(zone[name].to_text(name))
    except Exception as e:
        print(f"Zone transfer failed (expected — most servers block this): {{e}}")""",

        "dns_subdomains": lambda: f"""# Subdomain Enumeration — Brute-force discover subdomains
import dns.resolver

domain = "{kwargs.get('target', 'example.com')}"
wordlist = ["www", "mail", "ftp", "admin", "api", "dev", "staging", ...]

for sub in wordlist:
    fqdn = f"{{sub}}.{{domain}}"
    try:
        answers = dns.resolver.resolve(fqdn, "A")
        for ip in answers:
            print(f"Found: {{fqdn}} -> {{ip}}")
    except dns.resolver.NXDOMAIN:
        pass  # Subdomain doesn't exist""",

        # Traffic
        "traffic_connections": lambda: """# Active Connections — List all network connections
import psutil

connections = psutil.net_connections(kind='all')
for conn in connections:
    laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "--"
    raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "--"
    print(f"{conn.type.name} {laddr} -> {raddr} [{conn.status}] PID:{conn.pid}")""",

        "traffic_stats": lambda: """# Bandwidth Stats — Monitor network I/O
import psutil, time

# Get network I/O counters per interface
stats1 = psutil.net_io_counters(pernic=True)
time.sleep(1)
stats2 = psutil.net_io_counters(pernic=True)

for iface in stats1:
    tx_rate = stats2[iface].bytes_sent - stats1[iface].bytes_sent
    rx_rate = stats2[iface].bytes_recv - stats1[iface].bytes_recv
    print(f"{iface}: TX {tx_rate} B/s, RX {rx_rate} B/s")""",

        # OSINT
        "whois": lambda: f"""# WHOIS Lookup — Query domain registration info
import whois

target = "{kwargs.get('target', 'example.com')}"
w = whois.whois(target)
print(f"Registrar: {{w.registrar}}")
print(f"Created:   {{w.creation_date}}")
print(f"Expires:   {{w.expiration_date}}")
print(f"Name Servers: {{w.name_servers}}")""",

        "http_headers": lambda: f"""# HTTP Headers Analysis — Inspect server response headers
import requests

url = "{kwargs.get('url', 'https://example.com')}"
response = requests.head(url, allow_redirects=True, timeout=10)

for header, value in response.headers.items():
    print(f"{{header}}: {{value}}")
# Look for: Server, X-Powered-By, Content-Security-Policy, etc.""",

        "osint_subdomains": lambda: f"""# Passive Subdomain Enumeration — Using public sources
import requests

domain = "{kwargs.get('target', 'example.com')}"
# Query crt.sh certificate transparency logs
url = f"https://crt.sh/?q=%25.{{domain}}&output=json"
response = requests.get(url, timeout=10)
certs = response.json()

subdomains = set()
for cert in certs:
    name = cert.get("name_value", "")
    for sub in name.split("\\n"):
        subdomains.add(sub.strip())
print(f"Found {{len(subdomains)}} unique subdomains")""",

        "geolocation": lambda: f"""# IP Geolocation — Map IP to physical location
import requests

ip = "{kwargs.get('target', '8.8.8.8')}"
# Using a free geolocation API
response = requests.get(f"http://ip-api.com/json/{{ip}}")
data = response.json()
print(f"IP: {{data['query']}}")
print(f"Location: {{data['city']}}, {{data['regionName']}}, {{data['country']}}")
print(f"ISP: {{data['isp']}}")
print(f"Coords: {{data['lat']}}, {{data['lon']}}")""",

        # Vulnerability
        "banner_grab": lambda: f"""# Banner Grabbing — Identify service and version
import socket

target = "{kwargs.get('target', '192.168.1.1')}"
port = {kwargs.get('port', 80)}

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(5)
sock.connect((target, port))
# Send a basic request to trigger a banner response
sock.send(b"HEAD / HTTP/1.1\\r\\nHost: " + target.encode() + b"\\r\\n\\r\\n")
banner = sock.recv(1024).decode(errors="ignore")
print(f"Banner from {{target}}:{{port}}:\\n{{banner}}")
sock.close()""",

        "ssl_check": lambda: f"""# SSL/TLS Check — Analyze certificate and cipher suites
import ssl, socket

target = "{kwargs.get('target', 'example.com')}"
port = {kwargs.get('port', 443)}

context = ssl.create_default_context()
with socket.create_connection((target, port)) as sock:
    with context.wrap_socket(sock, server_hostname=target) as ssock:
        cert = ssock.getpeercert()
        print(f"Protocol: {{ssock.version()}}")
        print(f"Cipher:   {{ssock.cipher()}}")
        print(f"Subject:  {{cert['subject']}}")
        print(f"Issuer:   {{cert['issuer']}}")
        print(f"Expires:  {{cert['notAfter']}}")""",

        "security_headers": lambda: f"""# Security Headers Check — Audit HTTP security headers
import requests

url = "{kwargs.get('url', 'https://example.com')}"
response = requests.get(url, timeout=10)

# Check for important security headers
security_headers = [
    "Content-Security-Policy", "Strict-Transport-Security",
    "X-Content-Type-Options", "X-Frame-Options",
    "X-XSS-Protection", "Referrer-Policy",
    "Permissions-Policy"
]
for header in security_headers:
    value = response.headers.get(header, "MISSING")
    status = "OK" if value != "MISSING" else "MISSING"
    print(f"[{{status}}] {{header}}: {{value}}")""",

        "dir_scan": lambda: f"""# Directory Bruteforce — Find hidden paths on a web server
import requests

url = "{kwargs.get('url', 'https://example.com')}"
wordlist = ["/admin", "/login", "/api", "/backup", "/config",
            "/.git", "/.env", "/robots.txt", "/sitemap.xml", ...]

for path in wordlist:
    try:
        resp = requests.get(url + path, timeout=5)
        if resp.status_code != 404:
            print(f"[{{resp.status_code}}] {{url}}{{path}}")
    except requests.RequestException:
        pass""",

        # Packet Crafter
        "craft_tcp": lambda: f"""# Craft TCP Packet — Build a custom TCP segment
from scapy.all import IP, TCP, send

dst_ip = "{kwargs.get('dst_ip', '192.168.1.1')}"
dst_port = {kwargs.get('dst_port', 80)}
flags = "{kwargs.get('flags', 'S')}"  # S=SYN, A=ACK, F=FIN, R=RST, P=PUSH

# Build the packet: IP layer + TCP layer
packet = IP(dst=dst_ip) / TCP(dport=dst_port, flags=flags)

# Send and receive response
response = sr1(packet, timeout=2, verbose=False)
if response:
    print(f"Response flags: {{response[TCP].flags}}")""",

        "craft_udp": lambda: f"""# Craft UDP Packet — Build a custom UDP datagram
from scapy.all import IP, UDP, send

dst_ip = "{kwargs.get('dst_ip', '192.168.1.1')}"
dst_port = {kwargs.get('dst_port', 53)}
payload = "{kwargs.get('payload', '')}"

# Build the packet: IP layer + UDP layer + payload
packet = IP(dst=dst_ip) / UDP(dport=dst_port) / payload
send(packet, verbose=False)
print(f"UDP packet sent to {{dst_ip}}:{{dst_port}}")""",

        "craft_icmp": lambda: f"""# Craft ICMP Packet — Send a custom ping
from scapy.all import IP, ICMP, sr1

dst_ip = "{kwargs.get('dst_ip', '192.168.1.1')}"

# Build ICMP echo request (type=8, code=0)
packet = IP(dst=dst_ip) / ICMP(type=8, code=0)
response = sr1(packet, timeout=2, verbose=False)
if response:
    print(f"Reply from {{response.src}}: ttl={{response.ttl}}")""",

        "craft_arp": lambda: f"""# Craft ARP Packet — Build a custom ARP request
from scapy.all import ARP, Ether, srp

dst_ip = "{kwargs.get('dst_ip', '192.168.1.1')}"

# Build ARP who-has request
packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=dst_ip)
answered, _ = srp(packet, timeout=2, verbose=False)
for sent, received in answered:
    print(f"{{received.psrc}} is at {{received.hwsrc}}")""",

        # WiFi
        "wifi_interfaces": lambda: """# List Wireless Interfaces — Detect WiFi adapters
import subprocess

# On macOS: use system_profiler or airport utility
result = subprocess.run(
    ["/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport", "-I"],
    capture_output=True, text=True
)
print(result.stdout)

# On Linux: use iwconfig or iw
# result = subprocess.run(["iwconfig"], capture_output=True, text=True)""",

        "wifi_scan": lambda: f"""# Scan Access Points — Discover nearby WiFi networks
import subprocess

# On macOS: use the airport utility
result = subprocess.run(
    ["/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport", "-s"],
    capture_output=True, text=True
)
# Parse: SSID, BSSID, RSSI, Channel, Security
for line in result.stdout.strip().split("\\n")[1:]:
    print(line)  # SSID  BSSID  RSSI  Channel  HT  CC  Security""",

        # Password
        "identify_hash": lambda: f"""# Hash Identification — Determine hash algorithm from hash string
import re

hash_value = "{kwargs.get('hash', 'e99a18c428...')}"

# Identify by length and character set
hash_patterns = {{
    32:  "MD5",       # 128-bit
    40:  "SHA-1",     # 160-bit
    56:  "SHA-224",   # 224-bit
    64:  "SHA-256",   # 256-bit
    96:  "SHA-384",   # 384-bit
    128: "SHA-512",   # 512-bit
}}
if hash_value.startswith("$2b$") or hash_value.startswith("$2a$"):
    print("bcrypt")
elif hash_value.startswith("$6$"):
    print("SHA-512 crypt")
else:
    algo = hash_patterns.get(len(hash_value), "Unknown")
    print(f"Likely algorithm: {{algo}}")""",

        "check_strength": lambda: f"""# Password Strength Analysis
import re, math

password = "{kwargs.get('password', '***')}"

# Calculate entropy: log2(charset_size ^ length)
charset_size = 0
if re.search(r"[a-z]", password): charset_size += 26
if re.search(r"[A-Z]", password): charset_size += 26
if re.search(r"[0-9]", password): charset_size += 10
if re.search(r"[^a-zA-Z0-9]", password): charset_size += 33

entropy = len(password) * math.log2(charset_size) if charset_size > 0 else 0
print(f"Length: {{len(password)}}")
print(f"Entropy: {{entropy:.1f}} bits")
print(f"Strength: {{'Strong' if entropy >= 60 else 'Moderate' if entropy >= 40 else 'Weak'}}")""",

        "hash_text": lambda: f"""# Hash Text — Generate hash using specified algorithm
import hashlib

text = "{kwargs.get('text', 'hello')}"
algorithm = "{kwargs.get('algorithm', 'sha256')}"

# hashlib supports: md5, sha1, sha224, sha256, sha384, sha512
h = hashlib.new(algorithm)
h.update(text.encode("utf-8"))
print(f"{{algorithm}}: {{h.hexdigest()}}")""",
    }

    factory = snippets.get(action)
    return factory() if factory else ""


def _get_tip(module_name: str, _action: str = "") -> str:
    """Fetch an educational tip from the lessons module."""
    lessons = _import_lessons()
    if lessons is None:
        return ""
    getter = getattr(lessons, "get_tip", None)
    if getter:
        try:
            return getter(module_name)
        except Exception:
            pass
    # Fallback: try quick tips dict
    tips = getattr(lessons, "QUICK_TIPS", {})
    tip_list = tips.get(module_name, [])
    if tip_list:
        import random
        return random.choice(tip_list)
    return ""

# ---------------------------------------------------------------------------
# Lifespan (startup / shutdown)
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("NetSentinel starting up")
    yield
    # Cleanup: cancel any running tasks
    logger.info("NetSentinel shutting down - cleaning up tasks")
    for name, tasks in [("sniffers", global_state["active_sniffers"]),
                        ("arp_spoofs", global_state["active_arp_spoofs"])]:
        for key, task in tasks.items():
            logger.info("Cancelling %s task: %s", name, key)
            task.cancel()
        tasks.clear()
    if global_state["traffic_monitor"] is not None:
        global_state["traffic_monitor"].cancel()
        global_state["traffic_monitor"] = None

# ---------------------------------------------------------------------------
# App creation
# ---------------------------------------------------------------------------

app = FastAPI(
    title="NetSentinel",
    description="Cybersecurity learning and pentesting dashboard API",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS - allow all for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static files - serve the frontend
frontend_path = Path(__file__).resolve().parent.parent / "frontend"
if frontend_path.is_dir():
    app.mount("/static", StaticFiles(directory=str(frontend_path)), name="static")

# Root route - serve index.html
@app.get("/")
async def serve_index():
    index_file = frontend_path / "index.html"
    if index_file.is_file():
        return FileResponse(str(index_file))
    return JSONResponse({"error": "Frontend not found"}, status_code=404)

# ===================================================================
# WebSocket endpoint
# ===================================================================

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            # Clients can send control messages (e.g. subscribe to channels)
            try:
                msg = json.loads(data)
                await ws_manager.send_personal(websocket, {"status": "ack", "data": msg})
            except json.JSONDecodeError:
                await ws_manager.send_personal(websocket, {"status": "error", "data": "Invalid JSON"})
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)

# ===================================================================
# System endpoints
# ===================================================================

@app.get("/api/system/interfaces")
async def list_interfaces():
    """List available network interfaces and their addresses."""
    try:
        import netifaces
        interfaces = {}
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            interfaces[iface] = {
                "ipv4": [a["addr"] for a in addrs.get(netifaces.AF_INET, [])],
                "ipv6": [a["addr"] for a in addrs.get(netifaces.AF_INET6, [])],
                "mac": [a["addr"] for a in addrs.get(netifaces.AF_LINK, [])],
            }
        return _ok(interfaces, _get_tip("scanner"))
    except Exception as exc:
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.get("/api/dashboard")
async def get_dashboard():
    """Dashboard data: system info, interfaces, quick stats."""
    import platform
    import socket

    data = {
        "hostname": platform.node(),
        "platform": f"{platform.system()} {platform.release()}",
        "local_ip": None,
        "mac_address": None,
        "gateway": None,
        "interfaces": [],
        "devices": 0,
        "active_operations": len(global_state["active_sniffers"]) + len(global_state["active_arp_spoofs"]) + (1 if global_state["traffic_monitor"] else 0),
    }

    # Get local IP
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        data["local_ip"] = s.getsockname()[0]
        s.close()
    except Exception:
        data["local_ip"] = "127.0.0.1"

    # Get interfaces
    try:
        import netifaces
        import ipaddress

        # Get gateway info first so we can associate gateways with interfaces
        gws = netifaces.gateways()
        default_gw = gws.get("default", {}).get(netifaces.AF_INET)
        if default_gw:
            data["gateway"] = default_gw[0]

        # Build a map of interface -> gateway
        gw_map = {}
        for gw_info_list in gws.values():
            if isinstance(gw_info_list, dict):
                # "default" key contains a dict
                for proto, info in gw_info_list.items():
                    if isinstance(info, (list, tuple)) and len(info) >= 2:
                        gw_map[info[1]] = info[0]
            elif isinstance(gw_info_list, list):
                for info in gw_info_list:
                    if isinstance(info, (list, tuple)) and len(info) >= 2:
                        gw_map[info[1]] = info[0]

        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            ipv4_addrs = addrs.get(netifaces.AF_INET, [])
            mac = [a["addr"] for a in addrs.get(netifaces.AF_LINK, [])]

            if not ipv4_addrs or ipv4_addrs[0]["addr"] == "127.0.0.1":
                continue

            ip_str = ipv4_addrs[0]["addr"]
            netmask = ipv4_addrs[0].get("netmask", "255.255.255.0")

            # Calculate network info using ipaddress module
            try:
                iface_net = ipaddress.IPv4Network(f"{ip_str}/{netmask}", strict=False)
                cidr = str(iface_net)
                network_ip = str(iface_net.network_address)
                broadcast = str(iface_net.broadcast_address)
                prefix_len = iface_net.prefixlen
                num_hosts = iface_net.num_addresses - 2 if iface_net.prefixlen < 31 else iface_net.num_addresses
                # Usable host range
                hosts = list(iface_net.hosts())
                first_host = str(hosts[0]) if hosts else network_ip
                last_host = str(hosts[-1]) if hosts else broadcast
            except Exception:
                cidr = f"{ip_str}/24"
                network_ip = ip_str
                broadcast = "--"
                prefix_len = 24
                num_hosts = 254
                first_host = ip_str
                last_host = ip_str

            iface_gw = gw_map.get(iface, data.get("gateway", "--"))

            iface_info = {
                "name": iface,
                "ip": ip_str,
                "mac": mac[0] if mac else "--",
                "status": "up",
                "netmask": netmask,
                "cidr": cidr,
                "network": network_ip,
                "broadcast": broadcast,
                "prefix": prefix_len,
                "gateway": iface_gw or "--",
                "host_range": f"{first_host} - {last_host}",
                "num_hosts": num_hosts,
                "scan_target": cidr,  # Ready to paste into scanner
            }
            data["interfaces"].append(iface_info)
            if data["mac_address"] is None and mac:
                data["mac_address"] = mac[0]

    except ImportError:
        data["interfaces"] = [{"name": "unknown", "ip": data["local_ip"], "mac": "--", "status": "up"}]
    except Exception:
        pass

    return data


# ===================================================================
# Scanner endpoints  /api/scanner/*
# ===================================================================

@app.post("/api/scanner/arp-scan")
async def scanner_arp_scan(req: ScanRequest):
    """Discover live hosts on a network via ARP."""
    try:
        mod = _import_module("network_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Scanner module not available"))
        result = await asyncio.to_thread(mod.arp_scan, req.effective_target)
        return _ok(result, _get_tip("scanner"), _code_snippet("arp_scan", target=req.effective_target))
    except Exception as exc:
        logger.exception("scanner_arp_scan failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/scanner/port-scan")
async def scanner_port_scan(req: ScanRequest):
    """Scan ports on a target host."""
    try:
        mod = _import_module("network_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Scanner module not available"))
        result = await asyncio.to_thread(mod.port_scan, req.effective_target, req.ports)
        return _ok(result, _get_tip("scanner"), _code_snippet("port_scan", target=req.effective_target, ports=req.ports))
    except Exception as exc:
        logger.exception("scanner_port_scan failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/scanner/ping-sweep")
async def scanner_ping_sweep(req: ScanRequest):
    """ICMP ping sweep across a network range."""
    try:
        mod = _import_module("network_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Scanner module not available"))
        result = await asyncio.to_thread(mod.ping_sweep, req.effective_target)
        return _ok(result, _get_tip("scanner"), _code_snippet("ping_sweep", target=req.effective_target))
    except Exception as exc:
        logger.exception("scanner_ping_sweep failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/scanner/traceroute")
async def scanner_traceroute(req: ScanRequest):
    """Traceroute to a target host."""
    try:
        mod = _import_module("network_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Scanner module not available"))
        result = await asyncio.to_thread(mod.traceroute, req.effective_target)
        return _ok(result, _get_tip("scanner"), _code_snippet("traceroute", target=req.effective_target))
    except Exception as exc:
        logger.exception("scanner_traceroute failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# Sniffer endpoints  /api/sniffer/*
# ===================================================================

@app.post("/api/sniffer/start")
async def sniffer_start(req: SnifferRequest):
    """Start capturing packets on an interface."""
    try:
        if req.interface in global_state["active_sniffers"]:
            return _err(f"Sniffer already running on {req.interface}")

        mod = _import_module("packet_sniffer")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Sniffer module not available"))

        # Get the running event loop so the callback (called from scapy's
        # background thread) can push coroutines into our async loop.
        loop = asyncio.get_running_loop()

        def callback(pkt_data):
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast({"type": "packet", "data": pkt_data}),
                loop,
            )

        # start_capture() spawns its own daemon thread and returns immediately.
        # We just track the interface name so we know it's running.
        mod.start_capture(
            req.interface,
            req.filter_expr,
            req.count,
            callback,
        )
        global_state["active_sniffers"][req.interface] = True
        return _ok(
            {"message": f"Sniffer started on {req.interface}", "interface": req.interface},
            _get_tip("sniffer", "start"),
            _code_snippet("sniffer_start", interface=req.interface, filter=req.filter_expr, count=req.count),
        )
    except Exception as exc:
        logger.exception("sniffer_start failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/sniffer/stop")
async def sniffer_stop():
    """Stop all running packet captures."""
    try:
        mod = _import_module("packet_sniffer")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Sniffer module not available"))

        # Call the module's stop_capture which sets the threading Event flag
        result = await asyncio.to_thread(mod.stop_capture)

        stopped = list(global_state["active_sniffers"].keys())
        global_state["active_sniffers"].clear()

        total = 0
        if isinstance(result, dict):
            total = result.get("total_packets_captured", 0)

        return _ok(
            {"message": f"Sniffer stopped. Captured {total} packets.", "interfaces": stopped},
            _get_tip("sniffer"),
        )
    except Exception as exc:
        logger.exception("sniffer_stop failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.get("/api/sniffer/status")
async def sniffer_status():
    """List active sniffers."""
    active = list(global_state["active_sniffers"].keys())
    return _ok({"active_interfaces": active})

# ===================================================================
# ARP endpoints  /api/arp/*
# ===================================================================

@app.get("/api/arp/table")
async def arp_table():
    """Get the current ARP table."""
    try:
        mod = _import_module("arp_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("ARP module not available"))
        result = await asyncio.to_thread(mod.get_arp_table)
        return _ok(result, _get_tip("arp", "table"), _code_snippet("arp_table"))
    except Exception as exc:
        logger.exception("arp_table failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/arp/spoof")
async def arp_spoof(req: ArpSpoofRequest):
    """Start ARP spoofing between target and gateway (educational only)."""
    try:
        key = f"{req.target_ip}->{req.gateway_ip}"
        if key in global_state["active_arp_spoofs"]:
            return _err(f"ARP spoof already running for {key}")

        mod = _import_module("arp_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("ARP module not available"))

        async def _spoof():
            try:
                await asyncio.to_thread(
                    mod.arp_spoof, req.target_ip, req.gateway_ip, req.interface
                )
            except asyncio.CancelledError:
                logger.info("ARP spoof %s cancelled", key)
                if hasattr(mod, "restore_arp"):
                    await asyncio.to_thread(
                        mod.restore_arp, req.target_ip, req.gateway_ip, req.interface
                    )
            except Exception as exc:
                logger.exception("ARP spoof error")
            finally:
                global_state["active_arp_spoofs"].pop(key, None)

        task = asyncio.create_task(_spoof())
        global_state["active_arp_spoofs"][key] = task
        return _ok(
            {"message": f"ARP spoof started: {key}", "key": key},
            _get_tip("arp", "spoof"),
            _code_snippet("arp_spoof", target_ip=req.target_ip, gateway_ip=req.gateway_ip),
        )
    except Exception as exc:
        logger.exception("arp_spoof failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/arp/stop-spoof")
async def arp_spoof_stop():
    """Stop all active ARP spoofs and restore the ARP tables."""
    try:
        if not global_state["active_arp_spoofs"]:
            return _ok({"message": "No active ARP spoofs"})

        stopped = list(global_state["active_arp_spoofs"].keys())
        for key, task in list(global_state["active_arp_spoofs"].items()):
            task.cancel()
        global_state["active_arp_spoofs"].clear()
        return _ok({"message": f"ARP spoof(s) stopped: {', '.join(stopped)}"}, _get_tip("arp", "restore"))
    except Exception as exc:
        logger.exception("arp_spoof_stop failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/arp/block")
async def arp_block_device(req: ArpSpoofRequest):
    """Block a device from the network using ARP poisoning."""
    try:
        mod = _import_module("arp_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("ARP module not available"))
        result = await asyncio.to_thread(mod.block_device, req.target_ip, req.gateway_ip, req.interface)
        # Track the blocked device
        import datetime
        global_state["blocked_devices"][req.target_ip] = {
            "target_ip": req.target_ip,
            "gateway_ip": req.gateway_ip,
            "interface": req.interface,
            "blocked_at": datetime.datetime.now().strftime("%H:%M:%S"),
        }
        return _ok(
            {"message": f"Device {req.target_ip} blocked", "blocked": list(global_state["blocked_devices"].values())},
            _get_tip("arp", "block"),
            _code_snippet("arp_block", target_ip=req.target_ip, gateway_ip=req.gateway_ip),
        )
    except Exception as exc:
        logger.exception("arp_block failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/arp/unblock")
async def arp_unblock_device(req: ArpSpoofRequest):
    """Unblock a device by restoring correct ARP entries."""
    try:
        mod = _import_module("arp_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("ARP module not available"))

        # Stop the spoofing thread first
        if hasattr(mod, "stop_arp_spoof"):
            await asyncio.to_thread(mod.stop_arp_spoof)

        # Restore correct ARP entries
        iface = req.interface or ""
        if hasattr(mod, "restore_arp"):
            result = await asyncio.to_thread(mod.restore_arp, req.target_ip, req.gateway_ip, iface)
        else:
            result = {"status": "stopped"}

        # Remove from tracking
        global_state["blocked_devices"].pop(req.target_ip, None)

        return _ok(
            {"message": f"Device {req.target_ip} unblocked", "result": result, "blocked": list(global_state["blocked_devices"].values())},
            _get_tip("arp", "restore"),
        )
    except Exception as exc:
        logger.exception("arp_unblock failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.get("/api/arp/status")
async def arp_status():
    """Get status of all ARP operations — active spoofs and blocked devices."""
    return _ok({
        "active_spoofs": list(global_state["active_arp_spoofs"].keys()),
        "blocked_devices": list(global_state["blocked_devices"].values()),
    })


@app.get("/api/arp/spoofs")
async def arp_spoof_status():
    """List active ARP spoofs."""
    active = list(global_state["active_arp_spoofs"].keys())
    return _ok({"active_spoofs": active})

# ===================================================================
# DNS endpoints  /api/dns/*
# ===================================================================

@app.post("/api/dns/lookup")
async def dns_lookup(req: DnsRequest):
    """Perform a DNS lookup."""
    try:
        mod = _import_module("dns_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("DNS module not available"))
        result = await asyncio.to_thread(mod.dns_lookup, req.effective_target, req.record_type)
        return _ok(result, _get_tip("dns", "lookup"), _code_snippet("dns_lookup", target=req.effective_target, record_type=req.record_type))
    except Exception as exc:
        logger.exception("dns_lookup failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/dns/reverse")
async def dns_reverse(req: DnsRequest):
    """Perform a reverse DNS lookup."""
    try:
        mod = _import_module("dns_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("DNS module not available"))
        result = await asyncio.to_thread(mod.reverse_lookup, req.effective_target)
        return _ok(result, _get_tip("dns", "reverse"), _code_snippet("dns_reverse", target=req.effective_target))
    except Exception as exc:
        logger.exception("dns_reverse failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/dns/zone-transfer")
async def dns_zone_transfer(req: DnsRequest):
    """Attempt a DNS zone transfer."""
    try:
        mod = _import_module("dns_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("DNS module not available"))
        result = await asyncio.to_thread(mod.zone_transfer, req.effective_target, "")
        return _ok(result, _get_tip("dns", "zonetransfer"), _code_snippet("dns_zone_transfer", target=req.effective_target))
    except Exception as exc:
        logger.exception("dns_zone_transfer failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/dns/subdomains")
async def dns_enum_subdomains(req: DnsEnumRequest):
    """Enumerate subdomains via DNS brute-force."""
    try:
        mod = _import_module("dns_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("DNS module not available"))
        result = await asyncio.to_thread(mod.enumerate_subdomains, req.domain, req.wordlist)
        return _ok(result, _get_tip("dns", "enum"), _code_snippet("dns_subdomains", target=req.domain))
    except Exception as exc:
        logger.exception("dns_enum_subdomains failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# Traffic endpoints  /api/traffic/*
# ===================================================================

@app.get("/api/traffic/stats")
async def traffic_stats():
    """Get current traffic statistics."""
    try:
        mod = _import_module("traffic_monitor")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Traffic module not available"))
        result = await asyncio.to_thread(mod.get_bandwidth_stats, "en0")
        return _ok(result, _get_tip("traffic", "stats"), _code_snippet("traffic_stats"))
    except Exception as exc:
        logger.exception("traffic_stats failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.get("/api/traffic/connections")
async def traffic_connections():
    """Get active network connections."""
    try:
        mod = _import_module("traffic_monitor")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Traffic module not available"))
        result = await asyncio.to_thread(mod.get_connections)
        return _ok(result, _get_tip("traffic"), _code_snippet("traffic_connections"))
    except Exception as exc:
        logger.exception("traffic_connections failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/traffic/monitor/start")
async def traffic_monitor_start(req: SnifferRequest):
    """Start the background traffic monitor."""
    try:
        if global_state["traffic_monitor"]:
            return _err("Traffic monitor already running")

        mod = _import_module("traffic_monitor")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Traffic module not available"))

        # Get the event loop so the callback (from the monitor thread)
        # can push data into our async WebSocket broadcast
        loop = asyncio.get_running_loop()

        def callback(stats):
            # Enrich stats with top talkers from active connections
            try:
                import psutil
                from collections import Counter
                remote_ips = Counter()
                for conn in psutil.net_connections(kind='inet'):
                    if conn.raddr and conn.raddr.ip and conn.raddr.ip not in ('0.0.0.0', '::', '127.0.0.1', '::1'):
                        remote_ips[conn.raddr.ip] += 1
                top = remote_ips.most_common(10)
                stats["top_talkers"] = [
                    {"ip": ip, "bytes": count * 1500, "connections": count}  # estimate ~1500 bytes per connection
                    for ip, count in top
                ]
            except Exception:
                pass

            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast({"type": "traffic", "data": stats}),
                loop,
            )

        # start_monitoring() spawns its own daemon thread and returns immediately
        mod.start_monitoring(req.interface, callback)
        global_state["traffic_monitor"] = True
        return _ok({"message": f"Traffic monitor started on {req.interface}"}, _get_tip("traffic", "monitor"))
    except Exception as exc:
        logger.exception("traffic_monitor_start failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/traffic/monitor/stop")
async def traffic_monitor_stop():
    """Stop the background traffic monitor."""
    try:
        mod = _import_module("traffic_monitor")
        if mod and hasattr(mod, "stop_monitoring"):
            await asyncio.to_thread(mod.stop_monitoring)

        global_state["traffic_monitor"] = None
        return _ok({"message": "Traffic monitor stopped"})
    except Exception as exc:
        logger.exception("traffic_monitor_stop failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# OSINT endpoints  /api/osint/*
# ===================================================================

@app.post("/api/osint/whois")
async def osint_whois(req: OsintWhoisRequest):
    """Perform a WHOIS lookup."""
    try:
        mod = _import_module("osint")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("OSINT module not available"))
        result = await asyncio.to_thread(mod.whois_lookup, req.effective_target)
        return _ok(result, _get_tip("osint", "whois"), _code_snippet("whois", target=req.effective_target))
    except Exception as exc:
        logger.exception("osint_whois failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/osint/headers")
async def osint_headers(req: OsintHeadersRequest):
    """Fetch and analyze HTTP headers."""
    try:
        mod = _import_module("osint")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("OSINT module not available"))
        result = await asyncio.to_thread(mod.http_headers, req.url)
        return _ok(result, _get_tip("osint", "headers"), _code_snippet("http_headers", url=req.url))
    except Exception as exc:
        logger.exception("osint_headers failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/osint/subdomains")
async def osint_subdomains(req: OsintSubdomainRequest):
    """Enumerate subdomains using OSINT sources."""
    try:
        mod = _import_module("osint")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("OSINT module not available"))
        result = await asyncio.to_thread(mod.enumerate_subdomains_passive, req.domain)
        return _ok(result, _get_tip("osint", "subdomains"), _code_snippet("osint_subdomains", target=req.domain))
    except Exception as exc:
        logger.exception("osint_subdomains failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/osint/geolocation")
async def osint_geolocation(req: OsintWhoisRequest):
    """Geolocate an IP address."""
    try:
        mod = _import_module("osint")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("OSINT module not available"))
        result = await asyncio.to_thread(mod.ip_geolocation, req.effective_target)
        return _ok(result, _get_tip("osint"), _code_snippet("geolocation", target=req.effective_target))
    except Exception as exc:
        logger.exception("osint_emails failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# Vulnerability endpoints  /api/vuln/*
# ===================================================================

@app.post("/api/vuln/banner")
async def vuln_banner_grab(req: VulnBannerRequest):
    """Grab the service banner from a target port."""
    try:
        mod = _import_module("vuln_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Vuln module not available"))
        result = await asyncio.to_thread(mod.banner_grab, req.target, req.port)
        return _ok(result, _get_tip("vuln", "banner"), _code_snippet("banner_grab", target=req.target, port=req.port))
    except Exception as exc:
        logger.exception("vuln_banner_grab failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/vuln/check")
async def vuln_port_check(req: VulnCheckRequest):
    """Check ports for known vulnerabilities based on service banners."""
    try:
        mod = _import_module("vuln_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Vuln module not available"))
        # check_common_vulns expects (target, port:int, service:str)
        # Parse the first port from the ports string
        try:
            port = int(req.ports.split(",")[0].split("-")[0])
        except (ValueError, IndexError):
            port = 80
        result = await asyncio.to_thread(mod.check_common_vulns, req.target, port)
        return _ok(result, _get_tip("vuln", "check"))
    except Exception as exc:
        logger.exception("vuln_port_check failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/vuln/ssl-check")
async def vuln_ssl_check(req: VulnBannerRequest):
    """Check SSL/TLS configuration of a target."""
    try:
        mod = _import_module("vuln_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Vuln module not available"))
        result = await asyncio.to_thread(mod.ssl_check, req.target, req.port)
        return _ok(result, _get_tip("vuln"), _code_snippet("ssl_check", target=req.target, port=req.port))
    except Exception as exc:
        logger.exception("vuln_ssl_check failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/vuln/security-headers")
async def vuln_security_headers(req: OsintHeadersRequest):
    """Check HTTP security headers."""
    try:
        mod = _import_module("vuln_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Vuln module not available"))
        result = await asyncio.to_thread(mod.check_security_headers, req.url)
        return _ok(result, _get_tip("vuln"), _code_snippet("security_headers", url=req.url))
    except Exception as exc:
        logger.exception("vuln_security_headers failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/vuln/dir-scan")
async def vuln_dir_scan(req: OsintHeadersRequest):
    """Enumerate directories on a web server."""
    try:
        mod = _import_module("vuln_scanner")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Vuln module not available"))
        result = await asyncio.to_thread(mod.directory_bruteforce, req.url)
        return _ok(result, _get_tip("vuln"), _code_snippet("dir_scan", url=req.url))
    except Exception as exc:
        logger.exception("vuln_dir_scan failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


# ===================================================================
# Packet Crafter endpoints  /api/crafter/*
# ===================================================================

@app.post("/api/crafter/send")
async def crafter_send(req: CrafterRequest):
    """Craft and send a custom packet."""
    try:
        mod = _import_module("packet_crafter")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Crafter module not available"))
        proto = req.protocol.upper()
        if proto == "TCP":
            result = await asyncio.to_thread(
                mod.craft_tcp_packet, req.dst_ip, req.dst_port,
                flags=req.flags, payload=req.payload,
            )
        elif proto == "UDP":
            result = await asyncio.to_thread(
                mod.craft_udp_packet, req.dst_ip, req.dst_port,
                payload=req.payload,
            )
        elif proto == "ICMP":
            result = await asyncio.to_thread(
                mod.craft_icmp_packet, req.dst_ip,
            )
        elif proto == "ARP":
            result = await asyncio.to_thread(
                mod.craft_arp_packet, req.dst_ip,
            )
        else:
            return _err(f"Unsupported protocol: {req.protocol}. Use TCP, UDP, ICMP, or ARP.")
        craft_key = {"TCP": "craft_tcp", "UDP": "craft_udp", "ICMP": "craft_icmp", "ARP": "craft_arp"}.get(proto, "craft_tcp")
        return _ok(result, _get_tip("crafter", "send"), _code_snippet(craft_key, dst_ip=req.dst_ip, dst_port=req.dst_port, flags=req.flags, payload=req.payload))
    except Exception as exc:
        logger.exception("crafter_send failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# WiFi endpoints  /api/wifi/*
# ===================================================================

@app.get("/api/wifi/interfaces")
async def wifi_interfaces():
    """List wireless interfaces."""
    try:
        mod = _import_module("wifi_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("WiFi module not available"))
        result = await asyncio.to_thread(mod.get_wireless_interfaces)
        return _ok(result, _get_tip("wifi", "interfaces"), _code_snippet("wifi_interfaces"))
    except Exception as exc:
        logger.exception("wifi_interfaces failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/wifi/scan-aps")
async def wifi_scan(req: WifiScanRequest):
    """Scan for nearby access points."""
    try:
        mod = _import_module("wifi_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("WiFi module not available"))
        result = await asyncio.to_thread(mod.scan_access_points, req.interface)
        return _ok(result, _get_tip("wifi", "scan"), _code_snippet("wifi_scan"))
    except Exception as exc:
        logger.exception("wifi_scan failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# Password endpoints  /api/password/*
# ===================================================================

@app.post("/api/password/identify")
async def password_identify_hash(req: PasswordHashRequest):
    """Identify the type of a hash."""
    try:
        mod = _import_module("password_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Password module not available"))
        result = await asyncio.to_thread(mod.identify_hash, req.effective_hash)
        return _ok(result, _get_tip("password", "identify"), _code_snippet("identify_hash", hash=req.effective_hash))
    except Exception as exc:
        logger.exception("password_identify_hash failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/password/strength")
async def password_check_strength(req: PasswordStrengthRequest):
    """Check the strength of a password."""
    try:
        mod = _import_module("password_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Password module not available"))
        result = await asyncio.to_thread(mod.check_password_strength, req.password)
        return _ok(result, _get_tip("password", "strength"), _code_snippet("check_strength", password="[hidden]"))
    except Exception as exc:
        logger.exception("password_check_strength failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


class PasswordHashTextRequest(BaseModel):
    text: str
    algorithm: str = "sha256"


@app.post("/api/password/hash")
async def password_hash_text(req: PasswordHashTextRequest):
    """Hash text with a specified algorithm."""
    try:
        mod = _import_module("password_tools")
        if mod is None:
            return JSONResponse(status_code=503, content=_err("Password module not available"))
        result = await asyncio.to_thread(mod.hash_text, req.text, req.algorithm)
        return _ok(result, _get_tip("password"), _code_snippet("hash_text", text=req.text, algorithm=req.algorithm))
    except Exception as exc:
        logger.exception("password_hash_text failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


# ===================================================================
# Learn endpoints  /api/learn/*
# ===================================================================

@app.get("/api/learn/{module_name}")
async def get_lesson_by_name(module_name: str):
    """Get educational lesson content for a module by name (GET)."""
    try:
        lessons = _import_lessons()
        if lessons is None:
            return JSONResponse(status_code=503, content=_err("Lessons module not available"))
        getter = getattr(lessons, "get_lesson", None)
        if getter is None:
            return _err("get_lesson function not found in lessons module")
        result = await asyncio.to_thread(getter, module_name)
        return _ok(result)
    except Exception as exc:
        logger.exception("get_lesson failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.post("/api/learn/lesson")
async def get_lesson(req: LessonRequest):
    """Get educational lesson content for a module (POST)."""
    try:
        lessons = _import_lessons()
        if lessons is None:
            return JSONResponse(status_code=503, content=_err("Lessons module not available"))
        getter = getattr(lessons, "get_lesson", None)
        if getter is None:
            return _err("get_lesson function not found in lessons module")
        result = await asyncio.to_thread(getter, req.module)
        return _ok(result)
    except Exception as exc:
        logger.exception("get_lesson failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))


@app.get("/api/learn/modules")
async def list_lesson_modules():
    """List all available lesson modules."""
    try:
        lessons = _import_lessons()
        if lessons is None:
            return JSONResponse(status_code=503, content=_err("Lessons module not available"))
        getter = getattr(lessons, "list_modules", None)
        if getter:
            result = await asyncio.to_thread(getter)
            return _ok(result)
        return _ok([
            "scanner", "sniffer", "arp", "dns", "traffic",
            "osint", "vuln", "crafter", "wifi", "password",
        ])
    except Exception as exc:
        logger.exception("list_lesson_modules failed")
        return JSONResponse(status_code=500, content=_err(str(exc)))

# ===================================================================
# Health check
# ===================================================================

@app.get("/api/health")
async def health():
    return _ok({
        "service": "NetSentinel",
        "version": "1.0.0",
        "active_sniffers": len(global_state["active_sniffers"]),
        "active_arp_spoofs": len(global_state["active_arp_spoofs"]),
        "traffic_monitor": global_state["traffic_monitor"] is not None,
        "ws_clients": len(ws_manager.active_connections),
    })

# ===================================================================
# Entry point
# ===================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "backend.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info",
    )
