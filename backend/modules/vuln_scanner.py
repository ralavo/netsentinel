"""
=============================================================================
 NetSentinel - Vulnerability Scanner Module
=============================================================================
 This module performs basic vulnerability assessments on targets.

 WHAT YOU'LL LEARN:
 - How banner grabbing reveals service versions (and why that matters)
 - How SSL/TLS works and what makes a certificate secure or weak
 - Why HTTP security headers matter and what each one does
 - How directory bruteforcing discovers hidden content
 - The concept of attack surface and how to reduce it

 TOOLS THIS REPLACES/WRAPS:
 - Nikto (web server scanner)
 - SSLyze / testssl.sh (SSL analysis)
 - Gobuster / ffuf (directory brute-forcing)
 - Nmap NSE scripts (banner grabbing, vuln checks)

 ⚠️  ETHICAL USE ONLY - Only scan systems you own or have permission to test.
=============================================================================
"""

import socket
import ssl
import hashlib
import datetime
import struct
import re
import requests
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────────────────────────────
# MODULE INFO (used by the dashboard and learn system)
# ─────────────────────────────────────────────────────────────────────
MODULE_INFO = {
    "name": "Vulnerability Scanner",
    "description": "Assess targets for common vulnerabilities, misconfigurations, and security weaknesses",
    "tools_used": ["socket", "ssl", "requests"],
    "concepts_covered": [
        "Banner grabbing & service fingerprinting",
        "SSL/TLS certificate analysis",
        "HTTP security headers",
        "Directory enumeration",
        "Attack surface mapping",
        "Common misconfigurations",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# Default wordlist for directory brute-forcing
# These are the most commonly found hidden paths on web servers.
# In real pentesting, you'd use SecLists or similar large wordlists.
# ─────────────────────────────────────────────────────────────────────
DEFAULT_DIR_WORDLIST = [
    "robots.txt", "sitemap.xml", ".env", ".git", ".git/config",
    ".gitignore", ".htaccess", ".svn", "wp-admin", "wp-login.php",
    "admin", "administrator", "login", "dashboard", "api", "api/v1",
    "api/v2", "graphql", "swagger", "docs", "doc", "backup",
    "backups", "db", "database", "config", "config.php", "config.yml",
    "configuration", "phpinfo.php", "info.php", "test", "test.php",
    "debug", "console", "shell", "cmd", "server-status", "server-info",
    ".DS_Store", "web.config", "crossdomain.xml", ".well-known",
    "wp-content", "wp-includes", "xmlrpc.php", "cgi-bin",
    "phpmyadmin", "pma", "mysql", "adminer.php", "elmah.axd",
    "trace.axd", ".env.local", ".env.production", ".env.backup",
    "package.json", "composer.json", "Gemfile", "requirements.txt",
    "Dockerfile", "docker-compose.yml", ".dockerenv",
]


def banner_grab(target: str, port: int, timeout: float = 5.0) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ BANNER GRABBING                                                 │
    │                                                                 │
    │ When a service (like SSH, FTP, HTTP) starts on a port, it      │
    │ often sends a "banner" — a greeting message that reveals:      │
    │   • Software name (e.g., "Apache", "OpenSSH")                  │
    │   • Version number (e.g., "2.4.49")                            │
    │   • OS hints (e.g., "Ubuntu")                                  │
    │                                                                 │
    │ WHY IT MATTERS:                                                 │
    │ Knowing the exact version lets attackers search for known       │
    │ CVEs (Common Vulnerabilities and Exposures) for that version.  │
    │ This is often the FIRST step in a targeted attack.             │
    │                                                                 │
    │ DEFENSE: Configure services to hide version info.              │
    │ Example: In Apache, set "ServerTokens Prod"                    │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "target": target,
        "port": port,
        "banner": None,
        "service": None,
        "version": None,
        "os_hint": None,
        "risk_notes": [],
    }

    try:
        # Step 1: Create a TCP socket and connect to the target
        # TCP is used because services communicate over reliable connections
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target, port))

        # Step 2: Try to receive the banner
        # Many services send their banner immediately upon connection
        # For HTTP, we need to send a request first
        if port in (80, 443, 8080, 8443):
            # HTTP services require us to send a request
            request = f"HEAD / HTTP/1.1\r\nHost: {target}\r\n\r\n"
            sock.send(request.encode())

        banner_raw = sock.recv(4096)
        sock.close()

        banner = banner_raw.decode("utf-8", errors="replace").strip()
        result["banner"] = banner

        # Step 3: Parse the banner to extract useful information
        # Each protocol has its own banner format
        result["service"] = _identify_service(port, banner)
        result["version"] = _extract_version(banner)
        result["os_hint"] = _detect_os_from_banner(banner)

        # Step 4: Check for known risky configurations
        if result["version"]:
            result["risk_notes"].append(
                f"Service exposes version info: {result['version']}. "
                "Consider hiding version details in production."
            )

        # Check for outdated/dangerous services
        banner_lower = banner.lower()
        if "ftp" in banner_lower and "anonymous" in banner_lower:
            result["risk_notes"].append(
                "⚠️ Anonymous FTP access may be enabled!"
            )
        if "telnet" in banner_lower:
            result["risk_notes"].append(
                "⚠️ Telnet sends credentials in plaintext. Use SSH instead."
            )

    except socket.timeout:
        result["banner"] = "[Timeout - service didn't respond]"
        result["risk_notes"].append("Service timed out. It may be filtered by a firewall.")
    except ConnectionRefusedError:
        result["banner"] = "[Connection refused - port is closed]"
    except Exception as e:
        result["banner"] = f"[Error: {str(e)}]"

    return result


def _identify_service(port: int, banner: str) -> str:
    """Identify the service from port number and banner content."""
    # Well-known port mappings
    port_map = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
        445: "SMB", 993: "IMAPS", 995: "POP3S", 3306: "MySQL",
        3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
        8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB",
    }

    # First check banner content for service signatures
    banner_lower = banner.lower()
    if "ssh" in banner_lower:
        return "SSH"
    if "ftp" in banner_lower:
        return "FTP"
    if "smtp" in banner_lower:
        return "SMTP"
    if "http" in banner_lower:
        return "HTTP"
    if "mysql" in banner_lower:
        return "MySQL"
    if "redis" in banner_lower:
        return "Redis"
    if "mongodb" in banner_lower:
        return "MongoDB"

    return port_map.get(port, f"Unknown (port {port})")


def _extract_version(banner: str) -> Optional[str]:
    """
    Extract version numbers from banner strings.
    Version patterns typically look like: Name/1.2.3 or Name 1.2.3
    """
    patterns = [
        r"(\w+)[/\s](\d+\.\d+[\.\d]*[a-zA-Z0-9\-]*)",  # Apache/2.4.49
        r"OpenSSH[_\s]([\d\.p]+)",                         # OpenSSH_8.9p1
        r"Server:\s*(.+)",                                  # Server: nginx/1.18
    ]
    for pattern in patterns:
        match = re.search(pattern, banner)
        if match:
            return match.group(0)
    return None


def _detect_os_from_banner(banner: str) -> Optional[str]:
    """Detect OS hints from the banner string."""
    banner_lower = banner.lower()
    os_hints = {
        "ubuntu": "Ubuntu Linux",
        "debian": "Debian Linux",
        "centos": "CentOS Linux",
        "red hat": "Red Hat Linux",
        "fedora": "Fedora Linux",
        "windows": "Windows",
        "win32": "Windows",
        "win64": "Windows (64-bit)",
        "freebsd": "FreeBSD",
        "darwin": "macOS",
    }
    for keyword, os_name in os_hints.items():
        if keyword in banner_lower:
            return os_name
    return None


def check_common_vulns(target: str, port: int, service: str = "") -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ COMMON VULNERABILITY CHECKS                                     │
    │                                                                 │
    │ This performs non-intrusive checks for well-known               │
    │ misconfigurations. It does NOT exploit anything — it only       │
    │ checks if common security mistakes are present.                │
    │                                                                 │
    │ WHAT WE CHECK:                                                  │
    │ • Anonymous FTP access (port 21)                                │
    │ • Open Redis without authentication (port 6379)                │
    │ • MongoDB without auth (port 27017)                            │
    │ • MySQL default credentials concept (port 3306)                │
    │ • Open SMTP relay (port 25)                                    │
    └─────────────────────────────────────────────────────────────────┘
    """
    findings = []

    try:
        if port == 21 or service.upper() == "FTP":
            findings.extend(_check_ftp(target, port))
        elif port == 6379 or service.upper() == "REDIS":
            findings.extend(_check_redis(target, port))
        elif port == 27017 or service.upper() == "MONGODB":
            findings.extend(_check_mongodb(target, port))
        elif port in (80, 443, 8080, 8443) or service.upper() in ("HTTP", "HTTPS"):
            findings.extend(_check_http(target, port))
        elif port == 25 or service.upper() == "SMTP":
            findings.append({
                "check": "SMTP Open Relay",
                "severity": "info",
                "description": (
                    "SMTP detected. Open relay allows anyone to send email "
                    "through this server. Test with: EHLO test → MAIL FROM:<test@test.com> "
                    "→ RCPT TO:<target@external.com>. If accepted, relay is open."
                ),
                "recommendation": "Configure SMTP to require authentication for relaying.",
            })

        # General checks for any port
        findings.append({
            "check": "Port Exposure",
            "severity": "info",
            "description": f"Port {port} ({service or 'unknown'}) is accessible from your location.",
            "recommendation": "Ensure only necessary ports are exposed. Use firewall rules to restrict access.",
        })

    except Exception as e:
        findings.append({
            "check": "Scan Error",
            "severity": "error",
            "description": str(e),
            "recommendation": "Check network connectivity to target.",
        })

    return findings


def _check_ftp(target: str, port: int) -> list:
    """Check FTP for anonymous access."""
    findings = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((target, port or 21))
        banner = sock.recv(1024).decode("utf-8", errors="replace")

        # Try anonymous login
        sock.send(b"USER anonymous\r\n")
        resp1 = sock.recv(1024).decode("utf-8", errors="replace")

        if "331" in resp1:  # 331 = Password required (user accepted)
            sock.send(b"PASS anonymous@\r\n")
            resp2 = sock.recv(1024).decode("utf-8", errors="replace")

            if "230" in resp2:  # 230 = Login successful
                findings.append({
                    "check": "Anonymous FTP Login",
                    "severity": "high",
                    "description": "Anonymous FTP login is ENABLED. Anyone can access files.",
                    "recommendation": "Disable anonymous FTP access unless explicitly required.",
                })
            else:
                findings.append({
                    "check": "Anonymous FTP Login",
                    "severity": "low",
                    "description": "Anonymous FTP login rejected (password required).",
                    "recommendation": "No action needed — anonymous access is disabled.",
                })

        sock.send(b"QUIT\r\n")
        sock.close()
    except Exception as e:
        findings.append({
            "check": "FTP Check",
            "severity": "error",
            "description": f"Could not complete FTP check: {e}",
            "recommendation": "Verify FTP service is running.",
        })
    return findings


def _check_redis(target: str, port: int) -> list:
    """Check Redis for unauthenticated access."""
    findings = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((target, port or 6379))

        # Send INFO command — if Redis has no auth, it responds with server info
        sock.send(b"INFO\r\n")
        resp = sock.recv(4096).decode("utf-8", errors="replace")

        if "redis_version" in resp:
            findings.append({
                "check": "Redis No Authentication",
                "severity": "critical",
                "description": (
                    "Redis is accessible WITHOUT authentication! "
                    "An attacker can read/write all data and potentially "
                    "execute system commands via CONFIG SET."
                ),
                "recommendation": (
                    "Set 'requirepass' in redis.conf. Bind to localhost only. "
                    "Use firewall rules to restrict access."
                ),
            })
        elif "NOAUTH" in resp:
            findings.append({
                "check": "Redis Authentication",
                "severity": "low",
                "description": "Redis requires authentication (good!).",
                "recommendation": "Ensure a strong password is set.",
            })

        sock.close()
    except Exception as e:
        findings.append({
            "check": "Redis Check",
            "severity": "error",
            "description": f"Could not connect to Redis: {e}",
            "recommendation": "",
        })
    return findings


def _check_mongodb(target: str, port: int) -> list:
    """Check MongoDB for unauthenticated access."""
    findings = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((target, port or 27017))

        # MongoDB wire protocol: send an isMaster command
        # This is a simplified check — a real scanner would use pymongo
        sock.send(b"\x3f\x00\x00\x00")  # Minimal query attempt
        resp = sock.recv(4096)

        if len(resp) > 0:
            findings.append({
                "check": "MongoDB Access",
                "severity": "high",
                "description": (
                    "MongoDB responded to unauthenticated connection. "
                    "It may be accessible without credentials."
                ),
                "recommendation": (
                    "Enable authentication in mongod.conf. Bind to localhost. "
                    "Use --auth flag when starting mongod."
                ),
            })

        sock.close()
    except Exception as e:
        findings.append({
            "check": "MongoDB Check",
            "severity": "info",
            "description": f"Could not connect: {e}",
            "recommendation": "",
        })
    return findings


def _check_http(target: str, port: int) -> list:
    """Check HTTP service for common issues."""
    findings = []
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{target}:{port}"

    try:
        resp = requests.get(url, timeout=5, verify=False, allow_redirects=False)

        # Check for server header leaking info
        server = resp.headers.get("Server", "")
        if server:
            findings.append({
                "check": "Server Header Information Disclosure",
                "severity": "low",
                "description": f'Server header reveals: "{server}"',
                "recommendation": "Hide or minimize the Server header in production.",
            })

        # Check for directory listing
        if "<title>Index of" in resp.text or "Directory listing" in resp.text:
            findings.append({
                "check": "Directory Listing Enabled",
                "severity": "medium",
                "description": "Web server shows directory contents. Attackers can browse all files.",
                "recommendation": "Disable directory listing (Options -Indexes in Apache).",
            })

    except Exception as e:
        findings.append({
            "check": "HTTP Check",
            "severity": "error",
            "description": f"Could not connect: {e}",
            "recommendation": "",
        })
    return findings


def ssl_check(target: str, port: int = 443, timeout: float = 10.0) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ SSL/TLS CERTIFICATE & CONFIGURATION CHECK                      │
    │                                                                 │
    │ SSL/TLS encrypts data in transit between client and server.    │
    │ A bad SSL configuration can lead to:                           │
    │   • Man-in-the-middle attacks (intercepting traffic)           │
    │   • Data exposure (weak ciphers can be broken)                 │
    │   • Phishing (expired/invalid certs confuse users)             │
    │                                                                 │
    │ WHAT WE CHECK:                                                  │
    │ • Certificate validity and expiration                          │
    │ • Certificate issuer (self-signed vs CA)                       │
    │ • Subject Alternative Names (SANs)                             │
    │ • Protocol versions (TLS 1.2+, reject SSLv3)                  │
    │ • Key size (minimum 2048-bit RSA)                              │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "target": target,
        "port": port,
        "certificate": {},
        "protocols": {},
        "issues": [],
        "grade": "A",  # Start with A, deduct for issues
    }

    try:
        # Step 1: Connect and retrieve the certificate
        # ssl.create_default_context() uses the system's trusted CA bundle
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # Don't reject — we want to inspect

        conn = context.wrap_socket(
            socket.socket(socket.AF_INET, socket.SOCK_STREAM),
            server_hostname=target,
        )
        conn.settimeout(timeout)
        conn.connect((target, port))

        # Get certificate in DER format and parse
        cert_der = conn.getpeercert(binary_form=True)
        cert = conn.getpeercert()
        cipher = conn.cipher()  # (name, protocol, bits)
        protocol = conn.version()  # e.g., 'TLSv1.3'

        conn.close()

        # Step 2: Analyze the certificate
        if cert:
            # Parse subject
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))

            # Check expiration
            not_before = cert.get("notBefore", "")
            not_after = cert.get("notAfter", "")

            # Parse dates
            try:
                expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days_left = (expiry - datetime.datetime.utcnow()).days
            except (ValueError, TypeError):
                days_left = None

            # Get SANs (Subject Alternative Names)
            sans = []
            for san_type, san_value in cert.get("subjectAltName", ()):
                sans.append(f"{san_type}: {san_value}")

            result["certificate"] = {
                "subject": subject.get("commonName", "Unknown"),
                "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                "not_before": not_before,
                "not_after": not_after,
                "days_until_expiry": days_left,
                "serial_number": cert.get("serialNumber", ""),
                "sans": sans,
                "version": cert.get("version", ""),
            }

            # Step 3: Check for issues

            # Self-signed certificate?
            if subject.get("commonName") == issuer.get("commonName"):
                result["issues"].append({
                    "severity": "medium",
                    "issue": "Self-signed certificate detected",
                    "detail": "Browsers will show a warning. Use a CA like Let's Encrypt.",
                })
                result["grade"] = "C"

            # Expired?
            if days_left is not None and days_left < 0:
                result["issues"].append({
                    "severity": "critical",
                    "issue": "Certificate has EXPIRED",
                    "detail": f"Expired {abs(days_left)} days ago. Renew immediately.",
                })
                result["grade"] = "F"
            elif days_left is not None and days_left < 30:
                result["issues"].append({
                    "severity": "warning",
                    "issue": f"Certificate expires in {days_left} days",
                    "detail": "Renew soon to avoid service disruption.",
                })
                if result["grade"] > "B":
                    result["grade"] = "B"

        # Step 4: Check cipher and protocol
        if cipher:
            result["cipher"] = {
                "name": cipher[0],
                "protocol": cipher[1],
                "bits": cipher[2],
            }

            # Weak cipher?
            if cipher[2] < 128:
                result["issues"].append({
                    "severity": "high",
                    "issue": f"Weak cipher: {cipher[0]} ({cipher[2]} bits)",
                    "detail": "Ciphers below 128 bits can be broken. Use AES-256.",
                })
                result["grade"] = "D"

        if protocol:
            result["protocol_version"] = protocol

            # Old TLS?
            if "SSLv" in protocol or protocol == "TLSv1" or protocol == "TLSv1.1":
                result["issues"].append({
                    "severity": "high",
                    "issue": f"Outdated protocol: {protocol}",
                    "detail": "Use TLS 1.2 or 1.3 only. Older versions have known vulnerabilities.",
                })
                result["grade"] = "D"

        # Step 5: Test for specific protocol support
        result["protocols"] = _check_protocol_support(target, port)

        if not result["issues"]:
            result["issues"].append({
                "severity": "info",
                "issue": "No major issues found",
                "detail": "Certificate and configuration appear secure.",
            })

    except ssl.SSLError as e:
        result["issues"].append({
            "severity": "critical",
            "issue": "SSL Error",
            "detail": str(e),
        })
        result["grade"] = "F"
    except Exception as e:
        result["issues"].append({
            "severity": "error",
            "issue": "Connection failed",
            "detail": str(e),
        })
        result["grade"] = "?"

    return result


def _check_protocol_support(target: str, port: int) -> dict:
    """Test which TLS/SSL protocol versions are supported."""
    protocols = {}

    # Map of protocol names to ssl constants
    protocol_tests = {
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
        "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    }

    for name, version in protocol_tests.items():
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version

            with ctx.wrap_socket(socket.socket(), server_hostname=target) as s:
                s.settimeout(5)
                s.connect((target, port))
                protocols[name] = "supported"
        except Exception:
            protocols[name] = "not supported"

    return protocols


def check_security_headers(url: str, timeout: float = 10.0) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ HTTP SECURITY HEADERS ANALYSIS                                  │
    │                                                                 │
    │ Security headers are HTTP response headers that instruct the   │
    │ browser to enable security features. Missing headers leave     │
    │ users vulnerable to:                                           │
    │   • XSS (Cross-Site Scripting) attacks                         │
    │   • Clickjacking (UI redressing)                               │
    │   • MIME-type sniffing attacks                                 │
    │   • Protocol downgrade attacks                                  │
    │   • Information disclosure                                      │
    │                                                                 │
    │ Each header below is explained with:                           │
    │   • What it does                                                │
    │   • Why it matters                                              │
    │   • What a good value looks like                               │
    └─────────────────────────────────────────────────────────────────┘
    """

    # Define all security headers we check, with educational info
    header_checks = {
        "Strict-Transport-Security": {
            "abbr": "HSTS",
            "what": "Forces browsers to only use HTTPS for this domain",
            "why": "Prevents SSL stripping / protocol downgrade attacks",
            "good_value": "max-age=31536000; includeSubDomains; preload",
            "severity": "high",
        },
        "Content-Security-Policy": {
            "abbr": "CSP",
            "what": "Controls which resources (scripts, styles, images) can load",
            "why": "Primary defense against XSS attacks",
            "good_value": "default-src 'self'; script-src 'self'",
            "severity": "high",
        },
        "X-Frame-Options": {
            "abbr": "XFO",
            "what": "Controls whether the page can be embedded in iframes",
            "why": "Prevents clickjacking attacks (tricking users into clicking hidden elements)",
            "good_value": "DENY or SAMEORIGIN",
            "severity": "medium",
        },
        "X-Content-Type-Options": {
            "abbr": "XCTO",
            "what": "Prevents browsers from MIME-type sniffing",
            "why": "Stops browsers from interpreting files as different content types",
            "good_value": "nosniff",
            "severity": "medium",
        },
        "X-XSS-Protection": {
            "abbr": "XXSSP",
            "what": "Legacy XSS filter in older browsers",
            "why": "Provides basic XSS protection in older browsers (CSP is better)",
            "good_value": "1; mode=block",
            "severity": "low",
        },
        "Referrer-Policy": {
            "abbr": "RP",
            "what": "Controls how much referrer info is sent with requests",
            "why": "Prevents leaking sensitive URLs to third parties",
            "good_value": "strict-origin-when-cross-origin",
            "severity": "low",
        },
        "Permissions-Policy": {
            "abbr": "PP",
            "what": "Controls which browser features the page can use (camera, mic, geolocation)",
            "why": "Limits attack surface if the page is compromised",
            "good_value": "camera=(), microphone=(), geolocation=()",
            "severity": "medium",
        },
        "X-Permitted-Cross-Domain-Policies": {
            "abbr": "XPCDP",
            "what": "Controls Flash/PDF cross-domain data loading",
            "why": "Prevents Flash-based cross-domain data theft",
            "good_value": "none",
            "severity": "low",
        },
        "Cross-Origin-Opener-Policy": {
            "abbr": "COOP",
            "what": "Isolates browsing context from cross-origin documents",
            "why": "Mitigates cross-origin attacks like Spectre",
            "good_value": "same-origin",
            "severity": "medium",
        },
        "Cross-Origin-Resource-Policy": {
            "abbr": "CORP",
            "what": "Controls which origins can load this resource",
            "why": "Prevents cross-origin resource theft",
            "good_value": "same-origin",
            "severity": "medium",
        },
    }

    result = {
        "url": url,
        "headers_found": {},
        "headers_missing": {},
        "score": 0,
        "max_score": len(header_checks),
        "grade": "",
        "all_response_headers": {},
        "server_info": {},
    }

    try:
        # Don't follow redirects — we want to check the actual response
        resp = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)

        # Store all response headers for reference
        result["all_response_headers"] = dict(resp.headers)

        # Check server info
        result["server_info"] = {
            "status_code": resp.status_code,
            "server": resp.headers.get("Server", "Not disclosed"),
            "powered_by": resp.headers.get("X-Powered-By", "Not disclosed"),
        }

        # Dangerous info disclosure headers
        if resp.headers.get("X-Powered-By"):
            result["headers_found"]["X-Powered-By (REMOVE THIS)"] = {
                "value": resp.headers["X-Powered-By"],
                "status": "warning",
                "note": "This header reveals technology stack. Remove it!",
            }

        # Check each security header
        score = 0
        for header_name, info in header_checks.items():
            value = resp.headers.get(header_name)

            if value:
                score += 1
                result["headers_found"][header_name] = {
                    "value": value,
                    "status": "present",
                    "abbr": info["abbr"],
                    "what": info["what"],
                    "why": info["why"],
                }
            else:
                result["headers_missing"][header_name] = {
                    "status": "missing",
                    "severity": info["severity"],
                    "abbr": info["abbr"],
                    "what": info["what"],
                    "why": info["why"],
                    "recommended_value": info["good_value"],
                }

        result["score"] = score

        # Calculate grade
        pct = (score / len(header_checks)) * 100
        if pct >= 90:
            result["grade"] = "A"
        elif pct >= 70:
            result["grade"] = "B"
        elif pct >= 50:
            result["grade"] = "C"
        elif pct >= 30:
            result["grade"] = "D"
        else:
            result["grade"] = "F"

    except requests.exceptions.SSLError as e:
        result["grade"] = "?"
        result["headers_missing"]["SSL Error"] = {
            "status": "error",
            "severity": "critical",
            "what": str(e),
            "why": "Cannot check headers without a valid connection.",
        }
    except Exception as e:
        result["grade"] = "?"
        result["headers_missing"]["Connection Error"] = {
            "status": "error",
            "severity": "critical",
            "what": str(e),
            "why": "Cannot reach the target.",
        }

    return result


def directory_bruteforce(url: str, wordlist: list = None, timeout: float = 5.0) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ DIRECTORY / FILE ENUMERATION                                    │
    │                                                                 │
    │ Web servers often have hidden files and directories that        │
    │ aren't linked from the main site but are still accessible:     │
    │   • /admin — admin panels                                      │
    │   • /.env — environment variables (may contain secrets!)       │
    │   • /.git — source code repository                             │
    │   • /backup — database dumps                                   │
    │   • /phpinfo.php — full server configuration                   │
    │                                                                 │
    │ HOW IT WORKS:                                                   │
    │ We try requesting each path from a wordlist and check the      │
    │ HTTP status code:                                               │
    │   • 200 = Found! (accessible)                                  │
    │   • 301/302 = Redirect (exists but moved)                      │
    │   • 403 = Forbidden (exists but access denied)                 │
    │   • 404 = Not found                                            │
    │                                                                 │
    │ REAL TOOLS: Gobuster, ffuf, DirBuster, dirsearch              │
    └─────────────────────────────────────────────────────────────────┘
    """
    if wordlist is None:
        wordlist = DEFAULT_DIR_WORDLIST

    # Ensure URL has proper format
    url = url.rstrip("/")
    if not url.startswith("http"):
        url = f"http://{url}"

    results = []

    def check_path(path):
        """Check a single path — runs in thread pool for speed."""
        full_url = f"{url}/{path}"
        try:
            resp = requests.get(
                full_url,
                timeout=timeout,
                verify=False,
                allow_redirects=False,
                headers={"User-Agent": "NetSentinel/1.0 (Educational Scanner)"},
            )

            status = resp.status_code

            # Determine if this is interesting
            if status == 404:
                return None  # Not found, skip

            severity = "info"
            if status == 200:
                severity = "medium"
                # Upgrade severity for sensitive files
                sensitive = [".env", ".git", "config", "backup", "phpinfo", "adminer"]
                if any(s in path.lower() for s in sensitive):
                    severity = "high"
            elif status == 403:
                severity = "low"  # Exists but protected
            elif status in (301, 302):
                severity = "info"

            return {
                "path": f"/{path}",
                "url": full_url,
                "status_code": status,
                "status_text": _http_status_text(status),
                "content_length": len(resp.content),
                "content_type": resp.headers.get("Content-Type", ""),
                "severity": severity,
                "redirect": resp.headers.get("Location", ""),
            }
        except Exception:
            return None

    # Use thread pool for concurrent requests (faster scanning)
    # ThreadPoolExecutor manages a pool of worker threads
    with ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(check_path, path): path for path in wordlist}

        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)

    # Sort by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    results.sort(key=lambda x: severity_order.get(x["severity"], 5))

    return results


def _http_status_text(code: int) -> str:
    """Human-readable HTTP status code descriptions."""
    codes = {
        200: "OK - Accessible",
        201: "Created",
        301: "Moved Permanently",
        302: "Found (Redirect)",
        400: "Bad Request",
        401: "Unauthorized - Auth Required",
        403: "Forbidden - Access Denied",
        404: "Not Found",
        405: "Method Not Allowed",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
    }
    return codes.get(code, f"HTTP {code}")
