"""
NetSentinel - OSINT (Open Source Intelligence) Module
======================================================
This module provides passive reconnaissance capabilities using publicly
available information sources.

EDUCATIONAL NOTE: OSINT is the collection and analysis of information
from publicly available sources. Unlike active scanning (which sends
packets to the target), OSINT is passive - the target typically cannot
detect that you are gathering information about them.

OSINT is the first phase of any security assessment because:
- It reveals the target's attack surface without alerting them
- Public data often contains sensitive information (email addresses,
  internal hostnames, technology stacks, employee names)
- It helps focus active scanning on the most promising targets

Common OSINT sources:
- WHOIS databases (domain/IP registration info)
- Certificate Transparency logs (all SSL certs ever issued)
- Search engines (Google dorks, Shodan, Censys)
- DNS records
- HTTP headers and HTML source code
- Social media and job postings
"""

import socket
import ssl
import json
import re
from datetime import datetime
from urllib.parse import urlparse
from typing import Optional

# We use the standard library for HTTP requests to minimize dependencies
import urllib.request
import urllib.error

# python-whois for WHOIS lookups
import whois

MODULE_INFO = {
    "name": "OSINT (Open Source Intelligence)",
    "description": "Passive reconnaissance using public data sources",
    "tools_used": ["python-whois", "urllib", "ssl", "socket"],
    "concepts_covered": [
        "WHOIS domain/IP registration lookup",
        "HTTP security headers analysis",
        "Certificate Transparency (CT) logs",
        "IP geolocation",
        "Shodan search engine",
        "Web technology fingerprinting",
    ],
}


def whois_lookup(target: str) -> dict:
    """
    Perform a WHOIS lookup for a domain name or IP address.

    HOW IT WORKS:
    WHOIS is a protocol (RFC 3912) that queries databases maintained by
    domain registrars and Regional Internet Registries (RIRs). These
    databases contain registration information:
    - Who registered the domain (registrant name, org, email)
    - When it was registered and when it expires
    - Which registrar manages it
    - Nameservers configured for the domain

    For IP addresses, WHOIS queries the appropriate RIR:
    - ARIN (North America), RIPE (Europe), APNIC (Asia-Pacific),
      LACNIC (Latin America), AFRINIC (Africa)

    NOTE: Many domains now use WHOIS privacy services that hide the
    actual registrant behind a proxy. GDPR (EU privacy law) also caused
    many registrars to redact personal information from WHOIS.

    Args:
        target: Domain name or IP address

    Returns:
        Dict with registration details
    """
    try:
        # python-whois handles both domain and IP lookups
        w = whois.whois(target)

        # Build a clean result dict from the whois response
        result = {
            "target": target,
            "domain_name": _clean_whois_field(w.domain_name),
            "registrar": _clean_whois_field(w.registrar),
            "creation_date": _clean_whois_date(w.creation_date),
            "expiration_date": _clean_whois_date(w.expiration_date),
            "updated_date": _clean_whois_date(w.updated_date),
            "name_servers": _clean_whois_field(w.name_servers),
            "status": _clean_whois_field(w.status),
            "registrant": {
                "name": _clean_whois_field(getattr(w, "name", None)),
                "organization": _clean_whois_field(getattr(w, "org", None)),
                "country": _clean_whois_field(getattr(w, "country", None)),
                "state": _clean_whois_field(getattr(w, "state", None)),
                "city": _clean_whois_field(getattr(w, "city", None)),
                "email": _clean_whois_field(getattr(w, "emails", None)),
            },
            "dnssec": _clean_whois_field(getattr(w, "dnssec", None)),
        }

        return result

    except Exception as e:
        return {"error": f"WHOIS lookup failed: {str(e)}", "target": target}


def http_headers(url: str) -> dict:
    """
    Fetch and analyze HTTP response headers for security issues.

    HOW IT WORKS:
    HTTP headers are metadata sent with every web request/response.
    Security-related headers tell the browser how to behave:
    - HSTS: Force HTTPS connections
    - CSP: Restrict where scripts/resources can load from
    - X-Frame-Options: Prevent clickjacking attacks
    - X-Content-Type-Options: Prevent MIME-type sniffing

    Missing security headers are a common finding in penetration tests
    because they are easy to exploit (e.g., clickjacking, XSS).

    Args:
        url: Full URL to check (e.g., "https://example.com")

    Returns:
        Dict with all headers and security analysis
    """
    # Ensure the URL has a scheme
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    try:
        req = urllib.request.Request(url, method="HEAD")
        req.add_header("User-Agent", "NetSentinel/1.0 Security Scanner")

        with urllib.request.urlopen(req, timeout=10) as response:
            headers = dict(response.headers)
            status_code = response.status

    except urllib.error.HTTPError as e:
        headers = dict(e.headers) if e.headers else {}
        status_code = e.code
    except Exception as e:
        return {"error": f"HTTP request failed: {str(e)}", "url": url}

    # Define security headers to check, with explanations and ratings
    security_checks = {
        "Strict-Transport-Security": {
            "description": "HSTS - Forces browsers to use HTTPS only",
            "risk_if_missing": "high",
            "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
        },
        "Content-Security-Policy": {
            "description": "CSP - Controls which resources the browser can load",
            "risk_if_missing": "high",
            "recommendation": "Define a restrictive CSP policy to prevent XSS attacks",
        },
        "X-Frame-Options": {
            "description": "Prevents the page from being embedded in iframes (clickjacking protection)",
            "risk_if_missing": "medium",
            "recommendation": "Add: X-Frame-Options: DENY or SAMEORIGIN",
        },
        "X-Content-Type-Options": {
            "description": "Prevents MIME-type sniffing (forces browser to use declared Content-Type)",
            "risk_if_missing": "medium",
            "recommendation": "Add: X-Content-Type-Options: nosniff",
        },
        "X-XSS-Protection": {
            "description": "Legacy XSS filter (modern browsers use CSP instead)",
            "risk_if_missing": "low",
            "recommendation": "Add: X-XSS-Protection: 1; mode=block (or rely on CSP)",
        },
        "Referrer-Policy": {
            "description": "Controls how much referrer information is sent with requests",
            "risk_if_missing": "low",
            "recommendation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        },
        "Permissions-Policy": {
            "description": "Controls which browser features the page can use (camera, mic, etc.)",
            "risk_if_missing": "low",
            "recommendation": "Add: Permissions-Policy to restrict unnecessary features",
        },
    }

    # Check each security header
    security_analysis = {}
    present_count = 0
    total_checks = len(security_checks)

    for header_name, info in security_checks.items():
        header_value = headers.get(header_name)
        is_present = header_value is not None

        if is_present:
            present_count += 1

        security_analysis[header_name] = {
            "present": is_present,
            "value": header_value,
            "description": info["description"],
            "risk_if_missing": info["risk_if_missing"],
            "recommendation": info["recommendation"] if not is_present else "OK",
        }

    # Calculate an overall security score
    score = round(present_count / total_checks * 100)

    # Check for information leakage headers
    leakage = {}
    server = headers.get("Server")
    if server:
        leakage["Server"] = {
            "value": server,
            "note": "Server header reveals software version - consider removing or obfuscating",
        }
    x_powered = headers.get("X-Powered-By")
    if x_powered:
        leakage["X-Powered-By"] = {
            "value": x_powered,
            "note": "Reveals backend technology - remove this header",
        }

    return {
        "url": url,
        "status_code": status_code,
        "all_headers": headers,
        "security_headers": security_analysis,
        "information_leakage": leakage,
        "security_score": score,
        "score_rating": _score_to_rating(score),
        "headers_present": present_count,
        "headers_checked": total_checks,
    }


def enumerate_subdomains_passive(domain: str) -> list[str]:
    """
    Discover subdomains using Certificate Transparency (CT) logs.

    HOW IT WORKS:
    Certificate Transparency is a public framework where ALL SSL/TLS
    certificates issued by Certificate Authorities (CAs) are logged
    in publicly auditable logs.

    When a CA issues a certificate for "api.example.com", this fact
    is recorded in CT logs. By searching these logs, we can find ALL
    subdomains that have ever had an SSL certificate issued.

    We use crt.sh (run by Sectigo) which provides a free search API
    over CT logs. This is completely PASSIVE - no packets are sent
    to the target domain.

    This often reveals:
    - Internal/staging/development subdomains
    - Deprecated services that are still running
    - Third-party services (CDN, SaaS platforms)
    - Wildcard certificate patterns

    Args:
        domain: Target domain (e.g., "example.com")

    Returns:
        Sorted, deduplicated list of subdomain strings
    """
    subdomains = set()

    try:
        # crt.sh provides a JSON API for searching CT logs
        # The %25 is URL-encoded '%' for wildcard matching
        url = f"https://crt.sh/?q=%25.{domain}&output=json"

        req = urllib.request.Request(url)
        req.add_header("User-Agent", "NetSentinel/1.0")

        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode("utf-8"))

            for entry in data:
                # Each entry has a "name_value" field with the domain(s)
                # in the certificate. Certificates can cover multiple domains.
                name_value = entry.get("name_value", "")
                # Split on newlines because some certs cover multiple domains
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    # Remove wildcard prefix if present
                    if name.startswith("*."):
                        name = name[2:]
                    # Only include subdomains of our target domain
                    if name.endswith(f".{domain}") or name == domain:
                        subdomains.add(name)

    except urllib.error.URLError as e:
        return [f"Error: Failed to query crt.sh: {str(e)}"]
    except json.JSONDecodeError:
        return ["Error: Invalid response from crt.sh"]
    except Exception as e:
        return [f"Error: {str(e)}"]

    return sorted(subdomains)


def ip_geolocation(ip: str) -> dict:
    """
    Get geographic location information for an IP address.

    HOW IT WORKS:
    IP geolocation works by maintaining databases that map IP address
    ranges to physical locations. These databases are built from:
    - RIR (Regional Internet Registry) allocation records
    - ISP customer location data
    - User-submitted data and surveys
    - Network measurement probes

    Accuracy varies:
    - Country level: ~99% accurate
    - City level: ~70-80% accurate
    - Exact location: NOT possible from IP alone (this is a myth)

    We use the free ip-api.com service. Note: free tier is limited
    to 45 requests per minute and non-commercial use only.

    Args:
        ip: IPv4 or IPv6 address

    Returns:
        Dict with location data: country, city, ISP, coordinates, etc.
    """
    try:
        # ip-api.com provides a free JSON API for IP geolocation
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query"

        req = urllib.request.Request(url)
        req.add_header("User-Agent", "NetSentinel/1.0")

        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))

            if data.get("status") == "fail":
                return {"error": data.get("message", "Lookup failed"), "ip": ip}

            return {
                "ip": data.get("query", ip),
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "zip_code": data.get("zip"),
                "latitude": data.get("lat"),
                "longitude": data.get("lon"),
                "timezone": data.get("timezone"),
                "isp": data.get("isp"),
                "organization": data.get("org"),
                "as_number": data.get("as"),
            }

    except Exception as e:
        return {"error": f"Geolocation lookup failed: {str(e)}", "ip": ip}


def shodan_search(query: str, api_key: str = "") -> dict:
    """
    Search Shodan for internet-connected devices matching a query.

    HOW IT WORKS:
    Shodan is a search engine that scans the entire internet and indexes
    information about every publicly accessible device. It collects:
    - Service banners (what software is running)
    - SSL certificates
    - Open ports
    - Operating system info
    - Geographic location

    Unlike Google (which indexes web pages), Shodan indexes SERVICES.
    You can search for specific software versions, default passwords,
    vulnerable systems, industrial control systems (SCADA), etc.

    IMPORTANT: Shodan requires an API key for programmatic access.
    Free accounts get limited queries. Sign up at https://shodan.io

    Common Shodan queries:
        "apache 2.4.49"     - Find specific Apache version (CVE-2021-41773)
        "port:3389 country:US" - Windows RDP servers in the US
        "default password"   - Devices with default credentials
        "webcam"             - Accessible webcam interfaces

    Args:
        query:   Shodan search query string
        api_key: Shodan API key (get one at https://shodan.io)

    Returns:
        Dict with search results or instructions for getting an API key
    """
    if not api_key:
        return {
            "error": "Shodan API key required",
            "instructions": {
                "step_1": "Go to https://shodan.io and create a free account",
                "step_2": "Your API key will be on your account dashboard",
                "step_3": "Pass the key as the api_key parameter",
                "note": "Free tier allows limited searches. Paid plans for more.",
            },
            "example_queries": {
                "specific_software": 'apache 2.4.49',
                "open_port": 'port:22 country:US',
                "organization": 'org:"Google"',
                "ssl_cert": 'ssl.cert.subject.CN:example.com',
                "default_creds": 'default password',
                "webcams": 'webcam has_screenshot:true',
            },
        }

    try:
        # Shodan's search API endpoint
        url = (
            f"https://api.shodan.io/shodan/host/search"
            f"?key={api_key}&query={urllib.parse.quote(query)}"
        )

        req = urllib.request.Request(url)
        req.add_header("User-Agent", "NetSentinel/1.0")

        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))

            results = []
            for match in data.get("matches", [])[:20]:  # Limit to 20 results
                results.append({
                    "ip": match.get("ip_str"),
                    "port": match.get("port"),
                    "organization": match.get("org"),
                    "os": match.get("os"),
                    "banner": match.get("data", "")[:200],
                    "location": {
                        "country": match.get("location", {}).get("country_name"),
                        "city": match.get("location", {}).get("city"),
                    },
                    "hostnames": match.get("hostnames", []),
                })

            return {
                "query": query,
                "total_results": data.get("total", 0),
                "results": results,
            }

    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"error": "Invalid Shodan API key"}
        elif e.code == 429:
            return {"error": "Shodan rate limit exceeded. Wait and try again."}
        return {"error": f"Shodan API error: {e.code}"}
    except Exception as e:
        return {"error": f"Shodan search failed: {str(e)}"}


def technology_detect(url: str) -> dict:
    """
    Detect web technologies from HTTP response headers and HTML content.

    HOW IT WORKS:
    Web servers and frameworks often reveal their identity through:
    1. HTTP headers (Server, X-Powered-By, X-Generator)
    2. HTML meta tags and comments
    3. Cookie names (common framework patterns)
    4. JavaScript library files
    5. HTML structure patterns

    This information helps attackers:
    - Find known vulnerabilities for specific versions
    - Tailor their attacks to the technology stack
    - Identify third-party components with known issues

    For defenders, knowing what technologies are exposed helps:
    - Prioritize patching
    - Remove unnecessary version information
    - Understand the attack surface

    Args:
        url: Full URL to analyze

    Returns:
        Dict with detected technologies and confidence levels
    """
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    technologies = []

    try:
        req = urllib.request.Request(url)
        req.add_header("User-Agent", "Mozilla/5.0 (compatible; NetSentinel/1.0)")

        with urllib.request.urlopen(req, timeout=15) as response:
            headers = dict(response.headers)
            html = response.read().decode("utf-8", errors="replace")[:50000]

    except urllib.error.HTTPError as e:
        headers = dict(e.headers) if e.headers else {}
        try:
            html = e.read().decode("utf-8", errors="replace")[:50000]
        except Exception:
            html = ""
    except Exception as e:
        return {"error": f"Request failed: {str(e)}", "url": url}

    # --- Detect from HTTP headers ---
    server = headers.get("Server", "")
    if server:
        technologies.append({
            "name": server.split("/")[0] if "/" in server else server,
            "version": server.split("/")[1] if "/" in server else "",
            "source": "Server header",
            "category": "Web Server",
        })

    x_powered = headers.get("X-Powered-By", "")
    if x_powered:
        technologies.append({
            "name": x_powered.split("/")[0] if "/" in x_powered else x_powered,
            "version": x_powered.split("/")[1] if "/" in x_powered else "",
            "source": "X-Powered-By header",
            "category": "Framework/Runtime",
        })

    # Check for common framework cookies
    set_cookie = headers.get("Set-Cookie", "")
    _cookie_patterns = {
        "PHPSESSID": ("PHP", "Programming Language"),
        "JSESSIONID": ("Java/Tomcat", "Application Server"),
        "ASP.NET_SessionId": ("ASP.NET", "Framework"),
        "connect.sid": ("Express.js/Node.js", "Framework"),
        "laravel_session": ("Laravel (PHP)", "Framework"),
        "csrftoken": ("Django (Python)", "Framework"),
        "_rails_session": ("Ruby on Rails", "Framework"),
        "wordpress_logged_in": ("WordPress", "CMS"),
    }
    for cookie_name, (tech_name, category) in _cookie_patterns.items():
        if cookie_name.lower() in set_cookie.lower():
            technologies.append({
                "name": tech_name,
                "version": "",
                "source": f"Cookie: {cookie_name}",
                "category": category,
            })

    # --- Detect from HTML content ---
    html_lower = html.lower()

    # CMS detection patterns
    _html_patterns = [
        (r'<meta name="generator" content="WordPress\s*([\d.]*)"', "WordPress", "CMS"),
        (r'<meta name="generator" content="Drupal\s*([\d.]*)"', "Drupal", "CMS"),
        (r'<meta name="generator" content="Joomla[!]?\s*([\d.]*)"', "Joomla", "CMS"),
        (r'/wp-content/', "WordPress", "CMS"),
        (r'/wp-includes/', "WordPress", "CMS"),
        (r'sites/default/files', "Drupal", "CMS"),
        (r'js/jquery[.-](\d[\d.]*)', "jQuery", "JavaScript Library"),
        (r'react[.-]dom', "React", "JavaScript Framework"),
        (r'vue[.-]?(\d[\d.]*)?\.js', "Vue.js", "JavaScript Framework"),
        (r'angular[.-]?(\d[\d.]*)?\.js', "AngularJS", "JavaScript Framework"),
        (r'bootstrap[.-]?(\d[\d.]*)?\.(?:css|js)', "Bootstrap", "CSS Framework"),
        (r'tailwindcss', "Tailwind CSS", "CSS Framework"),
        (r'<meta name="generator" content="Hugo\s*([\d.]*)"', "Hugo", "Static Site Generator"),
        (r'<meta name="generator" content="Jekyll', "Jekyll", "Static Site Generator"),
        (r'<meta name="generator" content="Gatsby', "Gatsby", "Static Site Generator"),
        (r'<meta name="generator" content="Next\.js', "Next.js", "Framework"),
        (r'/__next/', "Next.js", "Framework"),
        (r'/_nuxt/', "Nuxt.js", "Framework"),
        (r'cloudflare', "Cloudflare", "CDN/Security"),
        (r'google-analytics\.com|gtag', "Google Analytics", "Analytics"),
    ]

    seen = set()
    for pattern, name, category in _html_patterns:
        if name not in seen:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                version = ""
                if match.groups():
                    version = match.group(1) if match.group(1) else ""
                technologies.append({
                    "name": name,
                    "version": version,
                    "source": "HTML content",
                    "category": category,
                })
                seen.add(name)

    # Check for common CDN/hosting headers
    cdn_headers = {
        "CF-Ray": ("Cloudflare", "CDN/Security"),
        "X-Cache": ("CDN (generic)", "CDN"),
        "X-Vercel-Id": ("Vercel", "Hosting"),
        "X-Amz-Cf-Id": ("Amazon CloudFront", "CDN"),
        "X-Served-By": ("Fastly", "CDN"),
    }
    for header_name, (tech_name, category) in cdn_headers.items():
        if header_name in headers:
            technologies.append({
                "name": tech_name,
                "version": "",
                "source": f"{header_name} header",
                "category": category,
            })

    return {
        "url": url,
        "technologies": technologies,
        "total_detected": len(technologies),
    }


# ===========================================================================
# HELPER FUNCTIONS
# ===========================================================================

def _clean_whois_field(value) -> Optional[str]:
    """Clean a WHOIS field value for consistent output."""
    if value is None:
        return None
    if isinstance(value, list):
        return [str(v) for v in value]
    return str(value)


def _clean_whois_date(value) -> Optional[str]:
    """Convert WHOIS date to ISO format string."""
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _score_to_rating(score: int) -> str:
    """Convert a numeric score to a letter/word rating."""
    if score >= 85:
        return "A (Excellent)"
    elif score >= 70:
        return "B (Good)"
    elif score >= 50:
        return "C (Fair)"
    elif score >= 30:
        return "D (Poor)"
    else:
        return "F (Critical)"
