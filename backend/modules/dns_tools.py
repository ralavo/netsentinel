"""
NetSentinel - DNS Tools Module
===============================
This module provides DNS querying, enumeration, and security analysis.

EDUCATIONAL NOTE: DNS (Domain Name System) is the internet's "phone book."
It translates human-readable domain names (google.com) into IP addresses
(142.250.80.46) that computers use to route traffic.

DNS uses a hierarchical, distributed database:
    Root Servers (.) -> TLD Servers (.com, .org) -> Authoritative Servers

Record types explained:
    A     - Maps domain to IPv4 address
    AAAA  - Maps domain to IPv6 address
    MX    - Mail servers for the domain (with priority)
    NS    - Authoritative nameservers for the domain
    TXT   - Arbitrary text (SPF, DKIM, domain verification)
    SOA   - Start of Authority (primary NS, admin email, serial)
    CNAME - Alias pointing to another domain name
    PTR   - Reverse lookup (IP -> domain name)

DNS is a critical attack surface because:
    - Subdomain enumeration reveals hidden services
    - Zone transfers can leak the entire DNS database
    - DNS responses can be spoofed if DNSSEC is not enabled
"""

import socket
import time
from typing import Optional

# dnspython is the standard Python library for DNS operations
# It provides full support for all record types, zone transfers,
# DNSSEC validation, and more
import dns.resolver
import dns.reversename
import dns.zone
import dns.query
import dns.rdatatype
import dns.name

MODULE_INFO = {
    "name": "DNS Tools",
    "description": "DNS querying, zone transfer, subdomain enumeration, and DNSSEC checking",
    "tools_used": ["dnspython"],
    "concepts_covered": [
        "DNS record types (A, AAAA, MX, NS, TXT, SOA, CNAME)",
        "Reverse DNS lookups (PTR records)",
        "DNS zone transfers (AXFR)",
        "Subdomain bruteforce enumeration",
        "DNS resolution path tracing",
        "DNSSEC (DNS Security Extensions)",
    ],
}

# ---------------------------------------------------------------------------
# Default subdomain wordlist for enumeration.
# In production, you would use a larger wordlist (e.g., SecLists).
# These are the most common subdomain prefixes found across the internet.
# ---------------------------------------------------------------------------
DEFAULT_SUBDOMAINS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
    "ns1", "ns2", "ns3", "dns", "dns1", "dns2",
    "api", "dev", "staging", "test", "beta", "alpha",
    "admin", "portal", "dashboard", "panel", "cpanel", "whm",
    "vpn", "remote", "gateway", "proxy",
    "blog", "shop", "store", "forum", "wiki", "docs",
    "app", "mobile", "m", "cdn", "static", "assets", "media",
    "db", "database", "mysql", "postgres", "redis", "mongo",
    "git", "gitlab", "github", "bitbucket", "svn",
    "ci", "jenkins", "build", "deploy",
    "monitoring", "grafana", "prometheus", "nagios", "zabbix",
    "elk", "kibana", "elastic", "logstash",
    "sso", "auth", "login", "oauth", "iam",
    "backup", "bak", "old", "new", "legacy",
    "intranet", "internal", "private", "public",
    "mx", "mx1", "mx2", "relay", "smtp2",
    "s3", "aws", "cloud", "azure", "gcp",
    "status", "health", "ping",
]


def dns_lookup(domain: str, record_type: str = "A") -> list[dict]:
    """
    Perform a DNS lookup for the specified domain and record type.

    HOW IT WORKS:
    We send a DNS query to the configured resolver (usually your ISP's DNS
    or a public resolver like 8.8.8.8). The resolver either has the answer
    cached or recursively queries the DNS hierarchy to find it.

    The query flow for "www.example.com" type A:
    1. Ask root server for .com nameservers
    2. Ask .com TLD server for example.com nameservers
    3. Ask example.com's authoritative server for www.example.com A record
    4. Get the IP address back

    Args:
        domain:      Domain name to look up (e.g., "example.com")
        record_type: DNS record type: A, AAAA, MX, NS, TXT, SOA, CNAME

    Returns:
        List of dicts with record data (structure varies by record type)
    """
    results = []
    record_type = record_type.upper()

    try:
        # Create a resolver instance (uses system DNS settings by default)
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 10

        # Send the query and iterate through the answers
        answers = resolver.resolve(domain, record_type)

        for rdata in answers:
            record = {"type": record_type, "ttl": answers.rrset.ttl}

            if record_type == "A":
                # A record: domain -> IPv4 address
                record["address"] = str(rdata)
            elif record_type == "AAAA":
                # AAAA record: domain -> IPv6 address
                record["address"] = str(rdata)
            elif record_type == "MX":
                # MX record: mail server with priority (lower = higher priority)
                record["priority"] = rdata.preference
                record["mail_server"] = str(rdata.exchange)
            elif record_type == "NS":
                # NS record: authoritative nameserver for this domain
                record["nameserver"] = str(rdata.target)
            elif record_type == "TXT":
                # TXT record: text data (SPF, DKIM, verification tokens, etc.)
                # TXT records are stored as a list of strings
                record["text"] = str(rdata).strip('"')
            elif record_type == "SOA":
                # SOA record: Start of Authority - domain metadata
                record["primary_ns"] = str(rdata.mname)
                record["admin_email"] = str(rdata.rname).replace(".", "@", 1)
                record["serial"] = rdata.serial
                record["refresh"] = rdata.refresh
                record["retry"] = rdata.retry
                record["expire"] = rdata.expire
                record["minimum_ttl"] = rdata.minimum
            elif record_type == "CNAME":
                # CNAME record: alias pointing to another domain
                record["target"] = str(rdata.target)
            else:
                record["data"] = str(rdata)

            results.append(record)

    except dns.resolver.NXDOMAIN:
        # NXDOMAIN means the domain does not exist at all
        return [{"error": f"Domain '{domain}' does not exist (NXDOMAIN)"}]
    except dns.resolver.NoAnswer:
        # The domain exists but has no records of the requested type
        return [{"error": f"No {record_type} records found for '{domain}'"}]
    except dns.resolver.NoNameservers:
        return [{"error": f"No nameservers available for '{domain}'"}]
    except dns.exception.Timeout:
        return [{"error": f"DNS query timed out for '{domain}'"}]
    except Exception as e:
        return [{"error": f"DNS lookup failed: {str(e)}"}]

    return results


def reverse_lookup(ip: str) -> str:
    """
    Perform a reverse DNS lookup (IP -> hostname).

    HOW IT WORKS:
    Reverse DNS uses PTR (Pointer) records in a special domain called
    "in-addr.arpa" (for IPv4) or "ip6.arpa" (for IPv6).

    The IP address is reversed and appended to in-addr.arpa:
        192.168.1.1 -> 1.1.168.192.in-addr.arpa -> PTR -> hostname

    Reverse DNS is used for:
    - Email server verification (SPF/DKIM checks)
    - Network troubleshooting
    - Access logging with meaningful hostnames

    Not all IPs have reverse DNS records set up.

    Args:
        ip: IPv4 or IPv6 address string

    Returns:
        Hostname string, or error message
    """
    try:
        # dns.reversename.from_address() converts "192.168.1.1" to
        # "1.1.168.192.in-addr.arpa." for the PTR query
        rev_name = dns.reversename.from_address(ip)

        # Query for PTR record
        resolver = dns.resolver.Resolver()
        answers = resolver.resolve(rev_name, "PTR")

        # Return the first PTR result
        return str(answers[0]).rstrip(".")

    except dns.resolver.NXDOMAIN:
        return f"No PTR record found for {ip}"
    except Exception as e:
        return f"Reverse lookup failed: {str(e)}"


def zone_transfer(domain: str, nameserver: str) -> list[dict]:
    """
    Attempt a DNS zone transfer (AXFR) from a nameserver.

    HOW IT WORKS:
    A zone transfer (AXFR) is how DNS servers replicate their data to
    secondary nameservers. It returns ALL DNS records for a domain at once.

    If a nameserver is misconfigured to allow zone transfers from anyone
    (not just authorized secondary servers), an attacker can download
    the entire DNS database for the domain, revealing:
    - All subdomains (including internal/hidden ones)
    - All IP addresses
    - Mail servers, nameservers, etc.
    - Internal network structure

    This is a SIGNIFICANT information leak and is checked in security audits.
    Properly configured servers restrict AXFR to specific trusted IPs.

    Args:
        domain:     Domain to transfer (e.g., "example.com")
        nameserver: IP or hostname of the nameserver to query

    Returns:
        List of dicts with all zone records, or error if transfer denied
    """
    results = []

    try:
        # Resolve the nameserver hostname to IP if needed
        try:
            ns_ip = socket.gethostbyname(nameserver)
        except socket.gaierror:
            ns_ip = nameserver  # Assume it's already an IP

        # Attempt the zone transfer using TCP (AXFR always uses TCP)
        # dns.query.xfr() returns a generator of DNS messages
        zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=10))

        # Iterate through all records in the zone
        for name, node in zone.nodes.items():
            for rdataset in node.rdatasets:
                for rdata in rdataset:
                    results.append({
                        "name": str(name),
                        "full_name": f"{name}.{domain}" if str(name) != "@" else domain,
                        "type": dns.rdatatype.to_text(rdataset.rdtype),
                        "ttl": rdataset.ttl,
                        "data": str(rdata),
                    })

        if not results:
            return [{"info": "Zone transfer succeeded but returned no records"}]

    except dns.xfr.TransferError:
        return [{"error": "Zone transfer refused (server is properly configured)"}]
    except dns.exception.FormError:
        return [{"error": "Zone transfer denied (REFUSED or NOTAUTH)"}]
    except ConnectionRefusedError:
        return [{"error": f"Connection refused by nameserver {nameserver}"}]
    except Exception as e:
        return [{"error": f"Zone transfer failed: {str(e)}"}]

    return results


def enumerate_subdomains(
    domain: str, wordlist: Optional[list[str]] = None
) -> list[dict]:
    """
    Bruteforce subdomain enumeration by testing common subdomain prefixes.

    HOW IT WORKS:
    We prepend each word from a wordlist to the target domain and try
    to resolve it. If the DNS query returns an IP address, the subdomain
    exists.

    Example: For domain "example.com" with wordlist ["www", "mail", "api"]:
        -> Query: www.example.com   -> 93.184.216.34 (EXISTS)
        -> Query: mail.example.com  -> NXDOMAIN (does not exist)
        -> Query: api.example.com   -> 93.184.216.35 (EXISTS)

    This is a BRUTE FORCE approach - it only finds subdomains in the wordlist.
    For more thorough enumeration, combine with:
    - Certificate transparency logs (see osint.py)
    - Search engine dorks
    - Zone transfers (if allowed)
    - DNS history databases

    Args:
        domain:   Target domain (e.g., "example.com")
        wordlist: List of subdomain prefixes to test (uses default if None)

    Returns:
        List of dicts: {subdomain, ip, status}
    """
    if wordlist is None:
        wordlist = DEFAULT_SUBDOMAINS

    results = []
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    for prefix in wordlist:
        subdomain = f"{prefix}.{domain}"
        try:
            # Try to resolve the subdomain
            answers = resolver.resolve(subdomain, "A")
            ips = [str(rdata) for rdata in answers]
            results.append({
                "subdomain": subdomain,
                "ip": ips,
                "status": "found",
            })
        except dns.resolver.NXDOMAIN:
            # Subdomain does not exist - this is expected for most entries
            continue
        except dns.resolver.NoAnswer:
            # Domain exists but no A record (might have other records)
            results.append({
                "subdomain": subdomain,
                "ip": [],
                "status": "no_a_record",
            })
        except dns.resolver.NoNameservers:
            continue
        except dns.exception.Timeout:
            results.append({
                "subdomain": subdomain,
                "ip": [],
                "status": "timeout",
            })
        except Exception:
            continue

    return results


def dns_trace(domain: str) -> list[dict]:
    """
    Trace the DNS resolution path from root servers to the final answer.

    HOW IT WORKS:
    DNS resolution is hierarchical. A full recursive resolution goes:
    1. Root servers (.) - know where .com/.org/.net servers are
    2. TLD servers (.com) - know where example.com's servers are
    3. Authoritative servers (ns1.example.com) - have the actual records

    By querying each level ourselves (instead of letting a recursive
    resolver do it), we can see the exact path a DNS query takes.

    This is useful for:
    - Debugging DNS propagation issues
    - Understanding the DNS hierarchy
    - Verifying correct delegation

    Args:
        domain: Domain name to trace

    Returns:
        List of dicts showing each step: {step, server, server_ip, response, query}
    """
    results = []
    step = 0

    try:
        # Step 1: Start with root nameservers
        # These 13 root servers are hardcoded into every DNS resolver
        root_servers = [
            ("a.root-servers.net", "198.41.0.4"),
            ("b.root-servers.net", "170.247.170.2"),
            ("c.root-servers.net", "192.33.4.12"),
        ]

        step += 1
        results.append({
            "step": step,
            "description": "Starting DNS trace from root servers",
            "query": domain,
            "server": root_servers[0][0],
            "server_ip": root_servers[0][1],
        })

        # Step 2: Query root for TLD nameservers
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [root_servers[0][1]]
            resolver.timeout = 5

            # Query root for NS records of the TLD
            tld = domain.split(".")[-1]
            step += 1
            try:
                ns_answers = resolver.resolve(f"{tld}.", "NS")
                tld_servers = [str(ns.target) for ns in ns_answers]
                results.append({
                    "step": step,
                    "description": f"Root server referred to .{tld} TLD servers",
                    "servers": tld_servers[:3],
                })
            except Exception:
                results.append({
                    "step": step,
                    "description": f"Root server referral for .{tld}",
                    "note": "Using system resolver to continue trace",
                })
        except Exception:
            pass

        # Step 3: Find authoritative nameservers for the domain
        step += 1
        try:
            default_resolver = dns.resolver.Resolver()
            ns_answers = default_resolver.resolve(domain, "NS")
            auth_servers = [str(ns.target).rstrip(".") for ns in ns_answers]
            results.append({
                "step": step,
                "description": f"Authoritative nameservers for {domain}",
                "servers": auth_servers,
            })

            # Step 4: Query an authoritative server directly
            if auth_servers:
                step += 1
                try:
                    auth_ip = socket.gethostbyname(auth_servers[0])
                    auth_resolver = dns.resolver.Resolver()
                    auth_resolver.nameservers = [auth_ip]
                    auth_resolver.timeout = 5

                    final_answers = auth_resolver.resolve(domain, "A")
                    ips = [str(rdata) for rdata in final_answers]
                    results.append({
                        "step": step,
                        "description": "Final answer from authoritative server",
                        "server": auth_servers[0],
                        "server_ip": auth_ip,
                        "answers": ips,
                        "ttl": final_answers.rrset.ttl,
                    })
                except Exception as e:
                    results.append({
                        "step": step,
                        "description": "Direct authoritative query",
                        "error": str(e),
                    })

        except Exception as e:
            results.append({
                "step": step,
                "description": "Finding authoritative nameservers",
                "error": str(e),
            })

        # Step 5: Final result from system resolver for comparison
        step += 1
        try:
            default_resolver = dns.resolver.Resolver()
            cached_answers = default_resolver.resolve(domain, "A")
            ips = [str(rdata) for rdata in cached_answers]
            results.append({
                "step": step,
                "description": "System resolver result (possibly cached)",
                "answers": ips,
                "ttl": cached_answers.rrset.ttl,
                "nameserver": default_resolver.nameservers[0],
            })
        except Exception as e:
            results.append({
                "step": step,
                "description": "System resolver query",
                "error": str(e),
            })

    except Exception as e:
        results.append({"error": f"DNS trace failed: {str(e)}"})

    return results


def check_dnssec(domain: str) -> dict:
    """
    Check if DNSSEC (DNS Security Extensions) is enabled for a domain.

    HOW DNSSEC WORKS:
    Standard DNS has no authentication - any response is trusted, making
    DNS spoofing trivial. DNSSEC adds cryptographic signatures to DNS
    records to prove they are authentic.

    DNSSEC uses a chain of trust:
    1. Root zone signs .com's DNSKEY with its key
    2. .com signs example.com's DNSKEY with its key
    3. example.com signs its own records (A, MX, etc.)

    Key record types:
    - DNSKEY: The domain's public signing key
    - RRSIG:  Signature over a set of records
    - DS:     Delegation Signer (hash of child's key, stored at parent)
    - NSEC/NSEC3: Authenticated denial of existence

    Args:
        domain: Domain to check

    Returns:
        Dict with DNSSEC status and details
    """
    result = {
        "domain": domain,
        "dnssec_enabled": False,
        "has_dnskey": False,
        "has_ds": False,
        "has_rrsig": False,
        "details": [],
    }

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 10
    # Request DNSSEC records by setting the DO (DNSSEC OK) flag
    resolver.use_edns(0, dns.flags.DO, 4096)

    # Check for DNSKEY records (the domain's signing keys)
    try:
        dnskey_answers = resolver.resolve(domain, "DNSKEY")
        result["has_dnskey"] = True
        keys = []
        for rdata in dnskey_answers:
            key_type = "KSK (Key Signing Key)" if rdata.flags == 257 else "ZSK (Zone Signing Key)"
            keys.append({
                "flags": rdata.flags,
                "type": key_type,
                "algorithm": rdata.algorithm,
                # Algorithm numbers: 8=RSA/SHA-256, 13=ECDSA/P-256, 15=Ed25519
                "algorithm_name": _dnssec_algorithm_name(rdata.algorithm),
            })
        result["dnskey_records"] = keys
        result["details"].append(f"Found {len(keys)} DNSKEY record(s)")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        result["details"].append("No DNSKEY records found")
    except Exception as e:
        result["details"].append(f"DNSKEY query error: {str(e)}")

    # Check for DS records (Delegation Signer, stored at the parent zone)
    # DS records prove that the parent zone trusts this domain's keys
    try:
        ds_answers = resolver.resolve(domain, "DS")
        result["has_ds"] = True
        ds_records = []
        for rdata in ds_answers:
            ds_records.append({
                "key_tag": rdata.key_tag,
                "algorithm": rdata.algorithm,
                "digest_type": rdata.digest_type,
                # Digest types: 1=SHA-1, 2=SHA-256, 4=SHA-384
                "digest_type_name": {1: "SHA-1", 2: "SHA-256", 4: "SHA-384"}.get(
                    rdata.digest_type, "Unknown"
                ),
            })
        result["ds_records"] = ds_records
        result["details"].append(f"Found {len(ds_records)} DS record(s)")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        result["details"].append("No DS records found (parent zone has no delegation signer)")
    except Exception as e:
        result["details"].append(f"DS query error: {str(e)}")

    # Check for RRSIG records (signatures over A records)
    try:
        a_answers = resolver.resolve(domain, "A")
        # Check if the response includes RRSIG (signature) records
        if a_answers.response.answer:
            for rrset in a_answers.response.answer:
                if rrset.rdtype == dns.rdatatype.RRSIG:
                    result["has_rrsig"] = True
                    result["details"].append("A records are signed with RRSIG")
                    break
        if not result["has_rrsig"]:
            result["details"].append("No RRSIG found on A records")
    except Exception:
        pass

    # Final determination
    result["dnssec_enabled"] = result["has_dnskey"] and result["has_ds"]

    if result["dnssec_enabled"]:
        result["verdict"] = "DNSSEC is ENABLED - DNS responses are cryptographically signed"
    elif result["has_dnskey"] and not result["has_ds"]:
        result["verdict"] = (
            "PARTIAL - Domain has DNSKEY but no DS at parent. "
            "DNSSEC chain of trust is broken."
        )
    else:
        result["verdict"] = "DNSSEC is NOT enabled - DNS responses can be spoofed"

    return result


# ===========================================================================
# HELPER FUNCTIONS
# ===========================================================================

def _dnssec_algorithm_name(algo_num: int) -> str:
    """Map DNSSEC algorithm numbers to human-readable names."""
    algorithms = {
        1: "RSA/MD5 (deprecated, insecure)",
        3: "DSA/SHA-1 (deprecated)",
        5: "RSA/SHA-1 (legacy)",
        7: "RSASHA1-NSEC3-SHA1",
        8: "RSA/SHA-256 (recommended)",
        10: "RSA/SHA-512",
        13: "ECDSA/P-256/SHA-256 (recommended)",
        14: "ECDSA/P-384/SHA-384",
        15: "Ed25519 (modern, recommended)",
        16: "Ed448",
    }
    return algorithms.get(algo_num, f"Unknown ({algo_num})")
