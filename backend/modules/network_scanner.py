"""
NetSentinel - Network Scanner Module
=====================================
This module provides network discovery and port scanning capabilities.
It uses scapy for low-level packet crafting and socket for service detection.

EDUCATIONAL NOTE: Network scanning is the process of discovering active hosts,
open ports, and services on a network. This is typically the first step in
network reconnaissance. Tools like Nmap use similar techniques internally.
"""

import socket
import struct
import time
import subprocess
import platform
from typing import Optional

# Scapy imports - scapy is a powerful packet manipulation library
# It lets us craft, send, and receive network packets at a very low level
from scapy.all import (
    ARP, Ether, IP, TCP, UDP, ICMP, sr1, sr, srp, conf
)

# MODULE_INFO provides metadata about this module for the UI and documentation
MODULE_INFO = {
    "name": "Network Scanner",
    "description": "Network discovery, port scanning, OS fingerprinting, and traceroute",
    "tools_used": ["scapy", "socket"],
    "concepts_covered": [
        "ARP scanning",
        "TCP/UDP port scanning",
        "ICMP ping sweep",
        "OS fingerprinting via TTL analysis",
        "MAC address vendor resolution",
        "Traceroute with TTL manipulation",
    ],
}

# ---------------------------------------------------------------------------
# Common OUI (Organizationally Unique Identifier) prefixes for MAC vendors.
# In production you would load a full OUI database; here we include a small
# sample for educational purposes. The first 3 octets of a MAC address
# identify the manufacturer.
# ---------------------------------------------------------------------------
_OUI_DATABASE: dict[str, str] = {
    "00:00:0C": "Cisco Systems",
    "00:1A:2B": "Ayecom Technology",
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:1C:42": "Parallels",
    "08:00:27": "Oracle VirtualBox",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "AC:DE:48": "Private (locally administered)",
    "00:1B:44": "SanDisk",
    "3C:5A:B4": "Google",
    "F8:FF:C2": "Apple",
    "A4:83:E7": "Apple",
    "00:17:88": "Philips Lighting",
    "AA:BB:CC": "Unknown (example)",
    "FC:FB:FB": "Cisco Systems",
    "00:14:22": "Dell",
    "D4:BE:D9": "Dell",
    "70:B3:D5": "IEEE Registration Authority",
    "00:25:90": "Super Micro Computer",
    "00:1E:67": "Intel Corporate",
    "00:1F:16": "Wistron",
}

# ---------------------------------------------------------------------------
# TTL-to-OS mapping for basic OS fingerprinting.
# When an OS sends an IP packet, it sets an initial TTL (Time To Live).
# Different operating systems use different default TTL values:
#   - Linux/Unix typically use 64
#   - Windows typically uses 128
#   - Cisco/network devices often use 255
# As the packet traverses routers, each hop decrements TTL by 1.
# ---------------------------------------------------------------------------
_TTL_OS_MAP = [
    (64, "Linux/Unix/macOS"),
    (128, "Windows"),
    (255, "Cisco/Solaris/Network Device"),
    (60, "Older Linux Kernel"),
    (32, "Windows 95/98"),
]


def get_mac_vendor(mac: str) -> str:
    """
    Resolve a MAC address to its vendor/manufacturer name.

    HOW IT WORKS:
    Every network interface card (NIC) has a unique MAC address. The first
    3 octets (24 bits) are the OUI assigned by IEEE to the manufacturer.
    By looking up these 3 octets we can determine who made the device.

    Args:
        mac: MAC address string in format "AA:BB:CC:DD:EE:FF"

    Returns:
        Vendor name string, or "Unknown" if not found.
    """
    try:
        # Normalize the MAC: uppercase, colon-separated
        mac_upper = mac.upper().replace("-", ":")
        # Extract the first 3 octets (the OUI portion)
        oui = ":".join(mac_upper.split(":")[:3])
        return _OUI_DATABASE.get(oui, "Unknown")
    except Exception as e:
        return f"Error: {e}"


def arp_scan(network: str) -> list[dict]:
    """
    Perform an ARP scan on a network range to discover active hosts.

    HOW IT WORKS:
    ARP (Address Resolution Protocol) maps IP addresses to MAC addresses on
    a local network. We broadcast an ARP request asking "who has <IP>?" to
    every possible IP in the subnet. Devices that are online will reply with
    their MAC address.

    This is similar to what `arp-scan -l` or `nmap -sn -PR` does.

    ARP scanning only works on the LOCAL network (same Layer 2 broadcast
    domain) because ARP packets are not routed across subnets.

    Packet structure:
        Ether(dst="ff:ff:ff:ff:ff:ff")  <- Broadcast Ethernet frame
        ARP(pdst="192.168.1.0/24")      <- ARP request for the subnet

    Args:
        network: CIDR notation network range, e.g. "192.168.1.0/24"

    Returns:
        List of dicts with keys: ip, mac, vendor, hostname
    """
    results = []
    try:
        # Craft the ARP request packet:
        # - Ether(dst="ff:ff:ff:ff:ff:ff") creates a broadcast Ethernet frame
        #   so ALL devices on the LAN will receive this
        # - ARP(pdst=network) is the ARP request asking for all IPs in range
        arp_request = ARP(pdst=network)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast / arp_request

        # srp() sends the packet at Layer 2 (Ethernet) and collects responses
        # timeout=3 means wait 3 seconds for replies
        # verbose=False suppresses scapy's own output
        answered, _ = srp(packet, timeout=3, verbose=False)

        for sent, received in answered:
            # Each response contains the IP and MAC of a live host
            ip_addr = received.psrc   # Source IP from ARP reply
            mac_addr = received.hwsrc  # Source MAC from ARP reply

            # Try to resolve the hostname via reverse DNS
            hostname = ""
            try:
                hostname = socket.gethostbyaddr(ip_addr)[0]
            except socket.herror:
                # Reverse DNS failed - host has no PTR record
                hostname = ""

            results.append({
                "ip": ip_addr,
                "mac": mac_addr,
                "vendor": get_mac_vendor(mac_addr),
                "hostname": hostname,
            })

    except PermissionError:
        # ARP scanning requires root/admin privileges because it sends
        # raw Ethernet frames
        return [{"error": "Permission denied. ARP scanning requires root privileges."}]
    except Exception as e:
        return [{"error": f"ARP scan failed: {str(e)}"}]

    return results


def port_scan(target: str, ports: str = "1-1024") -> list[dict]:
    """
    Scan ports on a target host to find open services.

    HOW IT WORKS:
    A port scan sends connection attempts to each port on the target.
    We use the TCP three-way handshake:
        1. Client sends SYN (synchronize) to the port
        2. If the port is OPEN, server replies with SYN-ACK
        3. If the port is CLOSED, server replies with RST (reset)
        4. If the port is FILTERED, there is no reply (firewall drops it)

    For efficiency, we use socket.connect_ex() which attempts a full TCP
    connection. A return code of 0 means the port is open.

    Args:
        target: IP address or hostname to scan
        ports:  Port range string like "1-1024", "80,443,8080", or "22"

    Returns:
        List of dicts with keys: port, state, service, banner
    """
    results = []

    # Parse the port specification into a list of integers
    port_list = _parse_ports(ports)

    # Resolve hostname to IP if needed
    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        return [{"error": f"Cannot resolve hostname: {target}"}]

    for port in port_list:
        result = {"port": port, "state": "closed", "service": "", "banner": ""}

        try:
            # Create a TCP socket (AF_INET = IPv4, SOCK_STREAM = TCP)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            # Set a timeout so we don't wait forever on filtered ports
            sock.settimeout(1.5)

            # connect_ex() returns 0 on success (port open), or an error code
            # This is non-blocking unlike connect() which raises an exception
            code = sock.connect_ex((target_ip, port))

            if code == 0:
                result["state"] = "open"

                # Try to identify the service name from the well-known port list
                try:
                    result["service"] = socket.getservbyport(port, "tcp")
                except OSError:
                    result["service"] = "unknown"

                # Attempt banner grabbing: send a probe and read the response
                # Many services (FTP, SSH, SMTP, HTTP) send a banner on connect
                try:
                    sock.settimeout(2)
                    # Send a generic HTTP-like probe for web servers
                    if port in (80, 8080, 8000, 8443, 443):
                        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    else:
                        # For other services, just wait for a banner
                        sock.send(b"\r\n")
                    banner = sock.recv(1024).decode("utf-8", errors="replace").strip()
                    result["banner"] = banner[:200]  # Limit banner length
                except (socket.timeout, ConnectionResetError, BrokenPipeError):
                    pass
            else:
                # Non-zero return means port is closed or filtered
                result["state"] = "closed"

            sock.close()

        except socket.timeout:
            # Timeout typically means a firewall is silently dropping packets
            result["state"] = "filtered"
        except Exception as e:
            result["state"] = "error"
            result["banner"] = str(e)

        # Only include open or filtered ports (skip closed for cleaner output)
        if result["state"] in ("open", "filtered"):
            results.append(result)

    return results


def ping_sweep(network: str) -> list[dict]:
    """
    Perform an ICMP ping sweep to find live hosts on a network.

    HOW IT WORKS:
    ICMP (Internet Control Message Protocol) Echo Request (type 8) is what
    the `ping` command uses. We send an Echo Request to each IP in the range
    and check for Echo Reply (type 0). If a host replies, it is alive.

    NOTE: Some hosts block ICMP (firewalls drop ping), so this may miss
    hosts that would be found by ARP scanning on a local network.

    Args:
        network: CIDR notation like "192.168.1.0/24"

    Returns:
        List of dicts: {ip, alive, latency_ms}
    """
    results = []

    try:
        # We use scapy to send ICMP packets to each host in the range
        # IP(dst=network) automatically expands the CIDR into individual IPs
        # ICMP() defaults to Echo Request (type=8, code=0)
        packet = IP(dst=network) / ICMP()

        # sr() sends at Layer 3 and collects responses
        # timeout=2 gives hosts 2 seconds to reply
        answered, unanswered = sr(packet, timeout=2, verbose=False)

        # Process hosts that replied
        for sent, received in answered:
            # Calculate round-trip time (latency)
            latency = (received.time - sent.sent_time) * 1000  # Convert to ms
            results.append({
                "ip": received.src,
                "alive": True,
                "latency_ms": round(latency, 2),
            })

        # Record hosts that did not reply
        for sent in unanswered:
            results.append({
                "ip": sent.dst,
                "alive": False,
                "latency_ms": None,
            })

    except PermissionError:
        return [{"error": "Permission denied. Ping sweep requires root privileges."}]
    except Exception as e:
        return [{"error": f"Ping sweep failed: {str(e)}"}]

    return results


def os_detect(target: str) -> dict:
    """
    Basic OS fingerprinting using TTL analysis and TCP window size.

    HOW IT WORKS:
    Different operating systems set different default values for:
      - TTL (Time To Live): Linux=64, Windows=128, Cisco=255
      - TCP Window Size: varies by OS and version
      - TCP Options: each OS supports different TCP options

    By sending an ICMP ping and a TCP SYN, we can read these values from
    the response and make an educated guess about the target's OS.

    This is a SIMPLIFIED version of what Nmap's -O flag does. Nmap sends
    many more probes for higher accuracy.

    Args:
        target: IP address or hostname

    Returns:
        Dict with keys: target, ttl, ttl_guess, tcp_window, tcp_window_guess,
                        os_guess, confidence, method
    """
    result = {
        "target": target,
        "ttl": None,
        "ttl_guess": "Unknown",
        "tcp_window": None,
        "tcp_window_guess": "Unknown",
        "os_guess": "Unknown",
        "confidence": "low",
        "method": "TTL + TCP Window analysis",
    }

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        result["error"] = f"Cannot resolve hostname: {target}"
        return result

    # --- Step 1: Send ICMP Echo Request and analyze TTL ---
    # The TTL in the reply tells us the initial TTL minus the number of hops.
    # If we see TTL=61 and the target is 3 hops away, initial TTL was 64 (Linux).
    try:
        icmp_reply = sr1(
            IP(dst=target_ip) / ICMP(), timeout=3, verbose=False
        )
        if icmp_reply:
            ttl = icmp_reply.ttl
            result["ttl"] = ttl

            # Guess the initial TTL by rounding up to the nearest known default
            # Common defaults: 32, 60, 64, 128, 255
            initial_ttl = _guess_initial_ttl(ttl)
            for known_ttl, os_name in _TTL_OS_MAP:
                if initial_ttl == known_ttl:
                    result["ttl_guess"] = os_name
                    break
    except Exception:
        pass

    # --- Step 2: Send TCP SYN to port 80 and analyze TCP Window size ---
    # The TCP window size in the SYN-ACK reveals information about the OS.
    # Different OS families use characteristic window sizes.
    try:
        # Send a SYN packet to port 80 (commonly open on web servers)
        syn_packet = IP(dst=target_ip) / TCP(dport=80, flags="S")
        tcp_reply = sr1(syn_packet, timeout=3, verbose=False)

        if tcp_reply and tcp_reply.haslayer(TCP):
            window = tcp_reply[TCP].window
            result["tcp_window"] = window

            # Analyze TCP window size for OS hints
            if window == 65535:
                result["tcp_window_guess"] = "Windows (pre-Vista) / FreeBSD"
            elif window == 5840:
                result["tcp_window_guess"] = "Linux (older kernel)"
            elif window == 14600:
                result["tcp_window_guess"] = "Linux (newer kernel)"
            elif window == 29200:
                result["tcp_window_guess"] = "Linux (kernel 3.x+)"
            elif window == 8192:
                result["tcp_window_guess"] = "Windows Vista/7/Server 2008"
            elif window in (64240, 65535):
                result["tcp_window_guess"] = "Windows 10/11 or macOS"
            else:
                result["tcp_window_guess"] = f"Non-standard window ({window})"

            # Send RST to close the half-open connection we just created
            # This is good practice to not leave half-open connections
            rst = IP(dst=target_ip) / TCP(
                dport=80, sport=tcp_reply[TCP].dport, flags="R"
            )
            sr1(rst, timeout=1, verbose=False)

    except Exception:
        pass

    # --- Step 3: Combine the guesses ---
    # If both methods agree, we have higher confidence
    if result["ttl_guess"] != "Unknown":
        result["os_guess"] = result["ttl_guess"]
        result["confidence"] = "medium"

    if result["tcp_window_guess"] != "Unknown":
        if result["os_guess"] == "Unknown":
            result["os_guess"] = result["tcp_window_guess"]
            result["confidence"] = "medium"
        elif result["ttl_guess"].split("/")[0] in result["tcp_window_guess"]:
            # Both methods agree on the same OS family
            result["confidence"] = "high"
        else:
            # Methods disagree - report both
            result["os_guess"] = (
                f"{result['ttl_guess']} (TTL) / {result['tcp_window_guess']} (TCP)"
            )
            result["confidence"] = "low"

    return result


def traceroute(target: str) -> list[dict]:
    """
    Perform a traceroute to discover the path packets take to reach a target.

    HOW IT WORKS:
    Traceroute exploits the TTL (Time To Live) field in IP packets.
    Each router that forwards a packet decrements the TTL by 1. When TTL
    reaches 0, the router drops the packet and sends back an ICMP
    "Time Exceeded" message (type 11).

    By sending packets with incrementing TTL values (1, 2, 3, ...),
    we can discover each router (hop) along the path:
      - TTL=1: First router replies with ICMP Time Exceeded
      - TTL=2: Second router replies
      - ... and so on until we reach the destination

    Args:
        target: IP address or hostname

    Returns:
        List of dicts: {hop, ip, latency_ms}
    """
    results = []
    max_hops = 30  # Standard maximum hop count

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        return [{"error": f"Cannot resolve hostname: {target}"}]

    try:
        for ttl in range(1, max_hops + 1):
            # Create an ICMP packet with the current TTL value
            # Each hop along the path will decrement TTL by 1
            packet = IP(dst=target_ip, ttl=ttl) / ICMP()

            # Send the packet and wait for a response
            start_time = time.time()
            reply = sr1(packet, timeout=3, verbose=False)
            elapsed = (time.time() - start_time) * 1000  # Convert to ms

            if reply is None:
                # No response - this hop might be filtering ICMP
                results.append({
                    "hop": ttl,
                    "ip": "*",
                    "latency_ms": None,
                })
            else:
                # We got a response - record the router's IP
                hop_ip = reply.src

                # Try to resolve the hostname of this hop
                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(hop_ip)[0]
                except socket.herror:
                    pass

                results.append({
                    "hop": ttl,
                    "ip": hop_ip,
                    "hostname": hostname,
                    "latency_ms": round(elapsed, 2),
                })

                # Check if we've reached the final destination
                # ICMP type 0 = Echo Reply (we reached the target)
                # ICMP type 11 = Time Exceeded (intermediate router)
                if reply.type == 0:
                    break

    except PermissionError:
        return [{"error": "Permission denied. Traceroute requires root privileges."}]
    except Exception as e:
        return [{"error": f"Traceroute failed: {str(e)}"}]

    return results


# ===========================================================================
# HELPER FUNCTIONS (private, not part of the public API)
# ===========================================================================

def _parse_ports(ports_str: str) -> list[int]:
    """
    Parse a port specification string into a list of port numbers.

    Supports formats:
        "80"          -> [80]
        "80,443,8080" -> [80, 443, 8080]
        "1-1024"      -> [1, 2, 3, ..., 1024]
        "22,80,100-200" -> [22, 80, 100, 101, ..., 200]
    """
    port_list = []
    for part in ports_str.split(","):
        part = part.strip()
        if "-" in part:
            # Range like "1-1024"
            start, end = part.split("-", 1)
            port_list.extend(range(int(start), int(end) + 1))
        else:
            port_list.append(int(part))
    # Ensure all ports are in the valid range 1-65535
    return [p for p in port_list if 1 <= p <= 65535]


def _guess_initial_ttl(observed_ttl: int) -> int:
    """
    Guess the initial TTL value from an observed TTL.

    As packets traverse routers, each hop decrements TTL by 1.
    We round up to the nearest common initial TTL value.

    Common initial TTL values:
        32  - Windows 95/98
        60  - Older Linux
        64  - Linux/Unix/macOS
        128 - Windows NT/2000/XP/Vista/7/8/10/11
        255 - Cisco IOS, Solaris
    """
    known_ttls = [32, 60, 64, 128, 255]
    for known in known_ttls:
        if observed_ttl <= known:
            return known
    return 255
