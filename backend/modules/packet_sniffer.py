"""
NetSentinel - Packet Sniffer Module
====================================
This module provides packet capture and deep analysis capabilities.
It uses scapy's sniff() function to capture live network traffic and
decode each packet into human-readable dictionaries.

EDUCATIONAL NOTE: Packet sniffing is the process of intercepting and
analyzing network packets as they pass through a network interface.
This is essential for network debugging, security analysis, and
understanding how protocols work at the wire level.

Tools like Wireshark and tcpdump use similar techniques. Running a
packet sniffer requires elevated privileges (root/admin) because it
puts the network interface into "promiscuous mode" where it receives
ALL packets on the wire, not just those addressed to it.
"""

import time
import threading
from datetime import datetime
from collections import Counter, defaultdict
from typing import Callable, Optional

# Scapy imports for packet capture and dissection
from scapy.all import (
    sniff, Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw, conf
)

MODULE_INFO = {
    "name": "Packet Sniffer",
    "description": "Live packet capture, deep protocol analysis, and traffic statistics",
    "tools_used": ["scapy"],
    "concepts_covered": [
        "Packet capture (sniffing)",
        "Protocol dissection (Ethernet, IP, TCP, UDP, ICMP, ARP, DNS)",
        "Promiscuous mode",
        "BPF (Berkeley Packet Filter) syntax",
        "Traffic analysis and statistics",
    ],
}

# ---------------------------------------------------------------------------
# Module-level state for the capture thread.
# We use a threading.Event to signal the sniffer to stop. This is the
# standard Python pattern for cancellable background tasks.
# ---------------------------------------------------------------------------
_capture_stop_event = threading.Event()
_capture_thread: Optional[threading.Thread] = None
_captured_packets: list = []


def start_capture(
    interface: str,
    filter_str: str = "",
    count: int = 100,
    callback: Optional[Callable] = None,
) -> list[dict]:
    """
    Start capturing packets on the specified network interface.

    HOW IT WORKS:
    1. scapy's sniff() function opens a raw socket on the interface
    2. It puts the interface in promiscuous mode (receives ALL traffic)
    3. Each packet is passed to our callback function for processing
    4. We decode every packet into a readable dictionary

    BPF FILTER SYNTAX (same as tcpdump/Wireshark capture filters):
        "tcp"              - Only TCP packets
        "udp"              - Only UDP packets
        "port 80"          - Traffic on port 80
        "host 192.168.1.1" - Traffic to/from this IP
        "tcp and port 443" - HTTPS traffic only
        "icmp"             - Only ICMP (ping) packets

    Args:
        interface:  Network interface name (e.g., "eth0", "en0", "wlan0")
        filter_str: BPF filter string to capture only specific traffic
        count:      Maximum number of packets to capture (0 = unlimited)
        callback:   Optional function called with each decoded packet dict

    Returns:
        List of decoded packet dicts when capture completes
    """
    global _capture_stop_event, _capture_thread, _captured_packets

    # Reset state from any previous capture
    _capture_stop_event.clear()
    _captured_packets = []

    def _packet_handler(packet):
        """
        Internal callback invoked by scapy for each captured packet.
        We decode the packet and optionally pass it to the user's callback.
        """
        # Check if we've been asked to stop
        if _capture_stop_event.is_set():
            return

        # Decode the raw scapy packet into a readable dictionary
        decoded = decode_packet(packet)
        _captured_packets.append(decoded)

        # If the caller provided a callback, invoke it with the decoded packet
        if callback:
            try:
                callback(decoded)
            except Exception:
                pass  # Don't let callback errors crash the sniffer

    def _capture_worker():
        """Background thread that runs the actual packet capture."""
        try:
            sniff(
                iface=interface,
                filter=filter_str if filter_str else None,
                prn=_packet_handler,
                count=count if count > 0 else 0,
                # stop_filter checks after each packet if we should stop
                stop_filter=lambda _: _capture_stop_event.is_set(),
                store=False,  # Don't store packets in memory twice
            )
        except PermissionError:
            _captured_packets.append({
                "error": "Permission denied. Packet capture requires root privileges."
            })
        except Exception as e:
            _captured_packets.append({"error": f"Capture failed: {str(e)}"})

    # Start capture in a background thread so it doesn't block the caller
    _capture_thread = threading.Thread(target=_capture_worker, daemon=True)
    _capture_thread.start()

    # If count > 0, wait for the capture to finish (with a generous timeout)
    if count > 0:
        _capture_thread.join(timeout=count * 2 + 30)

    return _captured_packets


def stop_capture() -> dict:
    """
    Stop an ongoing packet capture.

    HOW IT WORKS:
    We use a threading.Event as a signal flag. When we set the event,
    the capture thread's stop_filter will return True on the next packet,
    causing sniff() to exit cleanly.

    Returns:
        Dict with capture summary: total packets, duration info
    """
    global _capture_stop_event, _capture_thread

    _capture_stop_event.set()

    if _capture_thread and _capture_thread.is_alive():
        # Give the thread a moment to finish cleanly
        _capture_thread.join(timeout=5)

    total = len(_captured_packets)
    return {
        "status": "stopped",
        "total_packets_captured": total,
        "packets": _captured_packets,
    }


def decode_packet(packet) -> dict:
    """
    Deep-decode a scapy packet into a human-readable dictionary.

    HOW IT WORKS:
    Network packets are structured in layers (the OSI model):
        Layer 2 (Data Link):  Ethernet frame - MAC addresses
        Layer 3 (Network):    IP header - IP addresses, TTL
        Layer 4 (Transport):  TCP/UDP header - ports, flags
        Layer 7 (Application): HTTP, DNS, etc. - actual data

    We peel apart each layer and extract the most useful fields.

    Args:
        packet: A scapy packet object

    Returns:
        Dict with all decoded fields from every layer
    """
    decoded = {
        "timestamp": datetime.now().isoformat(),
        "src_ip": None,
        "dst_ip": None,
        "src_mac": None,
        "dst_mac": None,
        "protocol": get_protocol_name(packet),
        "src_port": None,
        "dst_port": None,
        "length": len(packet),
        "summary": packet.summary(),
        "raw_hex": bytes(packet).hex()[:200],  # First 100 bytes in hex
        "layers": [],
    }

    # --- Layer 2: Ethernet ---
    # The Ethernet frame wraps everything; it contains source and destination
    # MAC addresses and an EtherType field indicating the next layer protocol
    if packet.haslayer(Ether):
        ether = packet[Ether]
        decoded["src_mac"] = ether.src
        decoded["dst_mac"] = ether.dst
        decoded["layers"].append({
            "name": "Ethernet",
            "src_mac": ether.src,
            "dst_mac": ether.dst,
            "type": hex(ether.type),
            # Common EtherTypes: 0x0800=IPv4, 0x0806=ARP, 0x86DD=IPv6
            "type_name": _ethertype_name(ether.type),
        })

    # --- Layer 3: IP (IPv4) ---
    # The IP header contains source/destination addresses, TTL, protocol
    # number, and fragmentation info
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        decoded["src_ip"] = ip_layer.src
        decoded["dst_ip"] = ip_layer.dst
        decoded["layers"].append({
            "name": "IPv4",
            "src": ip_layer.src,
            "dst": ip_layer.dst,
            "ttl": ip_layer.ttl,
            "protocol": ip_layer.proto,
            # Protocol numbers: 1=ICMP, 6=TCP, 17=UDP
            "protocol_name": _ip_proto_name(ip_layer.proto),
            "id": ip_layer.id,
            "flags": str(ip_layer.flags),
            "length": ip_layer.len,
        })

    # --- Layer 3: IPv6 ---
    if packet.haslayer(IPv6):
        ipv6 = packet[IPv6]
        decoded["src_ip"] = ipv6.src
        decoded["dst_ip"] = ipv6.dst
        decoded["layers"].append({
            "name": "IPv6",
            "src": ipv6.src,
            "dst": ipv6.dst,
            "hop_limit": ipv6.hlim,
            "next_header": ipv6.nh,
            "flow_label": ipv6.fl,
        })

    # --- Layer 4: TCP ---
    # TCP provides reliable, ordered delivery. The header includes port
    # numbers, sequence numbers, and flags that control the connection state.
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        decoded["src_port"] = tcp.sport
        decoded["dst_port"] = tcp.dport
        # TCP flags are critical for understanding connection state:
        # SYN = start connection, ACK = acknowledge, FIN = end connection,
        # RST = reset/abort, PSH = push data immediately
        flags = str(tcp.flags)
        decoded["layers"].append({
            "name": "TCP",
            "src_port": tcp.sport,
            "dst_port": tcp.dport,
            "seq": tcp.seq,
            "ack": tcp.ack,
            "flags": flags,
            "flags_explained": _explain_tcp_flags(flags),
            "window": tcp.window,
        })

    # --- Layer 4: UDP ---
    # UDP is connectionless and lightweight - no handshake, no guaranteed
    # delivery. Used for DNS, streaming, gaming, VoIP.
    if packet.haslayer(UDP):
        udp = packet[UDP]
        decoded["src_port"] = udp.sport
        decoded["dst_port"] = udp.dport
        decoded["layers"].append({
            "name": "UDP",
            "src_port": udp.sport,
            "dst_port": udp.dport,
            "length": udp.len,
        })

    # --- ICMP ---
    # ICMP carries error messages and operational info (ping, traceroute)
    if packet.haslayer(ICMP):
        icmp = packet[ICMP]
        decoded["layers"].append({
            "name": "ICMP",
            "type": icmp.type,
            "code": icmp.code,
            "type_name": _icmp_type_name(icmp.type),
        })

    # --- ARP ---
    # ARP maps IP addresses to MAC addresses on the local network
    if packet.haslayer(ARP):
        arp = packet[ARP]
        decoded["src_ip"] = arp.psrc
        decoded["dst_ip"] = arp.pdst
        decoded["layers"].append({
            "name": "ARP",
            "operation": "Request" if arp.op == 1 else "Reply",
            "sender_mac": arp.hwsrc,
            "sender_ip": arp.psrc,
            "target_mac": arp.hwdst,
            "target_ip": arp.pdst,
        })

    # --- DNS ---
    # DNS translates domain names to IP addresses
    if packet.haslayer(DNS):
        dns = packet[DNS]
        dns_info = {
            "name": "DNS",
            "id": dns.id,
            "qr": "Response" if dns.qr else "Query",
            "opcode": dns.opcode,
            "query_count": dns.qdcount,
            "answer_count": dns.ancount,
        }
        # Extract the queried domain name
        if dns.qd:
            dns_info["query_name"] = dns.qd.qname.decode("utf-8", errors="replace")
        decoded["layers"].append(dns_info)

    # --- Raw payload ---
    # Any remaining data that scapy couldn't parse into a known protocol
    if packet.haslayer(Raw):
        raw_data = bytes(packet[Raw].load)
        decoded["layers"].append({
            "name": "Raw Payload",
            "length": len(raw_data),
            "preview": raw_data[:100].decode("utf-8", errors="replace"),
            "hex_preview": raw_data[:50].hex(),
        })

    return decoded


def get_protocol_name(packet) -> str:
    """
    Determine the highest-level (most specific) protocol name for a packet.

    HOW IT WORKS:
    We check for protocol layers from highest to lowest. The first match
    is the most specific protocol name for this packet.

    For example, a DNS packet has layers: Ether / IP / UDP / DNS
    We want to report "DNS", not "UDP" or "IP".

    Args:
        packet: A scapy packet object

    Returns:
        Human-readable protocol name string
    """
    # Check from most specific to least specific
    if packet.haslayer(DNS):
        return "DNS"
    if packet.haslayer(ARP):
        arp = packet[ARP]
        return "ARP Request" if arp.op == 1 else "ARP Reply"
    if packet.haslayer(ICMP):
        icmp = packet[ICMP]
        return f"ICMP ({_icmp_type_name(icmp.type)})"
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        # Identify common application protocols by port number
        port = min(tcp.sport, tcp.dport)  # Use the lower port (usually server)
        well_known = {
            80: "HTTP", 443: "HTTPS", 22: "SSH", 21: "FTP",
            25: "SMTP", 53: "DNS/TCP", 110: "POP3", 143: "IMAP",
            3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
            3389: "RDP", 8080: "HTTP-Alt",
        }
        return well_known.get(port, f"TCP/{port}")
    if packet.haslayer(UDP):
        udp = packet[UDP]
        port = min(udp.sport, udp.dport)
        well_known = {
            53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP",
            161: "SNMP", 162: "SNMP-Trap", 5353: "mDNS",
            137: "NetBIOS", 138: "NetBIOS", 1900: "SSDP/UPnP",
        }
        return well_known.get(port, f"UDP/{port}")
    if packet.haslayer(IPv6):
        return "IPv6"
    if packet.haslayer(IP):
        return "IP"
    if packet.haslayer(Ether):
        return "Ethernet"
    return "Unknown"


def analyze_capture(packets: list[dict]) -> dict:
    """
    Generate statistical analysis of captured packets.

    Provides a high-level overview of network traffic patterns including
    protocol distribution, most active hosts, and traffic volume.

    This type of analysis is what a network analyst uses to:
    - Identify unusual traffic patterns (possible attacks)
    - Find bandwidth-heavy hosts
    - Understand normal network behavior (baseline)

    Args:
        packets: List of decoded packet dicts from decode_packet()

    Returns:
        Dict with analysis results: protocol_distribution, top_sources,
        top_destinations, avg_packet_size, total_bytes, duration, etc.
    """
    if not packets:
        return {"error": "No packets to analyze"}

    # Count occurrences of each protocol
    protocol_counts = Counter()
    # Track traffic per source and destination IP
    src_traffic = defaultdict(int)  # IP -> total bytes sent
    dst_traffic = defaultdict(int)  # IP -> total bytes received
    # Track all packet sizes for statistics
    sizes = []
    # Track port usage
    port_counts = Counter()

    for pkt in packets:
        if "error" in pkt:
            continue

        protocol_counts[pkt.get("protocol", "Unknown")] += 1
        size = pkt.get("length", 0)
        sizes.append(size)

        src_ip = pkt.get("src_ip")
        dst_ip = pkt.get("dst_ip")
        if src_ip:
            src_traffic[src_ip] += size
        if dst_ip:
            dst_traffic[dst_ip] += size

        # Track destination ports (services being accessed)
        dst_port = pkt.get("dst_port")
        if dst_port:
            port_counts[dst_port] += 1

    total_bytes = sum(sizes)
    avg_size = total_bytes / len(sizes) if sizes else 0

    # Sort top talkers by total traffic volume
    top_sources = sorted(
        src_traffic.items(), key=lambda x: x[1], reverse=True
    )[:10]
    top_destinations = sorted(
        dst_traffic.items(), key=lambda x: x[1], reverse=True
    )[:10]
    top_ports = sorted(
        port_counts.items(), key=lambda x: x[1], reverse=True
    )[:10]

    # Calculate protocol distribution as percentages
    total_packets = sum(protocol_counts.values())
    protocol_distribution = {
        proto: {
            "count": count,
            "percentage": round(count / total_packets * 100, 1),
        }
        for proto, count in protocol_counts.most_common()
    }

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "average_packet_size": round(avg_size, 1),
        "min_packet_size": min(sizes) if sizes else 0,
        "max_packet_size": max(sizes) if sizes else 0,
        "protocol_distribution": protocol_distribution,
        "top_sources": [
            {"ip": ip, "bytes": b} for ip, b in top_sources
        ],
        "top_destinations": [
            {"ip": ip, "bytes": b} for ip, b in top_destinations
        ],
        "top_ports": [
            {"port": port, "count": cnt} for port, cnt in top_ports
        ],
        "unique_source_ips": len(src_traffic),
        "unique_destination_ips": len(dst_traffic),
    }


# ===========================================================================
# HELPER FUNCTIONS
# ===========================================================================

def _ethertype_name(ethertype: int) -> str:
    """Map EtherType numbers to human-readable names."""
    types = {
        0x0800: "IPv4",
        0x0806: "ARP",
        0x86DD: "IPv6",
        0x8100: "802.1Q VLAN",
        0x88CC: "LLDP",
        0x8847: "MPLS",
    }
    return types.get(ethertype, f"Unknown (0x{ethertype:04X})")


def _ip_proto_name(proto: int) -> str:
    """Map IP protocol numbers to names (IANA assigned)."""
    protocols = {
        1: "ICMP",
        2: "IGMP",
        6: "TCP",
        17: "UDP",
        41: "IPv6-in-IPv4",
        47: "GRE",
        50: "ESP",
        51: "AH",
        58: "ICMPv6",
        89: "OSPF",
        132: "SCTP",
    }
    return protocols.get(proto, f"Unknown ({proto})")


def _icmp_type_name(icmp_type: int) -> str:
    """Map ICMP type numbers to descriptive names."""
    types = {
        0: "Echo Reply (Pong)",
        3: "Destination Unreachable",
        4: "Source Quench",
        5: "Redirect",
        8: "Echo Request (Ping)",
        9: "Router Advertisement",
        10: "Router Solicitation",
        11: "Time Exceeded (TTL expired)",
        12: "Parameter Problem",
        13: "Timestamp Request",
        14: "Timestamp Reply",
    }
    return types.get(icmp_type, f"Unknown ({icmp_type})")


def _explain_tcp_flags(flags: str) -> str:
    """
    Explain what TCP flags mean in a connection context.

    TCP FLAGS and their meaning:
        S (SYN)  - Synchronize: starts a new connection
        A (ACK)  - Acknowledge: confirms receipt of data
        F (FIN)  - Finish: gracefully closes a connection
        R (RST)  - Reset: abruptly closes a connection
        P (PSH)  - Push: send data immediately (don't buffer)
        U (URG)  - Urgent: packet contains urgent data
        E (ECE)  - ECN-Echo: congestion notification
        C (CWR)  - Congestion Window Reduced

    Common flag combinations:
        S      -> SYN       (step 1 of three-way handshake)
        SA     -> SYN-ACK   (step 2 of three-way handshake)
        A      -> ACK       (step 3 of three-way handshake / data ack)
        PA     -> PSH-ACK   (sending data)
        FA     -> FIN-ACK   (closing connection)
        R      -> RST       (connection refused/reset)
    """
    explanations = {
        "S": "SYN - Connection initiation (3-way handshake step 1)",
        "SA": "SYN-ACK - Connection accepted (3-way handshake step 2)",
        "A": "ACK - Acknowledgment",
        "PA": "PSH-ACK - Data transfer (push immediately)",
        "FA": "FIN-ACK - Connection closing",
        "RA": "RST-ACK - Connection reset (error/rejection)",
        "R": "RST - Connection forcibly reset",
        "F": "FIN - Connection finish request",
    }
    return explanations.get(flags, f"Flags: {flags}")
