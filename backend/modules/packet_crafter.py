"""
=============================================================================
 NetSentinel - Packet Crafter Module
=============================================================================
 This module lets you build and send custom network packets from scratch.

 WHAT YOU'LL LEARN:
 - How network packets are structured (layers: Ethernet → IP → TCP/UDP)
 - What TCP flags mean (SYN, ACK, FIN, RST, PSH, URG)
 - How the TCP 3-way handshake works
 - How SYN scanning works (the "stealth scan")
 - The difference between TCP and UDP communication
 - How ICMP (ping) packets work
 - How ARP resolution works at the packet level

 TOOLS THIS REPLACES/WRAPS:
 - Scapy (Python packet manipulation)
 - hping3 (TCP/IP packet assembler)
 - Nmap SYN scan (-sS flag)

 ⚠️  ETHICAL USE ONLY - Sending crafted packets to networks you don't own
     may be illegal and can disrupt services.
=============================================================================
"""

from scapy.all import (
    IP, TCP, UDP, ICMP, ARP, Ether, Raw,
    sr1, sr, send, sendp, srp,
    RandShort, conf
)
import time
import socket

# ─────────────────────────────────────────────────────────────────────
# MODULE INFO
# ─────────────────────────────────────────────────────────────────────
MODULE_INFO = {
    "name": "Packet Crafter",
    "description": "Build, customize, and send network packets to understand protocols at the deepest level",
    "tools_used": ["scapy"],
    "concepts_covered": [
        "OSI model layers",
        "TCP flags and handshake",
        "SYN scanning",
        "UDP communication",
        "ICMP types and codes",
        "ARP at packet level",
        "Packet construction",
    ],
}


# ─────────────────────────────────────────────────────────────────────
# TCP FLAGS REFERENCE
# ─────────────────────────────────────────────────────────────────────
TCP_FLAGS = {
    "S": {
        "name": "SYN (Synchronize)",
        "description": (
            "Initiates a TCP connection. This is the FIRST step of the "
            "3-way handshake. The client says 'I want to connect' and "
            "proposes an initial sequence number."
        ),
        "use_in_scanning": (
            "SYN scan: Send SYN → if you get SYN-ACK back, port is open. "
            "If RST, port is closed. This is called 'stealth' scanning "
            "because the connection is never fully completed."
        ),
    },
    "A": {
        "name": "ACK (Acknowledge)",
        "description": (
            "Acknowledges received data. Part of every established TCP "
            "connection. In the 3-way handshake, the client sends ACK "
            "as the THIRD step to confirm the connection."
        ),
        "use_in_scanning": (
            "ACK scan: Used to map firewall rules. If you get RST back, "
            "the port is 'unfiltered' (firewall allows it through). "
            "No response = filtered."
        ),
    },
    "F": {
        "name": "FIN (Finish)",
        "description": (
            "Gracefully closes a TCP connection. The sender says "
            "'I'm done sending data.' Both sides must send FIN to "
            "fully close the connection (4-way teardown)."
        ),
        "use_in_scanning": (
            "FIN scan: Some firewalls only filter SYN packets. "
            "A FIN packet to a closed port gets RST back; an open "
            "port silently drops it (no response = open|filtered)."
        ),
    },
    "R": {
        "name": "RST (Reset)",
        "description": (
            "Immediately tears down a connection without graceful "
            "shutdown. Used when something is wrong — like connecting "
            "to a closed port, or rejecting an unexpected packet."
        ),
        "use_in_scanning": (
            "Receiving RST typically means the port is closed "
            "or the connection was rejected."
        ),
    },
    "P": {
        "name": "PSH (Push)",
        "description": (
            "Tells the receiver to push data to the application "
            "immediately instead of buffering. Used for real-time "
            "data like keystrokes in SSH or interactive sessions."
        ),
        "use_in_scanning": "Not typically used in scanning.",
    },
    "U": {
        "name": "URG (Urgent)",
        "description": (
            "Marks data as urgent — it should be processed before "
            "other buffered data. The Urgent Pointer field indicates "
            "where urgent data ends. Rarely used in modern protocols."
        ),
        "use_in_scanning": (
            "Xmas scan uses FIN+PSH+URG flags together. Named 'Xmas' "
            "because the packet is 'lit up like a Christmas tree.'"
        ),
    },
}


def craft_tcp_packet(
    dst_ip: str,
    dst_port: int,
    flags: str = "S",
    src_port: int = None,
    payload: str = "",
    ttl: int = 64,
    seq: int = None,
    timeout: float = 3.0,
) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ CRAFT & SEND A TCP PACKET                                       │
    │                                                                 │
    │ TCP (Transmission Control Protocol) is the backbone of most    │
    │ internet communication. Every web page, email, SSH session     │
    │ uses TCP.                                                       │
    │                                                                 │
    │ A TCP packet has:                                               │
    │   Layer 1: IP header (src IP, dst IP, TTL, protocol=6)         │
    │   Layer 2: TCP header (src port, dst port, flags, seq #)       │
    │   Layer 3: Payload (optional data)                             │
    │                                                                 │
    │ THE 3-WAY HANDSHAKE:                                           │
    │   Client → SYN → Server        (Can I connect?)               │
    │   Client ← SYN-ACK ← Server   (Yes, go ahead)                │
    │   Client → ACK → Server        (Great, connected!)            │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "type": "TCP",
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "flags_sent": flags,
        "flags_explained": get_tcp_flags_explained(flags),
        "packet_built": {},
        "response": None,
        "interpretation": "",
    }

    try:
        # Build the IP layer
        # TTL (Time To Live): decremented by each router. Prevents infinite loops.
        ip_layer = IP(dst=dst_ip, ttl=ttl)

        # Build the TCP layer
        # src_port: random high port (ephemeral) if not specified
        # seq: sequence number — tracks byte order in the stream
        tcp_layer = TCP(
            sport=src_port or int(RandShort()),
            dport=dst_port,
            flags=flags,
            seq=seq or int(RandShort()),
        )

        # Add payload if specified
        if payload:
            packet = ip_layer / tcp_layer / Raw(load=payload.encode())
        else:
            packet = ip_layer / tcp_layer

        # Record what we built (educational)
        result["packet_built"] = {
            "ip_layer": {
                "src": str(packet[IP].src),
                "dst": str(packet[IP].dst),
                "ttl": packet[IP].ttl,
                "protocol": "TCP (6)",
                "total_length": len(packet),
            },
            "tcp_layer": {
                "src_port": packet[TCP].sport,
                "dst_port": packet[TCP].dport,
                "flags": flags,
                "seq": packet[TCP].seq,
                "window": packet[TCP].window,
            },
            "payload_size": len(payload) if payload else 0,
        }

        # Send the packet and wait for response
        # sr1 = Send and Receive 1 packet (waits for first reply)
        response = sr1(packet, timeout=timeout, verbose=0)

        if response:
            # Parse the response
            resp_flags = str(response[TCP].flags) if response.haslayer(TCP) else "N/A"
            result["response"] = {
                "src_ip": response[IP].src if response.haslayer(IP) else "?",
                "flags": resp_flags,
                "flags_explained": get_tcp_flags_explained(resp_flags),
                "ttl": response[IP].ttl if response.haslayer(IP) else "?",
                "window": response[TCP].window if response.haslayer(TCP) else "?",
                "seq": response[TCP].seq if response.haslayer(TCP) else "?",
                "ack": response[TCP].ack if response.haslayer(TCP) else "?",
            }

            # Interpret what the response means
            result["interpretation"] = _interpret_tcp_response(flags, resp_flags)
        else:
            result["response"] = None
            result["interpretation"] = (
                "No response received. This could mean:\n"
                "• The port is filtered (firewall dropped the packet)\n"
                "• The host is down\n"
                "• The packet was lost in transit\n"
                "• A firewall is silently dropping your packets"
            )

    except PermissionError:
        result["interpretation"] = (
            "Permission denied. Crafting raw packets requires root/admin privileges. "
            "Run with: sudo python main.py"
        )
    except Exception as e:
        result["interpretation"] = f"Error: {str(e)}"

    return result


def _interpret_tcp_response(sent_flags: str, recv_flags: str) -> str:
    """Provide educational interpretation of the TCP exchange."""
    recv_upper = recv_flags.upper()

    if "S" in sent_flags and "SA" in recv_upper:
        return (
            "✅ PORT IS OPEN!\n"
            "You sent SYN → got SYN-ACK back.\n"
            "This is step 1-2 of the TCP 3-way handshake.\n"
            "The server is ready to accept a connection on this port.\n"
            "In a SYN scan, we DON'T send the final ACK (stealth)."
        )
    elif "S" in sent_flags and "R" in recv_upper:
        return (
            "❌ PORT IS CLOSED.\n"
            "You sent SYN → got RST (reset) back.\n"
            "The server actively refused the connection.\n"
            "The port exists but no service is listening."
        )
    elif "A" in sent_flags and "R" in recv_upper:
        return (
            "🔓 PORT IS UNFILTERED (ACK scan result).\n"
            "You sent ACK → got RST back.\n"
            "This means no firewall is blocking this port.\n"
            "Note: This doesn't tell you if the port is open/closed."
        )
    elif "F" in sent_flags and "R" in recv_upper:
        return (
            "❌ PORT IS CLOSED (FIN scan result).\n"
            "You sent FIN → got RST back.\n"
            "RFC 793 says closed ports MUST respond to FIN with RST."
        )
    else:
        return f"Sent flags: {sent_flags} → Received flags: {recv_flags}"


def craft_udp_packet(
    dst_ip: str,
    dst_port: int,
    payload: str = "",
    timeout: float = 3.0,
) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ CRAFT & SEND A UDP PACKET                                       │
    │                                                                 │
    │ UDP (User Datagram Protocol) is TCP's simpler cousin:          │
    │   • No handshake (connectionless)                              │
    │   • No guaranteed delivery                                     │
    │   • No ordering of packets                                     │
    │   • Much FASTER than TCP (less overhead)                       │
    │                                                                 │
    │ Used for: DNS (port 53), DHCP, streaming, gaming, VoIP        │
    │                                                                 │
    │ SCANNING WITH UDP:                                              │
    │ UDP scanning is tricky because open ports often don't respond. │
    │ Closed ports send back ICMP "Port Unreachable" messages.       │
    │ This makes UDP scanning slow and unreliable.                   │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "type": "UDP",
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "packet_built": {},
        "response": None,
        "interpretation": "",
    }

    try:
        ip_layer = IP(dst=dst_ip)
        udp_layer = UDP(sport=int(RandShort()), dport=dst_port)

        if payload:
            packet = ip_layer / udp_layer / Raw(load=payload.encode())
        else:
            packet = ip_layer / udp_layer

        result["packet_built"] = {
            "ip_layer": {
                "src": str(packet[IP].src),
                "dst": str(packet[IP].dst),
                "protocol": "UDP (17)",
            },
            "udp_layer": {
                "src_port": packet[UDP].sport,
                "dst_port": packet[UDP].dport,
                "length": len(packet[UDP]),
            },
            "payload_size": len(payload) if payload else 0,
        }

        response = sr1(packet, timeout=timeout, verbose=0)

        if response:
            if response.haslayer(ICMP):
                # ICMP response — typically means port is closed
                icmp_type = response[ICMP].type
                icmp_code = response[ICMP].code
                result["response"] = {
                    "type": "ICMP",
                    "icmp_type": icmp_type,
                    "icmp_code": icmp_code,
                    "meaning": _icmp_meaning(icmp_type, icmp_code),
                }
                result["interpretation"] = (
                    f"❌ Port is CLOSED. Received ICMP Type {icmp_type} Code {icmp_code}.\n"
                    f"Meaning: {_icmp_meaning(icmp_type, icmp_code)}\n"
                    "The host explicitly told us nothing is listening here."
                )
            elif response.haslayer(UDP):
                result["response"] = {
                    "type": "UDP",
                    "src_port": response[UDP].sport,
                    "data": bytes(response[UDP].payload).decode("utf-8", errors="replace")[:200],
                }
                result["interpretation"] = (
                    "✅ PORT IS OPEN! Got a UDP response.\n"
                    "The service responded with data."
                )
        else:
            result["interpretation"] = (
                "No response. For UDP this usually means:\n"
                "• Port is OPEN (service received it but didn't reply) — OR\n"
                "• Port is FILTERED (firewall dropped it)\n"
                "This ambiguity is why UDP scanning is harder than TCP."
            )

    except PermissionError:
        result["interpretation"] = "Permission denied. Run with sudo."
    except Exception as e:
        result["interpretation"] = f"Error: {str(e)}"

    return result


def craft_icmp_packet(
    dst_ip: str,
    icmp_type: int = 8,
    icmp_code: int = 0,
    payload: str = "",
    timeout: float = 3.0,
) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ CRAFT & SEND AN ICMP PACKET                                    │
    │                                                                 │
    │ ICMP (Internet Control Message Protocol) is used for network   │
    │ diagnostics. The most famous ICMP message is PING:             │
    │                                                                 │
    │   Type 8 = Echo Request ("Are you there?")                     │
    │   Type 0 = Echo Reply   ("Yes, I'm here!")                     │
    │                                                                 │
    │ Other ICMP types:                                               │
    │   Type 3  = Destination Unreachable                            │
    │   Type 5  = Redirect (used in MITM attacks!)                   │
    │   Type 11 = Time Exceeded (used by traceroute)                 │
    │                                                                 │
    │ SECURITY NOTE:                                                  │
    │ Many networks block ICMP to prevent ping sweeps and certain    │
    │ types of attacks (Ping of Death, ICMP flooding).               │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "type": "ICMP",
        "dst_ip": dst_ip,
        "icmp_type": icmp_type,
        "icmp_code": icmp_code,
        "icmp_type_name": _icmp_meaning(icmp_type, icmp_code),
        "packet_built": {},
        "response": None,
        "interpretation": "",
    }

    try:
        ip_layer = IP(dst=dst_ip)
        icmp_layer = ICMP(type=icmp_type, code=icmp_code)

        if payload:
            packet = ip_layer / icmp_layer / Raw(load=payload.encode())
        else:
            packet = ip_layer / icmp_layer

        result["packet_built"] = {
            "ip_layer": {
                "src": str(packet[IP].src),
                "dst": str(packet[IP].dst),
                "protocol": "ICMP (1)",
                "ttl": packet[IP].ttl,
            },
            "icmp_layer": {
                "type": icmp_type,
                "code": icmp_code,
                "meaning": _icmp_meaning(icmp_type, icmp_code),
            },
        }

        start_time = time.time()
        response = sr1(packet, timeout=timeout, verbose=0)
        rtt = (time.time() - start_time) * 1000  # ms

        if response:
            if response.haslayer(ICMP):
                resp_type = response[ICMP].type
                resp_code = response[ICMP].code
                result["response"] = {
                    "src_ip": response[IP].src,
                    "icmp_type": resp_type,
                    "icmp_code": resp_code,
                    "meaning": _icmp_meaning(resp_type, resp_code),
                    "ttl": response[IP].ttl,
                    "rtt_ms": round(rtt, 2),
                }

                if resp_type == 0:
                    result["interpretation"] = (
                        f"✅ Host is ALIVE! Got Echo Reply in {rtt:.1f}ms.\n"
                        f"TTL={response[IP].ttl} suggests "
                        f"{_guess_os_from_ttl(response[IP].ttl)}."
                    )
                else:
                    result["interpretation"] = (
                        f"Received ICMP Type {resp_type} Code {resp_code}: "
                        f"{_icmp_meaning(resp_type, resp_code)}"
                    )
        else:
            result["interpretation"] = (
                "No response. The host may be:\n"
                "• Down / offline\n"
                "• Blocking ICMP (many firewalls do this)\n"
                "• Too far away (TTL expired before reaching it)"
            )

    except PermissionError:
        result["interpretation"] = "Permission denied. Run with sudo."
    except Exception as e:
        result["interpretation"] = f"Error: {str(e)}"

    return result


def _icmp_meaning(icmp_type: int, icmp_code: int = 0) -> str:
    """Explain ICMP type and code combinations."""
    meanings = {
        (0, 0): "Echo Reply (Pong!)",
        (3, 0): "Network Unreachable",
        (3, 1): "Host Unreachable",
        (3, 2): "Protocol Unreachable",
        (3, 3): "Port Unreachable",
        (3, 4): "Fragmentation Needed (but DF bit set)",
        (3, 9): "Destination Network Administratively Prohibited",
        (3, 10): "Destination Host Administratively Prohibited",
        (3, 13): "Communication Administratively Prohibited (Firewall)",
        (5, 0): "Redirect for Network",
        (5, 1): "Redirect for Host",
        (8, 0): "Echo Request (Ping!)",
        (11, 0): "TTL Exceeded in Transit (Traceroute uses this!)",
        (11, 1): "Fragment Reassembly Time Exceeded",
    }
    return meanings.get((icmp_type, icmp_code), f"ICMP Type {icmp_type} Code {icmp_code}")


def _guess_os_from_ttl(ttl: int) -> str:
    """
    OS FINGERPRINTING via TTL:
    Different operating systems set different initial TTL values.
    By looking at the TTL of a response, we can guess the OS.
    The TTL decreases by 1 at each router hop.
    """
    if ttl <= 64:
        return "Linux/macOS/Unix (initial TTL ~64)"
    elif ttl <= 128:
        return "Windows (initial TTL ~128)"
    else:
        return "Cisco/Solaris (initial TTL ~255)"


def craft_arp_packet(
    target_ip: str,
    sender_ip: str = "",
    sender_mac: str = "",
    op: int = 1,
    timeout: float = 3.0,
) -> dict:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ CRAFT A CUSTOM ARP PACKET                                       │
    │                                                                 │
    │ ARP (Address Resolution Protocol) maps IP addresses to MAC     │
    │ addresses on a local network.                                  │
    │                                                                 │
    │   op=1: ARP Request  ("Who has 192.168.1.1? Tell me!")         │
    │   op=2: ARP Reply    ("192.168.1.1 is at aa:bb:cc:dd:ee:ff")  │
    │                                                                 │
    │ ARP SPOOFING:                                                   │
    │ ARP has NO authentication. Anyone can send fake ARP replies.   │
    │ By saying "Gateway IP is at MY MAC", you redirect traffic      │
    │ through your machine = Man-in-the-Middle attack.               │
    │                                                                 │
    │ DEFENSE: Use static ARP entries, Dynamic ARP Inspection (DAI), │
    │ or tools like arpwatch.                                         │
    └─────────────────────────────────────────────────────────────────┘
    """
    result = {
        "type": "ARP",
        "target_ip": target_ip,
        "op": "Request" if op == 1 else "Reply",
        "packet_built": {},
        "response": None,
        "interpretation": "",
    }

    try:
        # Build ARP packet
        arp_layer = ARP(
            op=op,
            pdst=target_ip,
            psrc=sender_ip if sender_ip else None,
            hwsrc=sender_mac if sender_mac else None,
        )

        # ARP needs an Ethernet frame (Layer 2)
        # Broadcast MAC (ff:ff:ff:ff:ff:ff) for requests
        if op == 1:
            ether_layer = Ether(dst="ff:ff:ff:ff:ff:ff")
        else:
            ether_layer = Ether()

        packet = ether_layer / arp_layer

        result["packet_built"] = {
            "ethernet": {
                "src_mac": str(packet[Ether].src),
                "dst_mac": str(packet[Ether].dst),
                "type": "ARP (0x0806)",
            },
            "arp": {
                "operation": "Request (1)" if op == 1 else "Reply (2)",
                "sender_mac": str(packet[ARP].hwsrc),
                "sender_ip": str(packet[ARP].psrc),
                "target_mac": str(packet[ARP].hwdst),
                "target_ip": str(packet[ARP].pdst),
            },
        }

        if op == 1:
            # Send and receive for requests
            answered, _ = srp(packet, timeout=timeout, verbose=0)

            if answered:
                for sent, received in answered:
                    result["response"] = {
                        "mac": received[ARP].hwsrc,
                        "ip": received[ARP].psrc,
                    }
                    result["interpretation"] = (
                        f"✅ {target_ip} is at MAC {received[ARP].hwsrc}\n"
                        "ARP resolution successful."
                    )
            else:
                result["interpretation"] = (
                    "No ARP reply. The host may be:\n"
                    "• Offline or not on this subnet\n"
                    "• Configured to not respond to ARP\n"
                    "• Behind a router (ARP only works on local network)"
                )
        else:
            # Just send for replies (no response expected)
            sendp(packet, verbose=0)
            result["interpretation"] = (
                "⚠️ ARP Reply sent (gratuitous ARP).\n"
                f"Told the network that {sender_ip} is at {sender_mac or 'your MAC'}.\n"
                "This is the basis of ARP spoofing / poisoning attacks."
            )

    except PermissionError:
        result["interpretation"] = "Permission denied. Run with sudo."
    except Exception as e:
        result["interpretation"] = f"Error: {str(e)}"

    return result


def syn_scan(target: str, ports: list, timeout: float = 2.0) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ SYN SCAN (Stealth Scan)                                        │
    │                                                                 │
    │ The most popular port scanning technique. Also called           │
    │ "half-open" scanning because it never completes the handshake. │
    │                                                                 │
    │ HOW IT WORKS:                                                   │
    │ 1. Send SYN to each port                                       │
    │ 2. If SYN-ACK → port is OPEN (service listening)              │
    │ 3. If RST → port is CLOSED (nothing listening)                │
    │ 4. No response → port is FILTERED (firewall dropping)          │
    │                                                                 │
    │ WHY "STEALTH"?                                                  │
    │ Since we never complete the 3-way handshake (no final ACK),    │
    │ many logging systems don't record the connection attempt.       │
    │ Modern IDS/IPS can still detect this though!                   │
    │                                                                 │
    │ EQUIVALENT: nmap -sS target                                    │
    └─────────────────────────────────────────────────────────────────┘
    """
    results = []

    try:
        # Build a SYN packet for each port
        # We can send them all at once with sr() for speed
        ip_layer = IP(dst=target)

        for port in ports:
            tcp_layer = TCP(sport=int(RandShort()), dport=port, flags="S")
            packet = ip_layer / tcp_layer

            response = sr1(packet, timeout=timeout, verbose=0)

            port_result = {
                "port": port,
                "state": "filtered",
                "reason": "no response",
                "service": _common_port_service(port),
            }

            if response:
                if response.haslayer(TCP):
                    flags = str(response[TCP].flags)
                    if "SA" in flags:  # SYN-ACK
                        port_result["state"] = "open"
                        port_result["reason"] = "received SYN-ACK"
                        # Send RST to cleanly close (be nice to the server)
                        rst = ip_layer / TCP(
                            sport=packet[TCP].sport,
                            dport=port,
                            flags="R",
                            seq=response[TCP].ack,
                        )
                        send(rst, verbose=0)
                    elif "R" in flags:  # RST
                        port_result["state"] = "closed"
                        port_result["reason"] = "received RST"
                elif response.haslayer(ICMP):
                    port_result["state"] = "filtered"
                    port_result["reason"] = "ICMP unreachable (firewall)"

            results.append(port_result)

    except PermissionError:
        results.append({
            "port": 0,
            "state": "error",
            "reason": "Permission denied. Run with sudo.",
            "service": "",
        })
    except Exception as e:
        results.append({
            "port": 0,
            "state": "error",
            "reason": str(e),
            "service": "",
        })

    return results


def _common_port_service(port: int) -> str:
    """Map common ports to service names."""
    services = {
        20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
        80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP",
        143: "IMAP", 161: "SNMP", 194: "IRC", 443: "HTTPS",
        445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP-Submission",
        993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
        1433: "MSSQL", 1521: "Oracle", 3306: "MySQL",
        3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
        6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
        9200: "Elasticsearch", 27017: "MongoDB",
    }
    return services.get(port, "")


def get_tcp_flags_explained(flags: str) -> dict:
    """
    Return a detailed explanation of TCP flags.
    Used by the Learn panel to teach users what each flag does.
    """
    result = {
        "flags_string": flags,
        "individual_flags": [],
        "combined_meaning": "",
    }

    for char in str(flags).upper():
        if char in TCP_FLAGS:
            result["individual_flags"].append(TCP_FLAGS[char])

    # Explain common combinations
    flags_upper = str(flags).upper()
    combinations = {
        "SA": "SYN-ACK: Server acknowledges connection request (handshake step 2)",
        "S": "SYN: Connection initiation (handshake step 1)",
        "A": "ACK: Acknowledgement (data received or handshake step 3)",
        "FA": "FIN-ACK: Graceful connection close",
        "R": "RST: Connection reset / rejected",
        "RA": "RST-ACK: Connection forcefully closed with acknowledgement",
        "PA": "PSH-ACK: Push data immediately (interactive session)",
        "FPU": "FIN-PSH-URG: Xmas scan packet ('Christmas tree' — all lights on!)",
    }

    result["combined_meaning"] = combinations.get(
        flags_upper,
        f"Custom flag combination: {flags}"
    )

    return result
