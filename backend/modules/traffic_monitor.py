"""
NetSentinel - Traffic Monitor Module
======================================
This module provides real-time network traffic monitoring, bandwidth
statistics, and active connection tracking.

EDUCATIONAL NOTE: Traffic monitoring is essential for network administration
and security. By watching network traffic in real-time, you can:
- Detect bandwidth abuse or unusual traffic patterns
- Identify active connections to suspicious IPs
- Monitor for data exfiltration (large outbound transfers)
- Understand normal network behavior to detect anomalies

This module uses psutil for system-level network statistics and scapy
for packet-level analysis.
"""

import time
import threading
import socket
from datetime import datetime
from collections import Counter, defaultdict
from typing import Callable, Optional

import psutil

MODULE_INFO = {
    "name": "Traffic Monitor",
    "description": "Real-time bandwidth monitoring, connection tracking, and traffic analysis",
    "tools_used": ["psutil", "socket"],
    "concepts_covered": [
        "Bandwidth monitoring (bytes/packets per second)",
        "Active connection tracking (netstat equivalent)",
        "Top talkers analysis",
        "Protocol distribution",
        "Process-to-network mapping",
    ],
}

# Module-level state for the monitoring background thread
_monitor_stop_event = threading.Event()
_monitor_thread: Optional[threading.Thread] = None


def get_bandwidth_stats(interface: str) -> dict:
    """
    Get current bandwidth statistics for a network interface.

    HOW IT WORKS:
    psutil.net_io_counters() reads the kernel's network statistics which
    track every byte and packet that passes through each interface.

    These counters are cumulative (they count from system boot), so to
    measure "current" bandwidth, you need to take two readings and
    calculate the difference (which start_monitoring() does).

    The kernel tracks:
    - bytes_sent/recv: Total data volume
    - packets_sent/recv: Total packet count
    - errin/errout: Packets with errors
    - dropin/dropout: Packets dropped (buffer overflow, etc.)

    Args:
        interface: Network interface name (e.g., "en0", "eth0", "wlan0")

    Returns:
        Dict with all counter values and the interface name
    """
    try:
        # Get per-interface network I/O counters
        # pernic=True returns a dict keyed by interface name
        counters = psutil.net_io_counters(pernic=True)

        if interface not in counters:
            # List available interfaces to help the user
            available = list(counters.keys())
            return {
                "error": f"Interface '{interface}' not found",
                "available_interfaces": available,
            }

        stats = counters[interface]

        return {
            "interface": interface,
            "timestamp": datetime.now().isoformat(),
            "bytes_sent": stats.bytes_sent,
            "bytes_recv": stats.bytes_recv,
            "packets_sent": stats.packets_sent,
            "packets_recv": stats.packets_recv,
            # Errors indicate hardware/driver issues or network congestion
            "errors_in": stats.errin,
            "errors_out": stats.errout,
            # Drops indicate the kernel couldn't process packets fast enough
            "drops_in": stats.dropin,
            "drops_out": stats.dropout,
            # Human-readable totals
            "bytes_sent_human": _format_bytes(stats.bytes_sent),
            "bytes_recv_human": _format_bytes(stats.bytes_recv),
        }

    except Exception as e:
        return {"error": f"Failed to get bandwidth stats: {str(e)}"}


def get_connections() -> list[dict]:
    """
    Get all active network connections (similar to `netstat` or `ss`).

    HOW IT WORKS:
    psutil.net_connections() reads /proc/net/tcp, /proc/net/udp (Linux)
    or equivalent OS APIs to list all network sockets.

    Each connection entry shows:
    - Local address and port (our side)
    - Remote address and port (the other side)
    - Connection state (ESTABLISHED, LISTEN, TIME_WAIT, etc.)
    - Process ID and name that owns the connection

    TCP Connection States explained:
    - LISTEN:      Server waiting for incoming connections
    - ESTABLISHED: Active connection, data can flow
    - TIME_WAIT:   Connection closed, waiting to ensure no stale packets
    - CLOSE_WAIT:  Remote side closed, local side hasn't yet
    - SYN_SENT:    Outgoing connection attempt in progress
    - SYN_RECV:    Incoming connection attempt being processed

    Returns:
        List of dicts: {local_addr, remote_addr, status, pid, process_name}
    """
    results = []

    try:
        # Get all network connections (TCP, UDP, etc.)
        # kind='inet' means IPv4 and IPv6 (excludes Unix sockets)
        connections = psutil.net_connections(kind="inet")

        for conn in connections:
            entry = {
                "local_addr": None,
                "local_port": None,
                "remote_addr": None,
                "remote_port": None,
                "status": conn.status if conn.status else "NONE",
                "pid": conn.pid,
                "process_name": "",
                "type": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
            }

            # Format local address
            if conn.laddr:
                entry["local_addr"] = conn.laddr.ip
                entry["local_port"] = conn.laddr.port

            # Format remote address (may be empty for LISTEN sockets)
            if conn.raddr:
                entry["remote_addr"] = conn.raddr.ip
                entry["remote_port"] = conn.raddr.port

            # Look up the process name from the PID
            if conn.pid:
                try:
                    proc = psutil.Process(conn.pid)
                    entry["process_name"] = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    entry["process_name"] = "unknown"

            results.append(entry)

    except psutil.AccessDenied:
        return [{"error": "Permission denied. Run as root to see all connections."}]
    except Exception as e:
        return [{"error": f"Failed to get connections: {str(e)}"}]

    return results


def start_monitoring(
    interface: str, callback: Optional[Callable] = None
) -> dict:
    """
    Start background monitoring of network traffic statistics.

    HOW IT WORKS:
    We take bandwidth readings every second and calculate the delta
    (difference) to determine current throughput. This gives us
    bytes-per-second and packets-per-second in real-time.

    The monitoring runs in a background thread that:
    1. Reads current counters
    2. Waits 1 second
    3. Reads counters again
    4. Calculates the difference (= current rate)
    5. Calls the callback with the stats
    6. Repeats until stop_monitoring() is called

    Args:
        interface: Network interface to monitor
        callback:  Function called every second with stats dict

    Returns:
        Dict confirming monitoring has started
    """
    global _monitor_stop_event, _monitor_thread

    _monitor_stop_event.clear()

    def _monitor_worker():
        """Background worker that samples bandwidth every second."""
        try:
            prev_stats = psutil.net_io_counters(pernic=True).get(interface)
            if not prev_stats:
                if callback:
                    callback({"error": f"Interface '{interface}' not found"})
                return

            prev_time = time.time()

            while not _monitor_stop_event.is_set():
                _monitor_stop_event.wait(1)  # Sample every second

                if _monitor_stop_event.is_set():
                    break

                current_stats = psutil.net_io_counters(pernic=True).get(interface)
                current_time = time.time()

                if not current_stats:
                    continue

                # Calculate the time elapsed (should be ~1 second)
                elapsed = current_time - prev_time

                if elapsed > 0:
                    # Calculate per-second rates by dividing delta by elapsed time
                    stats = {
                        "timestamp": datetime.now().isoformat(),
                        "interface": interface,
                        "elapsed_seconds": round(elapsed, 3),
                        # Bandwidth: bytes per second
                        "bytes_sent_per_sec": round(
                            (current_stats.bytes_sent - prev_stats.bytes_sent) / elapsed
                        ),
                        "bytes_recv_per_sec": round(
                            (current_stats.bytes_recv - prev_stats.bytes_recv) / elapsed
                        ),
                        # Packet rates
                        "packets_sent_per_sec": round(
                            (current_stats.packets_sent - prev_stats.packets_sent) / elapsed
                        ),
                        "packets_recv_per_sec": round(
                            (current_stats.packets_recv - prev_stats.packets_recv) / elapsed
                        ),
                        # Cumulative totals
                        "total_bytes_sent": current_stats.bytes_sent,
                        "total_bytes_recv": current_stats.bytes_recv,
                        # Human-readable rates
                        "send_rate_human": _format_bytes(
                            round((current_stats.bytes_sent - prev_stats.bytes_sent) / elapsed)
                        ) + "/s",
                        "recv_rate_human": _format_bytes(
                            round((current_stats.bytes_recv - prev_stats.bytes_recv) / elapsed)
                        ) + "/s",
                    }

                    if callback:
                        try:
                            callback(stats)
                        except Exception:
                            pass

                prev_stats = current_stats
                prev_time = current_time

        except Exception as e:
            if callback:
                callback({"error": f"Monitoring failed: {str(e)}"})

    _monitor_thread = threading.Thread(target=_monitor_worker, daemon=True)
    _monitor_thread.start()

    return {
        "status": "monitoring_started",
        "interface": interface,
        "interval": "1 second",
    }


def stop_monitoring() -> dict:
    """
    Stop the background traffic monitoring thread.

    Returns:
        Dict confirming monitoring has stopped
    """
    global _monitor_stop_event, _monitor_thread

    _monitor_stop_event.set()

    if _monitor_thread and _monitor_thread.is_alive():
        _monitor_thread.join(timeout=5)

    return {"status": "monitoring_stopped"}


def get_top_talkers(packets: list[dict], n: int = 10) -> list[dict]:
    """
    Identify the top N IP addresses by traffic volume.

    HOW IT WORKS:
    "Top talkers" analysis is a fundamental network monitoring technique.
    It identifies which hosts are generating or receiving the most traffic.

    This is useful for:
    - Finding bandwidth hogs on the network
    - Detecting unusual traffic patterns (data exfiltration, C2 beacons)
    - Capacity planning

    We aggregate traffic by source and destination IP, counting both
    the number of packets and total bytes.

    Args:
        packets: List of decoded packet dicts (from packet_sniffer)
        n:       Number of top talkers to return

    Returns:
        List of dicts: {ip, direction, packets, bytes, percentage}
    """
    # Aggregate bytes and packet counts per IP
    ip_bytes = defaultdict(int)    # IP -> total bytes
    ip_packets = defaultdict(int)  # IP -> total packets
    total_bytes = 0

    for pkt in packets:
        if "error" in pkt:
            continue

        size = pkt.get("length", 0)
        total_bytes += size

        # Count both as source and destination
        src = pkt.get("src_ip")
        dst = pkt.get("dst_ip")

        if src:
            ip_bytes[src] += size
            ip_packets[src] += 1
        if dst:
            ip_bytes[dst] += size
            ip_packets[dst] += 1

    # Sort by total bytes (descending) and take top N
    sorted_ips = sorted(ip_bytes.items(), key=lambda x: x[1], reverse=True)[:n]

    results = []
    for ip, byte_count in sorted_ips:
        results.append({
            "ip": ip,
            "packets": ip_packets[ip],
            "bytes": byte_count,
            "bytes_human": _format_bytes(byte_count),
            "percentage": round(
                byte_count / total_bytes * 100, 1
            ) if total_bytes > 0 else 0,
        })

    return results


def get_protocol_distribution(packets: list[dict]) -> dict:
    """
    Calculate the breakdown of traffic by protocol.

    HOW IT WORKS:
    We count how many packets belong to each protocol and calculate
    the percentage of total traffic. This helps identify:
    - Normal traffic patterns (HTTP/HTTPS should dominate on most networks)
    - Anomalies (lots of ICMP might indicate a ping flood)
    - Misconfigured services (unexpected protocols)

    Args:
        packets: List of decoded packet dicts

    Returns:
        Dict with protocol names as keys, each containing count and percentage
    """
    protocol_counts = Counter()
    protocol_bytes = defaultdict(int)
    total_packets = 0
    total_bytes = 0

    for pkt in packets:
        if "error" in pkt:
            continue

        proto = pkt.get("protocol", "Unknown")
        size = pkt.get("length", 0)

        protocol_counts[proto] += 1
        protocol_bytes[proto] += size
        total_packets += 1
        total_bytes += size

    distribution = {}
    for proto, count in protocol_counts.most_common():
        distribution[proto] = {
            "packet_count": count,
            "packet_percentage": round(
                count / total_packets * 100, 1
            ) if total_packets > 0 else 0,
            "bytes": protocol_bytes[proto],
            "bytes_human": _format_bytes(protocol_bytes[proto]),
            "bytes_percentage": round(
                protocol_bytes[proto] / total_bytes * 100, 1
            ) if total_bytes > 0 else 0,
        }

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "total_bytes_human": _format_bytes(total_bytes),
        "protocols": distribution,
    }


# ===========================================================================
# HELPER FUNCTIONS
# ===========================================================================

def _format_bytes(num_bytes: int) -> str:
    """
    Convert a byte count to a human-readable string.

    Examples:
        1024 -> "1.00 KB"
        1048576 -> "1.00 MB"
        1073741824 -> "1.00 GB"
    """
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(num_bytes) < 1024.0:
            return f"{num_bytes:.2f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.2f} PB"
