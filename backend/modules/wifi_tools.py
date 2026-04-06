"""
=============================================================================
 NetSentinel - WiFi Tools Module
=============================================================================
 This module provides wireless network scanning and analysis tools.

 WHAT YOU'LL LEARN:
 - How WiFi networks broadcast their presence (beacon frames)
 - What SSID, BSSID, and channel mean
 - Different WiFi encryption types (WEP, WPA, WPA2, WPA3)
 - Why WEP is broken and how WPA2 improved security
 - What monitor mode is and why it matters for security testing
 - How deauthentication attacks work (and how to detect them)

 TOOLS THIS REPLACES/WRAPS:
 - Aircrack-ng suite (airmon-ng, airodump-ng)
 - Kismet (wireless network detector)
 - Wifite (automated WiFi attacks)
 - iwlist / iw (Linux wireless utilities)

 ⚠️  IMPORTANT: Many WiFi operations require:
     1. A wireless network interface
     2. Monitor mode capability
     3. Root/sudo privileges
     Only test on networks you own or have explicit permission to test.
=============================================================================
"""

import subprocess
import platform
import re
import time
import threading
from typing import Optional

# ─────────────────────────────────────────────────────────────────────
# MODULE INFO
# ─────────────────────────────────────────────────────────────────────
MODULE_INFO = {
    "name": "WiFi Tools",
    "description": "Scan wireless networks, detect access points, and analyze WiFi security",
    "tools_used": ["system commands (airport, iwlist, iw)", "scapy (for advanced features)"],
    "concepts_covered": [
        "WiFi beacon frames and SSID broadcasting",
        "Encryption types: WEP, WPA, WPA2, WPA3",
        "Monitor mode vs managed mode",
        "Channel hopping and frequency bands",
        "Deauthentication attacks (detection)",
        "WiFi security best practices",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# WIFI ENCRYPTION TYPES - Educational Reference
# ─────────────────────────────────────────────────────────────────────
ENCRYPTION_INFO = {
    "OPEN": {
        "name": "Open (No Encryption)",
        "security_level": "None",
        "description": "No encryption. All data is sent in plaintext.",
        "vulnerability": "Anyone nearby can read ALL your traffic (passwords, emails, etc.)",
        "recommendation": "NEVER use open WiFi without a VPN.",
    },
    "WEP": {
        "name": "WEP (Wired Equivalent Privacy)",
        "security_level": "Broken",
        "description": "First WiFi encryption standard (1997). Uses RC4 cipher with static keys.",
        "vulnerability": (
            "Completely broken! Can be cracked in minutes using aircrack-ng. "
            "The IV (Initialization Vector) is only 24 bits, leading to key reuse."
        ),
        "recommendation": "Never use WEP. Upgrade to WPA2 or WPA3 immediately.",
    },
    "WPA": {
        "name": "WPA (WiFi Protected Access)",
        "security_level": "Weak",
        "description": "Interim fix for WEP (2003). Uses TKIP (Temporal Key Integrity Protocol).",
        "vulnerability": "TKIP has known weaknesses. Susceptible to dictionary attacks on weak passwords.",
        "recommendation": "Upgrade to WPA2 or WPA3.",
    },
    "WPA2": {
        "name": "WPA2 (WiFi Protected Access 2)",
        "security_level": "Good",
        "description": "Current standard (2004). Uses AES-CCMP encryption.",
        "vulnerability": (
            "Vulnerable to KRACK attack (2017) if unpatched. "
            "WPA2-PSK can be attacked via captured 4-way handshake + dictionary attack."
        ),
        "recommendation": "Use with a strong password (12+ chars). Keep firmware updated.",
    },
    "WPA3": {
        "name": "WPA3 (WiFi Protected Access 3)",
        "security_level": "Strong",
        "description": (
            "Newest standard (2018). Uses SAE (Simultaneous Authentication of Equals) "
            "instead of PSK. Provides forward secrecy."
        ),
        "vulnerability": "Dragonblood vulnerabilities found in 2019, mostly patched.",
        "recommendation": "Best available option. Use if your devices support it.",
    },
}


def get_wireless_interfaces() -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ LIST WIRELESS NETWORK INTERFACES                                │
    │                                                                 │
    │ A network interface is a connection point between your          │
    │ computer and a network. Your machine has:                      │
    │   • Wired interfaces (eth0, en0) — Ethernet cable             │
    │   • Wireless interfaces (wlan0, en0) — WiFi                   │
    │   • Loopback (lo0) — internal communication                   │
    │                                                                 │
    │ For WiFi security testing, we need a wireless interface that   │
    │ supports "monitor mode" — a special mode that captures ALL     │
    │ WiFi frames, not just those addressed to your device.          │
    │                                                                 │
    │ MANAGED MODE: Normal WiFi — only sees traffic for your network │
    │ MONITOR MODE: Promiscuous — sees ALL nearby WiFi traffic       │
    └─────────────────────────────────────────────────────────────────┘
    """
    interfaces = []
    system = platform.system()

    try:
        if system == "Darwin":  # macOS
            # macOS uses 'networksetup' and 'airport' utility
            result = subprocess.run(
                ["networksetup", "-listallhardwareports"],
                capture_output=True, text=True, timeout=10
            )

            # Parse the output to find WiFi interfaces
            current_entry = {}
            for line in result.stdout.split("\n"):
                if line.startswith("Hardware Port:"):
                    if current_entry:
                        interfaces.append(current_entry)
                    port_name = line.split(":", 1)[1].strip()
                    current_entry = {
                        "name": "",
                        "hardware_port": port_name,
                        "type": "wireless" if "wi-fi" in port_name.lower() or "airport" in port_name.lower() else "wired",
                        "mac": "",
                        "mode": "managed",
                        "monitor_capable": "wi-fi" in port_name.lower(),
                    }
                elif line.startswith("Device:") and current_entry:
                    current_entry["name"] = line.split(":", 1)[1].strip()
                elif line.startswith("Ethernet Address:") and current_entry:
                    current_entry["mac"] = line.split(":", 1)[1].strip()

            if current_entry and current_entry.get("name"):
                interfaces.append(current_entry)

            # Filter to show wireless + a few useful wired
            # But mark which ones are wireless
            interfaces = [i for i in interfaces if i.get("name")]

        elif system == "Linux":
            # Linux: use /proc/net/wireless and ip command
            result = subprocess.run(
                ["ip", "link", "show"],
                capture_output=True, text=True, timeout=10
            )

            # Parse interfaces
            for line in result.stdout.split("\n"):
                match = re.match(r"\d+:\s+(\w+):", line)
                if match:
                    iface_name = match.group(1)
                    if iface_name == "lo":
                        continue

                    iface_info = {
                        "name": iface_name,
                        "type": "unknown",
                        "mode": "managed",
                        "monitor_capable": False,
                    }

                    # Check if it's wireless
                    try:
                        iw_result = subprocess.run(
                            ["iw", "dev", iface_name, "info"],
                            capture_output=True, text=True, timeout=5
                        )
                        if iw_result.returncode == 0:
                            iface_info["type"] = "wireless"
                            iface_info["monitor_capable"] = True

                            # Extract channel, frequency
                            for iw_line in iw_result.stdout.split("\n"):
                                if "channel" in iw_line:
                                    iface_info["channel"] = iw_line.strip()
                                if "type" in iw_line.lower():
                                    if "monitor" in iw_line.lower():
                                        iface_info["mode"] = "monitor"
                    except FileNotFoundError:
                        # iw not installed — check /proc/net/wireless
                        try:
                            with open("/proc/net/wireless") as f:
                                wireless_content = f.read()
                                if iface_name in wireless_content:
                                    iface_info["type"] = "wireless"
                                    iface_info["monitor_capable"] = True
                        except FileNotFoundError:
                            pass

                    interfaces.append(iface_info)

        else:
            interfaces.append({
                "name": "N/A",
                "type": "unknown",
                "note": f"WiFi scanning not yet supported on {system}",
            })

    except Exception as e:
        interfaces.append({
            "name": "error",
            "type": "error",
            "note": f"Could not enumerate interfaces: {e}",
        })

    return interfaces


def scan_access_points(interface: str = None) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ SCAN FOR NEARBY WiFi ACCESS POINTS                              │
    │                                                                 │
    │ Every WiFi router broadcasts "beacon frames" ~10 times/second  │
    │ announcing its existence. These frames contain:                 │
    │   • SSID — The network name ("Home WiFi", "Starbucks")        │
    │   • BSSID — The router's MAC address (unique identifier)      │
    │   • Channel — Which frequency the network uses                 │
    │   • Signal strength — How close/strong the signal is          │
    │   • Encryption — What security is used (WPA2, etc.)           │
    │                                                                 │
    │ NOTE: Hidden networks don't broadcast SSID in beacons, but     │
    │ they still transmit other frames that reveal their presence.   │
    │ "Hiding" your SSID is NOT real security.                       │
    │                                                                 │
    │ EQUIVALENT: airodump-ng (Aircrack-ng suite)                    │
    └─────────────────────────────────────────────────────────────────┘
    """
    access_points = []
    system = platform.system()

    try:
        if system == "Darwin":  # macOS
            # macOS has the 'airport' utility built-in
            airport_path = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"

            result = subprocess.run(
                [airport_path, "-s"],
                capture_output=True, text=True, timeout=15
            )

            if result.returncode != 0:
                # Try alternative
                result = subprocess.run(
                    [airport_path, "--scan"],
                    capture_output=True, text=True, timeout=15
                )

            # Parse airport output
            # Format: SSID BSSID RSSI CHANNEL HT CC SECURITY
            lines = result.stdout.strip().split("\n")
            if len(lines) > 1:
                for line in lines[1:]:  # Skip header
                    # airport output is fixed-width columns
                    parts = line.split()
                    if len(parts) >= 7:
                        # BSSID is always in MAC format xx:xx:xx:xx:xx:xx
                        bssid_idx = None
                        for i, part in enumerate(parts):
                            if re.match(r'([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', part):
                                bssid_idx = i
                                break

                        if bssid_idx is not None:
                            ssid = " ".join(parts[:bssid_idx]) if bssid_idx > 0 else "(Hidden)"
                            bssid = parts[bssid_idx]
                            rssi = int(parts[bssid_idx + 1]) if bssid_idx + 1 < len(parts) else 0
                            channel = parts[bssid_idx + 2] if bssid_idx + 2 < len(parts) else "?"
                            security = " ".join(parts[bssid_idx + 5:]) if bssid_idx + 5 < len(parts) else "Unknown"

                            # Convert RSSI to signal quality percentage
                            # RSSI ranges from -100 (worst) to -30 (best)
                            signal_pct = min(100, max(0, 2 * (rssi + 100)))

                            ap = {
                                "ssid": ssid if ssid.strip() else "(Hidden Network)",
                                "bssid": bssid,
                                "signal_dbm": rssi,
                                "signal_percent": signal_pct,
                                "signal_bars": _signal_bars(signal_pct),
                                "channel": channel,
                                "encryption": _parse_security(security),
                                "encryption_detail": security,
                                "security_rating": _rate_security(security),
                            }
                            access_points.append(ap)

        elif system == "Linux":
            # Linux: use iwlist or nmcli
            iface = interface or "wlan0"

            # Try nmcli first (more reliable, doesn't need root)
            result = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "device", "wifi", "list"],
                capture_output=True, text=True, timeout=15
            )

            if result.returncode == 0:
                for line in result.stdout.strip().split("\n"):
                    if not line:
                        continue
                    parts = line.split(":")
                    if len(parts) >= 5:
                        ssid = parts[0] or "(Hidden)"
                        bssid = ":".join(parts[1:7])  # MAC has colons
                        # Remaining fields after BSSID
                        remaining = parts[7:]
                        signal_pct = int(remaining[0]) if remaining else 0
                        channel = remaining[1] if len(remaining) > 1 else "?"
                        security = remaining[2] if len(remaining) > 2 else "Unknown"

                        ap = {
                            "ssid": ssid,
                            "bssid": bssid,
                            "signal_dbm": _pct_to_dbm(signal_pct),
                            "signal_percent": signal_pct,
                            "signal_bars": _signal_bars(signal_pct),
                            "channel": channel,
                            "encryption": _parse_security(security),
                            "encryption_detail": security,
                            "security_rating": _rate_security(security),
                        }
                        access_points.append(ap)
            else:
                # Fallback to iwlist
                result = subprocess.run(
                    ["sudo", "iwlist", iface, "scan"],
                    capture_output=True, text=True, timeout=30
                )
                # Parse iwlist output (complex format)
                access_points = _parse_iwlist(result.stdout)

        # Sort by signal strength (strongest first)
        access_points.sort(key=lambda x: x.get("signal_percent", 0), reverse=True)

        # Add encryption education info
        for ap in access_points:
            enc_type = ap.get("encryption", "OPEN").upper()
            for key in ENCRYPTION_INFO:
                if key in enc_type:
                    ap["encryption_education"] = ENCRYPTION_INFO[key]
                    break

    except FileNotFoundError as e:
        access_points.append({
            "ssid": "Error",
            "error": f"Required tool not found: {e}. Install wireless-tools or network-manager.",
        })
    except subprocess.TimeoutExpired:
        access_points.append({
            "ssid": "Error",
            "error": "WiFi scan timed out. The interface may be busy.",
        })
    except Exception as e:
        access_points.append({
            "ssid": "Error",
            "error": str(e),
        })

    return access_points


def get_interface_info(interface: str) -> dict:
    """
    Get detailed information about a specific network interface.

    This shows you everything about how your interface is configured:
    - IP address (your identity on the network)
    - MAC address (your hardware identity, burned into the NIC)
    - Netmask (defines the network size)
    - Gateway (the router that connects you to the internet)
    """
    info = {
        "interface": interface,
        "ip": None,
        "mac": None,
        "netmask": None,
        "broadcast": None,
        "status": "unknown",
    }

    system = platform.system()

    try:
        if system == "Darwin":
            result = subprocess.run(
                ["ifconfig", interface],
                capture_output=True, text=True, timeout=5
            )

            output = result.stdout

            # Parse IP
            ip_match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", output)
            if ip_match:
                info["ip"] = ip_match.group(1)

            # Parse MAC
            mac_match = re.search(r"ether ([0-9a-f:]+)", output)
            if mac_match:
                info["mac"] = mac_match.group(1)

            # Parse netmask
            mask_match = re.search(r"netmask (0x[0-9a-f]+)", output)
            if mask_match:
                hex_mask = mask_match.group(1)
                # Convert hex netmask to dotted decimal
                mask_int = int(hex_mask, 16)
                info["netmask"] = f"{(mask_int >> 24) & 0xff}.{(mask_int >> 16) & 0xff}.{(mask_int >> 8) & 0xff}.{mask_int & 0xff}"

            # Parse broadcast
            bcast_match = re.search(r"broadcast (\d+\.\d+\.\d+\.\d+)", output)
            if bcast_match:
                info["broadcast"] = bcast_match.group(1)

            info["status"] = "active" if "status: active" in output.lower() or info["ip"] else "inactive"

        elif system == "Linux":
            result = subprocess.run(
                ["ip", "addr", "show", interface],
                capture_output=True, text=True, timeout=5
            )

            output = result.stdout

            ip_match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", output)
            if ip_match:
                info["ip"] = ip_match.group(1)
                # Convert CIDR to netmask
                cidr = int(ip_match.group(2))
                mask = (0xffffffff >> (32 - cidr)) << (32 - cidr)
                info["netmask"] = f"{(mask >> 24) & 0xff}.{(mask >> 16) & 0xff}.{(mask >> 8) & 0xff}.{mask & 0xff}"

            mac_match = re.search(r"link/ether ([0-9a-f:]+)", output)
            if mac_match:
                info["mac"] = mac_match.group(1)

            info["status"] = "active" if "UP" in output else "inactive"

    except Exception as e:
        info["error"] = str(e)

    return info


def deauth_detect(interface: str, duration: int = 30, callback=None) -> list:
    """
    ┌─────────────────────────────────────────────────────────────────┐
    │ DEAUTHENTICATION FRAME DETECTION                                │
    │                                                                 │
    │ A deauth attack sends fake "disconnect" frames to WiFi         │
    │ clients, forcing them to disconnect from the network.          │
    │                                                                 │
    │ HOW DEAUTH ATTACKS WORK:                                       │
    │ 1. WiFi management frames (like deauth) are NOT encrypted     │
    │    even on WPA2 networks!                                      │
    │ 2. An attacker sends deauth frames spoofing the router's MAC  │
    │ 3. Clients think the router told them to disconnect            │
    │ 4. When clients reconnect, the attacker captures the           │
    │    4-way handshake (needed for password cracking)              │
    │                                                                 │
    │ DEFENSE:                                                        │
    │ • WPA3 has Protected Management Frames (PMF) — fixes this!    │
    │ • 802.11w (Management Frame Protection) on WPA2                │
    │ • Monitor for unusual numbers of deauth frames                 │
    │                                                                 │
    │ NOTE: This function only DETECTS deauth frames — it doesn't   │
    │ send them. Requires monitor mode.                              │
    └─────────────────────────────────────────────────────────────────┘
    """
    detections = []

    try:
        from scapy.all import sniff, Dot11, Dot11Deauth, Dot11Disas

        stop_event = threading.Event()

        def detect_deauth(packet):
            """Callback for each captured packet."""
            if packet.haslayer(Dot11Deauth) or packet.haslayer(Dot11Disas):
                detection = {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "type": "Deauth" if packet.haslayer(Dot11Deauth) else "Disassociation",
                    "src_mac": packet[Dot11].addr2 if packet.haslayer(Dot11) else "unknown",
                    "dst_mac": packet[Dot11].addr1 if packet.haslayer(Dot11) else "unknown",
                    "bssid": packet[Dot11].addr3 if packet.haslayer(Dot11) else "unknown",
                    "reason_code": packet[Dot11Deauth].reason if packet.haslayer(Dot11Deauth) else "N/A",
                    "warning": "⚠️ Possible deauthentication attack detected!",
                }
                detections.append(detection)

                if callback:
                    callback(detection)

        # Sniff for deauth frames
        # This requires monitor mode on the interface
        sniff(
            iface=interface,
            prn=detect_deauth,
            timeout=duration,
            store=0,  # Don't store packets in memory
            stop_filter=lambda x: stop_event.is_set(),
        )

    except ImportError:
        detections.append({
            "error": "Scapy with WiFi support needed. Install with: pip install scapy",
        })
    except PermissionError:
        detections.append({
            "error": "Monitor mode requires root. Run with sudo.",
        })
    except Exception as e:
        detections.append({
            "error": f"Deauth detection failed: {e}. Is the interface in monitor mode?",
        })

    return detections


# ─────────────────────────────────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────────────────────────────────

def _signal_bars(percent: int) -> str:
    """Convert signal percentage to visual bar representation."""
    if percent >= 80:
        return "█████"
    elif percent >= 60:
        return "████░"
    elif percent >= 40:
        return "███░░"
    elif percent >= 20:
        return "██░░░"
    else:
        return "█░░░░"


def _pct_to_dbm(percent: int) -> int:
    """Convert signal percentage to approximate dBm."""
    return int((percent / 2) - 100)


def _parse_security(security_str: str) -> str:
    """Parse security string into simple type."""
    s = security_str.upper()
    if "WPA3" in s:
        return "WPA3"
    elif "WPA2" in s:
        return "WPA2"
    elif "WPA" in s:
        return "WPA"
    elif "WEP" in s:
        return "WEP"
    elif "NONE" in s or not s.strip() or s == "--":
        return "OPEN"
    return security_str


def _rate_security(security_str: str) -> dict:
    """Rate the security of an encryption type."""
    enc = _parse_security(security_str)
    ratings = {
        "WPA3": {"score": 5, "label": "Excellent", "color": "green"},
        "WPA2": {"score": 4, "label": "Good", "color": "green"},
        "WPA": {"score": 2, "label": "Weak", "color": "orange"},
        "WEP": {"score": 1, "label": "Broken!", "color": "red"},
        "OPEN": {"score": 0, "label": "No Security!", "color": "red"},
    }
    return ratings.get(enc, {"score": -1, "label": "Unknown", "color": "gray"})


def _parse_iwlist(output: str) -> list:
    """Parse iwlist scan output (Linux)."""
    access_points = []
    current_ap = None

    for line in output.split("\n"):
        line = line.strip()

        if "Cell" in line and "Address:" in line:
            if current_ap:
                access_points.append(current_ap)
            mac_match = re.search(r"Address:\s*([0-9A-Fa-f:]+)", line)
            current_ap = {
                "bssid": mac_match.group(1) if mac_match else "?",
                "ssid": "",
                "signal_dbm": 0,
                "signal_percent": 0,
                "channel": "?",
                "encryption": "OPEN",
            }
        elif current_ap:
            if "ESSID:" in line:
                ssid_match = re.search(r'ESSID:"(.+?)"', line)
                current_ap["ssid"] = ssid_match.group(1) if ssid_match else "(Hidden)"
            elif "Signal level=" in line:
                sig_match = re.search(r"Signal level=(-?\d+)", line)
                if sig_match:
                    dbm = int(sig_match.group(1))
                    current_ap["signal_dbm"] = dbm
                    current_ap["signal_percent"] = min(100, max(0, 2 * (dbm + 100)))
                    current_ap["signal_bars"] = _signal_bars(current_ap["signal_percent"])
            elif "Channel:" in line:
                chan_match = re.search(r"Channel:(\d+)", line)
                if chan_match:
                    current_ap["channel"] = chan_match.group(1)
            elif "Encryption key:on" in line:
                current_ap["encryption"] = "WPA/WPA2"  # Will be refined
            elif "WPA2" in line:
                current_ap["encryption"] = "WPA2"
            elif "WPA " in line:
                current_ap["encryption"] = "WPA"

    if current_ap:
        access_points.append(current_ap)

    return access_points
