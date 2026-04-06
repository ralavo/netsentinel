"""
=============================================================================
 NetSentinel - Educational Lessons System
=============================================================================
 This module contains all the educational content displayed in the
 "Learn" panel of the dashboard.

 Each tool module has a comprehensive lesson covering:
 - What the tool does (overview)
 - Key concepts (networking theory)
 - How it works (technical deep-dive)
 - Real-world applications
 - Ethical considerations
 - Hands-on exercises to try
 - Related tools and resources
 - Quick tips for the terminal panel

 The lessons are structured as dictionaries so the frontend can
 render them in sections with proper formatting.
=============================================================================
"""

# ─────────────────────────────────────────────────────────────────────
# LESSON: Network Scanner
# ─────────────────────────────────────────────────────────────────────
SCANNER_LESSON = {
    "title": "Network Scanning & Discovery",
    "icon": "🔍",
    "difficulty": "Beginner",
    "overview": (
        "Network scanning is the process of discovering devices, services, "
        "and open ports on a network. It's the FIRST step in both network "
        "administration and penetration testing — you can't secure (or attack) "
        "what you don't know exists."
    ),
    "key_concepts": [
        {
            "term": "ARP Scan",
            "explanation": (
                "ARP (Address Resolution Protocol) maps IP addresses to MAC addresses "
                "on a local network. An ARP scan sends 'Who has this IP?' to every "
                "address in the range. Only devices ON YOUR LOCAL NETWORK will respond. "
                "This is the most reliable way to discover local devices because even "
                "firewalled hosts must respond to ARP."
            ),
        },
        {
            "term": "Port Scanning",
            "explanation": (
                "Ports are like doors on a building — each one leads to a different "
                "service. There are 65,535 TCP ports and 65,535 UDP ports. "
                "Common ports: 22 (SSH), 80 (HTTP), 443 (HTTPS), 3306 (MySQL). "
                "Port scanning checks which 'doors' are open."
            ),
        },
        {
            "term": "ICMP Ping Sweep",
            "explanation": (
                "ICMP Echo Request (ping) checks if a host is alive. A ping sweep "
                "sends pings to every IP in a range. However, many hosts block ICMP, "
                "so a ping sweep may miss 'alive' hosts. ARP scan is more reliable "
                "for local networks."
            ),
        },
        {
            "term": "OS Fingerprinting",
            "explanation": (
                "Different operating systems set different default values in their "
                "network packets — like TTL (Time To Live). Linux defaults to 64, "
                "Windows to 128, Cisco to 255. By analyzing these values, we can "
                "guess the OS without logging in. Nmap does this with -O flag."
            ),
        },
        {
            "term": "Traceroute",
            "explanation": (
                "Traceroute maps the path packets take from you to a destination. "
                "It works by sending packets with increasing TTL values (1, 2, 3...). "
                "Each router decrements TTL by 1. When TTL hits 0, the router sends "
                "back an ICMP Time Exceeded message, revealing its IP address."
            ),
        },
    ],
    "how_it_works": (
        "STEP BY STEP - ARP SCAN:\n"
        "1. Build an ARP request: 'Who has 192.168.1.X? Tell [your MAC]'\n"
        "2. Wrap it in an Ethernet broadcast frame (dst=ff:ff:ff:ff:ff:ff)\n"
        "3. Send to every IP in the range (e.g., .1 through .254)\n"
        "4. Listen for ARP replies: 'I am 192.168.1.X, my MAC is XX:XX:XX'\n"
        "5. Match MACs to vendors (first 3 bytes = manufacturer OUI)\n\n"
        "STEP BY STEP - PORT SCAN:\n"
        "1. For each port, send a TCP SYN packet (connection request)\n"
        "2. If SYN-ACK comes back → port is OPEN (service listening)\n"
        "3. If RST comes back → port is CLOSED (nothing there)\n"
        "4. No response → port is FILTERED (firewall blocking)"
    ),
    "real_world": [
        "IT Admin: 'What devices are on my network?' — Run ARP scan",
        "Pentest: 'What services can I target?' — Run port scan",
        "Troubleshooting: 'Can I reach the server?' — Ping + Traceroute",
        "Inventory: 'How many Windows vs Linux machines?' — OS fingerprint",
    ],
    "ethical_notes": (
        "⚠️ ONLY scan networks you own or have written permission to scan. "
        "Unauthorized port scanning may be illegal in some jurisdictions and "
        "can trigger security alerts. In penetration tests, always get a "
        "signed 'Rules of Engagement' document first."
    ),
    "try_this": [
        "1. Run an ARP scan on your home network — see all connected devices",
        "2. Port scan your own router (usually 192.168.1.1)",
        "3. Compare TTL values of different devices to guess their OS",
        "4. Run a traceroute to google.com — see how many hops it takes",
    ],
    "related_tools": ["Nmap", "Masscan", "Angry IP Scanner", "Zmap"],
    "tips": [
        "ARP scan is faster and more reliable than ping sweep for local networks",
        "Well-known ports are 0-1023 (require root to bind on Linux)",
        "Port 0 is reserved and should never be open",
        "Scanning all 65535 ports takes much longer — start with top 1000",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: Packet Sniffer
# ─────────────────────────────────────────────────────────────────────
SNIFFER_LESSON = {
    "title": "Packet Sniffing & Protocol Analysis",
    "icon": "📡",
    "difficulty": "Intermediate",
    "overview": (
        "Packet sniffing captures network traffic as it flows through your "
        "network interface. Each packet is a small unit of data containing "
        "headers (metadata) and payload (actual data). Analyzing packets "
        "lets you understand exactly what's happening on a network."
    ),
    "key_concepts": [
        {
            "term": "The OSI Model (7 Layers)",
            "explanation": (
                "Network communication happens in layers:\n"
                "Layer 7 - Application: HTTP, FTP, DNS, SSH (what apps see)\n"
                "Layer 6 - Presentation: SSL/TLS, encryption, compression\n"
                "Layer 5 - Session: Managing connections\n"
                "Layer 4 - Transport: TCP (reliable) or UDP (fast)\n"
                "Layer 3 - Network: IP addressing, routing\n"
                "Layer 2 - Data Link: MAC addresses, Ethernet frames\n"
                "Layer 1 - Physical: Cables, radio waves, electrical signals\n\n"
                "Each layer wraps the layer above it — this is called 'encapsulation'. "
                "A packet sniffer lets you peel back each layer."
            ),
        },
        {
            "term": "Promiscuous Mode",
            "explanation": (
                "Normally, your network card only accepts packets addressed to YOUR "
                "MAC address. In promiscuous mode, it accepts ALL packets — even "
                "those meant for other devices. This is essential for network monitoring "
                "but only works on shared networks (hubs, not switches)."
            ),
        },
        {
            "term": "BPF Filters",
            "explanation": (
                "Berkeley Packet Filter (BPF) lets you capture only specific traffic:\n"
                "• 'tcp port 80' — Only HTTP traffic\n"
                "• 'host 192.168.1.100' — Only traffic to/from this IP\n"
                "• 'icmp' — Only ping packets\n"
                "• 'tcp and port 443' — Only HTTPS\n"
                "Filters reduce noise and help you focus on what matters."
            ),
        },
        {
            "term": "Protocol Analysis",
            "explanation": (
                "Each protocol has a specific structure. For example, a TCP packet has:\n"
                "• Source Port (2 bytes) + Destination Port (2 bytes)\n"
                "• Sequence Number (4 bytes) — tracks byte order\n"
                "• Acknowledgment Number (4 bytes) — confirms received data\n"
                "• Flags (SYN, ACK, FIN, RST, PSH, URG) — control connection state\n"
                "Understanding packet structure reveals how the internet actually works."
            ),
        },
    ],
    "how_it_works": (
        "1. Open a raw socket on the network interface\n"
        "2. Set the interface to promiscuous mode (if allowed)\n"
        "3. Capture each frame coming through the wire/air\n"
        "4. Parse the Ethernet header → IP header → TCP/UDP header → Payload\n"
        "5. Apply display filters to show relevant packets\n"
        "6. Decode the payload (HTTP, DNS, etc.) if not encrypted"
    ),
    "real_world": [
        "Debug: 'Why is my app slow?' — Capture traffic, look for retransmissions",
        "Security: 'Is data being sent unencrypted?' — Sniff for plaintext passwords",
        "Forensics: 'What data was exfiltrated?' — Analyze captured packets",
        "Learning: 'How does DNS/HTTP actually work?' — Watch the packets fly",
    ],
    "ethical_notes": (
        "⚠️ Sniffing other people's traffic without authorization is illegal in most "
        "countries (wiretapping laws). On encrypted networks (HTTPS/WPA2), you can only "
        "see metadata (who talks to whom) not content. Always get permission."
    ),
    "try_this": [
        "1. Start a capture, then browse a website — watch the DNS + HTTP flow",
        "2. Filter by 'tcp port 53' to see only DNS queries",
        "3. Observe the TCP 3-way handshake (SYN → SYN-ACK → ACK)",
        "4. Compare HTTP (plaintext) vs HTTPS (encrypted) traffic",
    ],
    "related_tools": ["Wireshark", "tcpdump", "NetworkMiner", "Zeek (Bro)"],
    "tips": [
        "HTTPS traffic shows the destination IP but hides the actual content",
        "DNS queries are often unencrypted — revealing what sites you visit",
        "Large packet counts in short time could indicate a DDoS attack",
        "Look for TCP RST flags — they often indicate connection problems",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: ARP Tools
# ─────────────────────────────────────────────────────────────────────
ARP_LESSON = {
    "title": "ARP Manipulation & MITM Attacks",
    "icon": "🔗",
    "difficulty": "Intermediate",
    "overview": (
        "ARP (Address Resolution Protocol) is how devices on a local network "
        "find each other's hardware (MAC) addresses. ARP has NO built-in "
        "security — it trusts every reply it receives. This makes it vulnerable "
        "to spoofing attacks, which form the basis of Man-in-the-Middle attacks."
    ),
    "key_concepts": [
        {
            "term": "ARP Table (Cache)",
            "explanation": (
                "Every device maintains an ARP table mapping IPs to MACs:\n"
                "  192.168.1.1 → aa:bb:cc:dd:ee:ff (router)\n"
                "  192.168.1.50 → 11:22:33:44:55:66 (laptop)\n"
                "This cache is temporary (entries expire after minutes). "
                "View yours with 'arp -a' on any OS."
            ),
        },
        {
            "term": "ARP Spoofing / Poisoning",
            "explanation": (
                "Since ARP trusts all replies, an attacker can send:\n"
                "'I am the router (192.168.1.1) and my MAC is [attacker's MAC]'\n\n"
                "Now the victim sends ALL internet traffic to the attacker first! "
                "The attacker forwards it to the real router, so the victim doesn't "
                "notice. This is a Man-in-the-Middle (MITM) position."
            ),
        },
        {
            "term": "Man-in-the-Middle (MITM)",
            "explanation": (
                "In a MITM attack, the attacker sits between two parties:\n\n"
                "NORMAL:  Victim ←→ Router ←→ Internet\n"
                "MITM:    Victim ←→ ATTACKER ←→ Router ←→ Internet\n\n"
                "The attacker can:\n"
                "• Read unencrypted traffic (HTTP, FTP passwords)\n"
                "• Modify traffic in transit (inject malware)\n"
                "• Block specific traffic (denial of service)\n"
                "HTTPS protects against reading content, but metadata is still visible."
            ),
        },
        {
            "term": "Device Blocking",
            "explanation": (
                "To block a device's internet access via ARP:\n"
                "1. Tell the victim that the gateway MAC is your MAC\n"
                "2. DON'T forward the victim's packets to the real gateway\n"
                "3. The victim's packets go to you and get dropped\n"
                "Result: Victim has no internet, but still connected to WiFi."
            ),
        },
    ],
    "how_it_works": (
        "ARP SPOOF ATTACK STEP BY STEP:\n"
        "1. Find the victim's IP and the gateway's IP\n"
        "2. Build a fake ARP reply: 'Gateway IP is at [YOUR MAC]'\n"
        "3. Send this to the victim every 2 seconds (ARP cache refreshes)\n"
        "4. Also tell the gateway: 'Victim IP is at [YOUR MAC]'\n"
        "5. Enable IP forwarding: sysctl net.ipv4.ip_forward=1\n"
        "6. Now ALL traffic flows through your machine\n"
        "7. Use tools like mitmproxy to inspect/modify the traffic\n\n"
        "TO STOP: Send the REAL MAC addresses to restore normal ARP tables."
    ),
    "real_world": [
        "Pentest: Demonstrate MITM risks on corporate network",
        "Parental control: Block devices from internet (crude but effective)",
        "Network defense: Detect ARP spoofing with tools like arpwatch",
        "Captive portals: Some guest WiFi uses ARP manipulation for redirects",
    ],
    "ethical_notes": (
        "⚠️ ARP spoofing on networks you don't own is ILLEGAL. It can:\n"
        "• Intercept confidential communications\n"
        "• Disrupt business operations\n"
        "• Cause network instability\n"
        "Only perform ARP attacks in your own lab environment."
    ),
    "try_this": [
        "1. View your ARP table: 'arp -a' in terminal",
        "2. Find your gateway IP and MAC address",
        "3. Observe how ARP entries change when devices connect/disconnect",
        "4. Set up a test lab with VMs to safely practice ARP spoofing",
    ],
    "related_tools": ["Ettercap", "Bettercap", "arpspoof (dsniff)", "arpwatch"],
    "tips": [
        "ARP only works on the LOCAL network — you can't ARP spoof across the internet",
        "Static ARP entries prevent spoofing but are hard to manage",
        "Modern switches can detect ARP spoofing (Dynamic ARP Inspection)",
        "HTTPS/TLS protects data content even during MITM",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: DNS Tools
# ─────────────────────────────────────────────────────────────────────
DNS_LESSON = {
    "title": "DNS — The Internet's Phone Book",
    "icon": "📖",
    "difficulty": "Beginner-Intermediate",
    "overview": (
        "DNS (Domain Name System) translates human-readable names (google.com) "
        "into IP addresses (142.250.80.14). Without DNS, you'd need to memorize "
        "IP addresses for every website. DNS is hierarchical, distributed, and "
        "one of the most commonly attacked parts of the internet."
    ),
    "key_concepts": [
        {
            "term": "DNS Record Types",
            "explanation": (
                "A domain can have many types of records:\n"
                "• A — IPv4 address (google.com → 142.250.80.14)\n"
                "• AAAA — IPv6 address\n"
                "• MX — Mail server (where to send emails)\n"
                "• NS — Name server (who manages this domain's DNS)\n"
                "• TXT — Text data (SPF, DKIM, domain verification)\n"
                "• CNAME — Alias (blog.example.com → example.com)\n"
                "• SOA — Start of Authority (zone management info)\n"
                "• PTR — Reverse DNS (IP → domain name)"
            ),
        },
        {
            "term": "DNS Hierarchy",
            "explanation": (
                "DNS resolution follows a hierarchy:\n"
                "1. Your computer checks its local cache\n"
                "2. Asks your router / ISP's DNS resolver\n"
                "3. Resolver asks Root Servers (13 clusters worldwide)\n"
                "4. Root points to TLD server (.com, .org, .net)\n"
                "5. TLD points to the domain's authoritative nameserver\n"
                "6. Authoritative server returns the actual IP\n"
                "7. Result is cached at each level for efficiency"
            ),
        },
        {
            "term": "Zone Transfer (AXFR)",
            "explanation": (
                "Zone transfers replicate DNS records between primary and secondary "
                "nameservers. If misconfigured, ANYONE can request a full zone transfer "
                "and get ALL DNS records for a domain — revealing internal hostnames, "
                "IP addresses, and network structure. This is a goldmine for attackers."
            ),
        },
        {
            "term": "Subdomain Enumeration",
            "explanation": (
                "Subdomains often reveal interesting services:\n"
                "• dev.example.com — Development server\n"
                "• staging.example.com — Pre-production\n"
                "• vpn.example.com — VPN gateway\n"
                "• admin.example.com — Admin panel\n"
                "Methods: DNS bruteforce, certificate transparency logs, Google dorks"
            ),
        },
        {
            "term": "DNSSEC",
            "explanation": (
                "DNS responses are not authenticated by default — an attacker can send "
                "fake DNS responses (DNS spoofing). DNSSEC adds digital signatures to "
                "DNS records so clients can verify they're authentic. Only ~5% of "
                "domains use DNSSEC despite it being available since 2010."
            ),
        },
    ],
    "how_it_works": (
        "DNS LOOKUP (under the hood):\n"
        "1. You type 'google.com' in your browser\n"
        "2. Browser checks local DNS cache (previously resolved?)\n"
        "3. OS sends UDP packet to port 53 of configured DNS server\n"
        "4. DNS query contains: 'What is the A record for google.com?'\n"
        "5. DNS server checks its cache, or queries upstream\n"
        "6. Response comes back: 'google.com → 142.250.80.14, TTL=300'\n"
        "7. Result is cached for TTL seconds (300 = 5 minutes)\n"
        "8. Browser connects to the IP address"
    ),
    "real_world": [
        "Recon: Discover a company's infrastructure via subdomain enumeration",
        "Defense: Check for zone transfer vulnerabilities",
        "Troubleshooting: 'Website won't load' — Is DNS resolving correctly?",
        "Privacy: Use encrypted DNS (DoH/DoT) to prevent ISP snooping",
    ],
    "ethical_notes": (
        "⚠️ DNS enumeration and zone transfer attempts are generally legal "
        "since they query public DNS servers. However, aggressive scanning "
        "can trigger rate limits and security alerts. Be respectful of "
        "target infrastructure."
    ),
    "try_this": [
        "1. Look up the DNS records for your own domain",
        "2. Try a zone transfer on popular domains (most will deny it)",
        "3. Do a reverse DNS lookup on known IP addresses",
        "4. Check if your domain has DNSSEC enabled",
        "5. Enumerate subdomains of a domain you own",
    ],
    "related_tools": ["dig", "nslookup", "dnsenum", "dnsrecon", "Sublist3r", "Amass"],
    "tips": [
        "DNS queries are usually unencrypted UDP on port 53",
        "Use 'dig' for detailed DNS queries in terminal",
        "Certificate Transparency logs are a goldmine for subdomain discovery",
        "DNS TTL controls how long records are cached — low TTL = frequent updates",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: Traffic Monitor
# ─────────────────────────────────────────────────────────────────────
TRAFFIC_LESSON = {
    "title": "Network Traffic Monitoring",
    "icon": "📊",
    "difficulty": "Beginner",
    "overview": (
        "Traffic monitoring watches data flowing through your network in real-time. "
        "It reveals bandwidth usage, active connections, and communication patterns. "
        "Essential for detecting anomalies, troubleshooting, and understanding "
        "what your devices are doing on the network."
    ),
    "key_concepts": [
        {
            "term": "Bandwidth vs Throughput",
            "explanation": (
                "Bandwidth = maximum capacity of your connection (e.g., 100 Mbps)\n"
                "Throughput = actual data transferred right now\n"
                "Think of bandwidth as a highway's lanes and throughput as current traffic. "
                "Monitoring helps you spot when you're approaching capacity limits."
            ),
        },
        {
            "term": "Network Connections States",
            "explanation": (
                "TCP connections go through states:\n"
                "• ESTABLISHED — Active, data flowing\n"
                "• LISTEN — Waiting for connections (server ports)\n"
                "• TIME_WAIT — Connection closing, waiting for cleanup\n"
                "• CLOSE_WAIT — Remote side closed, waiting for local close\n"
                "• SYN_SENT — Trying to connect\n"
                "Many CLOSE_WAIT connections may indicate a resource leak."
            ),
        },
        {
            "term": "Top Talkers",
            "explanation": (
                "The IPs generating the most traffic. Suddenly high traffic from an "
                "unknown IP could indicate: data exfiltration, malware C2 communication, "
                "unauthorized streaming, or a compromised device."
            ),
        },
    ],
    "how_it_works": (
        "Traffic monitoring uses two approaches:\n\n"
        "1. STATISTICAL (psutil/netstat):\n"
        "   - Read network counters from /proc/net/dev (Linux)\n"
        "   - Track bytes_sent/received per interval\n"
        "   - List active socket connections\n\n"
        "2. PACKET CAPTURE (deeper analysis):\n"
        "   - Capture all packets on the wire\n"
        "   - Classify by protocol, source, destination\n"
        "   - Build traffic profiles and detect anomalies"
    ),
    "real_world": [
        "Detect: 'Why is the network slow?' — Find the bandwidth hog",
        "Security: 'Is any device talking to suspicious IPs?'",
        "Compliance: 'What data leaves our network?'",
        "Capacity planning: 'Do we need more bandwidth?'",
    ],
    "ethical_notes": (
        "Monitoring your own network is legal and encouraged. Monitoring traffic "
        "on networks you don't manage requires authorization."
    ),
    "try_this": [
        "1. Watch your bandwidth while loading a heavy website",
        "2. Check active connections — how many are to cloud services?",
        "3. Identify which process uses the most network bandwidth",
    ],
    "related_tools": ["ntopng", "Cacti", "Grafana + Prometheus", "MRTG", "Netflow"],
    "tips": [
        "A sudden spike in outbound traffic could mean data exfiltration",
        "Connections to unusual ports (4444, 5555) may indicate backdoors",
        "DNS traffic to unusual destinations could indicate DNS tunneling",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: OSINT
# ─────────────────────────────────────────────────────────────────────
OSINT_LESSON = {
    "title": "OSINT — Open Source Intelligence",
    "icon": "🕵️",
    "difficulty": "Beginner",
    "overview": (
        "OSINT is the collection and analysis of publicly available information. "
        "In cybersecurity, OSINT is used for reconnaissance — gathering information "
        "about a target BEFORE any direct interaction. Surprisingly, most of the "
        "information needed for an attack is publicly available."
    ),
    "key_concepts": [
        {
            "term": "WHOIS",
            "explanation": (
                "WHOIS is a protocol that queries registration databases for domain "
                "and IP ownership info. Reveals: registrant name, email, organization, "
                "registration/expiration dates, nameservers. Many use privacy protection "
                "to hide personal info (GDPR made this more common)."
            ),
        },
        {
            "term": "Certificate Transparency",
            "explanation": (
                "CAs (Certificate Authorities) must log all SSL certificates they issue "
                "in public CT logs. This means we can search crt.sh to find ALL "
                "certificates (and thus subdomains) ever issued for a domain. "
                "This is one of the best passive subdomain discovery methods."
            ),
        },
        {
            "term": "HTTP Security Headers",
            "explanation": (
                "Response headers reveal server technology and security posture. "
                "Checking headers requires just one HTTP request — no scanning needed. "
                "Missing security headers indicate potential vulnerabilities."
            ),
        },
        {
            "term": "IP Geolocation",
            "explanation": (
                "IP addresses can be approximately mapped to physical locations. "
                "This uses databases maintained by MaxMind, IP2Location, etc. "
                "Accuracy varies: city-level for most, sometimes only country-level."
            ),
        },
    ],
    "how_it_works": (
        "OSINT follows a methodology:\n"
        "1. PASSIVE RECON: No direct contact with target\n"
        "   - WHOIS lookups, DNS records, Google dorking\n"
        "   - Social media profiling, job listings\n"
        "   - Certificate transparency logs\n"
        "   - Shodan/Censys for exposed services\n\n"
        "2. SEMI-PASSIVE: Minimal contact\n"
        "   - Visiting the target's website\n"
        "   - Checking HTTP headers\n"
        "   - Viewing robots.txt and sitemap.xml\n\n"
        "3. ACTIVE RECON: Direct interaction (scanning)\n"
        "   - This crosses into active scanning territory"
    ),
    "real_world": [
        "Pentest recon: Build a target profile before any scans",
        "Threat intelligence: Research threat actors and IOCs",
        "Due diligence: Check a company's security posture before partnership",
        "Personal security: See what info about you is publicly available",
    ],
    "ethical_notes": (
        "OSINT uses PUBLIC information, so it's generally legal. However:\n"
        "• Respect privacy — don't stalk individuals\n"
        "• Some data aggregation may violate GDPR\n"
        "• Don't use OSINT findings for harassment or unauthorized access"
    ),
    "try_this": [
        "1. WHOIS your own domain — what's publicly visible?",
        "2. Check your website's security headers",
        "3. Search crt.sh for your domain's certificates",
        "4. Look up your public IP's geolocation",
    ],
    "related_tools": ["Maltego", "Shodan", "Censys", "theHarvester", "Recon-ng", "SpiderFoot"],
    "tips": [
        "Google dorks: site:example.com filetype:pdf finds all PDFs on a domain",
        "Shodan finds IoT devices, webcams, servers exposed to the internet",
        "The Wayback Machine (archive.org) shows historical website versions",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: Vulnerability Scanner
# ─────────────────────────────────────────────────────────────────────
VULN_LESSON = {
    "title": "Vulnerability Assessment",
    "icon": "🛡️",
    "difficulty": "Intermediate",
    "overview": (
        "Vulnerability scanning identifies security weaknesses in systems, "
        "networks, and applications. Unlike penetration testing (which exploits "
        "vulnerabilities), vulnerability assessment FINDS and REPORTS them. "
        "It's the bridge between reconnaissance and exploitation."
    ),
    "key_concepts": [
        {
            "term": "Banner Grabbing",
            "explanation": (
                "When you connect to a service, it often sends a 'banner' — a greeting "
                "revealing its software and version. Example: 'SSH-2.0-OpenSSH_7.9'. "
                "Knowing the exact version lets you search for known CVEs (vulnerabilities). "
                "This is why security hardening includes hiding version info."
            ),
        },
        {
            "term": "CVE (Common Vulnerabilities and Exposures)",
            "explanation": (
                "CVEs are standardized IDs for known vulnerabilities:\n"
                "Format: CVE-YEAR-NUMBER (e.g., CVE-2021-44228 = Log4Shell)\n"
                "Each CVE has a CVSS score (0-10) rating severity:\n"
                "• 0-3.9: Low\n"
                "• 4.0-6.9: Medium\n"
                "• 7.0-8.9: High\n"
                "• 9.0-10.0: Critical\n"
                "Search at: cve.mitre.org, nvd.nist.gov"
            ),
        },
        {
            "term": "SSL/TLS Security",
            "explanation": (
                "HTTPS relies on SSL/TLS certificates for encryption. Common issues:\n"
                "• Expired certificates (browser warnings)\n"
                "• Self-signed certificates (not trusted by default)\n"
                "• Weak cipher suites (can be broken)\n"
                "• Old TLS versions (TLS 1.0/1.1 have vulnerabilities)\n"
                "• Missing certificate transparency"
            ),
        },
        {
            "term": "Security Headers",
            "explanation": (
                "HTTP security headers protect against common web attacks:\n"
                "• HSTS: Forces HTTPS (prevents SSL stripping)\n"
                "• CSP: Prevents XSS by controlling script sources\n"
                "• X-Frame-Options: Prevents clickjacking\n"
                "• X-Content-Type-Options: Prevents MIME sniffing\n"
                "Missing headers = missing security layers"
            ),
        },
        {
            "term": "Directory Enumeration",
            "explanation": (
                "Web servers often have files not linked from the main page:\n"
                "• /.env — May contain database passwords and API keys!\n"
                "• /.git — May expose entire source code\n"
                "• /admin — Admin panels\n"
                "• /backup — Database dumps\n"
                "Brute-forcing common paths reveals these hidden treasures."
            ),
        },
    ],
    "how_it_works": (
        "VULNERABILITY ASSESSMENT WORKFLOW:\n"
        "1. DISCOVERY: What hosts and services exist? (scanning)\n"
        "2. ENUMERATION: What versions are running? (banner grabbing)\n"
        "3. VULNERABILITY MAPPING: Match versions to known CVEs\n"
        "4. ANALYSIS: Prioritize by severity and exploitability\n"
        "5. REPORTING: Document findings with remediation advice\n\n"
        "This module performs steps 2-4 for common services."
    ),
    "real_world": [
        "Compliance: PCI-DSS requires quarterly vulnerability scans",
        "Pentest: Find the weakest link to focus exploitation efforts",
        "DevOps: Scan before deploying to production",
        "Bug bounty: Check for low-hanging fruit before deep diving",
    ],
    "ethical_notes": (
        "⚠️ NEVER scan systems without authorization. Even non-intrusive "
        "scans generate network traffic and log entries. Vulnerability "
        "scanning without permission may violate computer fraud laws."
    ),
    "try_this": [
        "1. Check the security headers of popular websites",
        "2. Compare SSL grades of different sites",
        "3. Try directory enumeration on your own web server",
        "4. Banner grab your own services to see what they reveal",
    ],
    "related_tools": ["Nessus", "OpenVAS", "Nuclei", "Nikto", "SSLyze", "testssl.sh"],
    "tips": [
        "An exposed .env file is one of the most common critical findings",
        "Always check robots.txt — it often lists 'hidden' paths",
        "SSL Labs (ssllabs.com) gives free, detailed SSL analysis",
        "The OWASP Top 10 lists the most critical web vulnerabilities",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: Packet Crafter
# ─────────────────────────────────────────────────────────────────────
CRAFTER_LESSON = {
    "title": "Packet Crafting & Protocol Deep-Dive",
    "icon": "🔨",
    "difficulty": "Advanced",
    "overview": (
        "Packet crafting is building network packets from scratch. Instead of "
        "letting the OS create packets automatically, YOU decide every field: "
        "source IP, destination port, TCP flags, payload — everything. This is "
        "the deepest level of understanding network protocols."
    ),
    "key_concepts": [
        {
            "term": "TCP Flags",
            "explanation": (
                "TCP uses 6 control flags:\n"
                "• SYN (S): 'I want to connect' — initiates handshake\n"
                "• ACK (A): 'I received your data' — acknowledgment\n"
                "• FIN (F): 'I'm done sending' — graceful close\n"
                "• RST (R): 'STOP immediately' — forced disconnect\n"
                "• PSH (P): 'Process this now' — don't buffer\n"
                "• URG (U): 'This is urgent' — priority data"
            ),
        },
        {
            "term": "Three-Way Handshake",
            "explanation": (
                "Every TCP connection starts with:\n"
                "1. Client → SYN → Server (Can I connect?)\n"
                "2. Server → SYN-ACK → Client (Yes, I'm ready)\n"
                "3. Client → ACK → Server (Great, let's go!)\n\n"
                "SYN scan (stealth scan) only does step 1-2, never completing "
                "the handshake. This avoids logging on many systems."
            ),
        },
        {
            "term": "TTL (Time To Live)",
            "explanation": (
                "Each IP packet has a TTL value that decreases by 1 at each router. "
                "When TTL reaches 0, the packet is dropped and an ICMP Time Exceeded "
                "is sent back. This prevents infinite routing loops. Traceroute exploits "
                "this by sending packets with TTL=1, 2, 3... to discover each hop."
            ),
        },
        {
            "term": "IP Spoofing",
            "explanation": (
                "When you craft packets, you can set ANY source IP address. This is "
                "'IP spoofing'. Used in: DDoS amplification attacks, bypassing IP-based "
                "access controls, and hiding the attacker's identity. Most ISPs now "
                "implement BCP38 to filter spoofed packets."
            ),
        },
    ],
    "how_it_works": (
        "BUILDING A TCP PACKET (layer by layer):\n\n"
        "Layer 2 - Ethernet Frame:\n"
        "  [Dst MAC | Src MAC | Type (0x0800=IPv4)]\n\n"
        "Layer 3 - IP Header:\n"
        "  [Version | Header Len | TOS | Total Len]\n"
        "  [ID | Flags | Fragment Offset]\n"
        "  [TTL | Protocol (6=TCP) | Header Checksum]\n"
        "  [Source IP | Destination IP]\n\n"
        "Layer 4 - TCP Header:\n"
        "  [Src Port | Dst Port]\n"
        "  [Sequence Number]\n"
        "  [Acknowledgment Number]\n"
        "  [Data Offset | Flags | Window Size]\n"
        "  [Checksum | Urgent Pointer]\n\n"
        "Layer 7 - Payload (your data)"
    ),
    "real_world": [
        "Firewall testing: Craft packets to test filter rules",
        "IDS evasion: Fragment packets or use unusual flag combinations",
        "Protocol testing: Verify how a server handles malformed packets",
        "Education: Nothing teaches TCP/IP like building packets by hand",
    ],
    "ethical_notes": (
        "⚠️ Sending crafted packets to systems without permission is illegal. "
        "Malformed packets can crash services (denial of service). IP spoofing "
        "is illegal in most jurisdictions. Practice in a lab environment."
    ),
    "try_this": [
        "1. Send a SYN to an open port on your machine — observe the SYN-ACK",
        "2. Send a SYN to a closed port — observe the RST",
        "3. Try different TTL values and see when packets get dropped",
        "4. Send a ping (ICMP Echo Request) and measure the round-trip time",
    ],
    "related_tools": ["Scapy", "hping3", "Nmap (raw packet mode)", "PacketSender"],
    "tips": [
        "Requires root/sudo because raw sockets bypass the OS's TCP/IP stack",
        "The 'Xmas scan' (FIN+PSH+URG flags) is named because the packet is 'lit up'",
        "A window size of 0 means 'stop sending data' — used in flow control",
        "Sequence numbers prevent packet reordering and replay attacks",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: WiFi Tools
# ─────────────────────────────────────────────────────────────────────
WIFI_LESSON = {
    "title": "Wireless Network Security",
    "icon": "📶",
    "difficulty": "Intermediate-Advanced",
    "overview": (
        "WiFi networks broadcast radio signals that anyone nearby can receive. "
        "This makes wireless security fundamentally different from wired — the "
        "attacker doesn't need physical access to your network, just proximity. "
        "Understanding WiFi security is essential in today's wireless world."
    ),
    "key_concepts": [
        {
            "term": "SSID & BSSID",
            "explanation": (
                "SSID (Service Set Identifier) = network name ('Home WiFi')\n"
                "BSSID (Basic Service Set Identifier) = router's MAC address\n"
                "Hiding your SSID doesn't help security — it's still visible in "
                "probe requests, association frames, and data frames."
            ),
        },
        {
            "term": "Encryption Evolution",
            "explanation": (
                "WEP (1997) → Broken in minutes (RC4 + weak IV)\n"
                "WPA (2003) → Interim fix, TKIP still weak\n"
                "WPA2 (2004) → AES-CCMP, currently standard\n"
                "WPA3 (2018) → SAE handshake, forward secrecy\n\n"
                "Each generation fixed the previous one's weaknesses."
            ),
        },
        {
            "term": "The 4-Way Handshake",
            "explanation": (
                "WPA2 uses a 4-way handshake to establish encryption keys:\n"
                "1. AP sends random number (ANonce)\n"
                "2. Client computes PTK, sends SNonce + MIC\n"
                "3. AP computes PTK, sends encrypted GTK\n"
                "4. Client confirms\n\n"
                "Capturing this handshake allows OFFLINE password cracking. "
                "Deauth attacks force reconnection to capture it."
            ),
        },
        {
            "term": "Monitor Mode",
            "explanation": (
                "Normal (managed) mode: NIC only receives YOUR traffic\n"
                "Monitor mode: NIC receives ALL WiFi frames in range\n\n"
                "Essential for: packet capture, network analysis, security testing. "
                "Not all WiFi chipsets support monitor mode."
            ),
        },
    ],
    "how_it_works": (
        "WiFi ATTACK METHODOLOGY:\n"
        "1. DISCOVERY: Scan for nearby access points (SSID, BSSID, channel)\n"
        "2. TARGET SELECTION: Choose the target network\n"
        "3. CAPTURE: Get into monitor mode on the target's channel\n"
        "4. DEAUTH (if needed): Force clients to reconnect\n"
        "5. HANDSHAKE: Capture the 4-way handshake\n"
        "6. CRACK: Offline dictionary/brute-force attack on the handshake\n\n"
        "DEFENSE: Use WPA3, long random passwords, and disable WPS."
    ),
    "real_world": [
        "Audit: Test your WiFi password strength",
        "Rogue AP detection: Find unauthorized access points",
        "Coverage mapping: Determine signal strength across a building",
        "IoT security: Many IoT devices use weak WiFi configurations",
    ],
    "ethical_notes": (
        "⚠️ NEVER attack WiFi networks you don't own. This is a federal crime "
        "in most countries (Computer Fraud and Abuse Act in the US). Even passive "
        "sniffing in monitor mode is legally gray. Set up your own test network."
    ),
    "try_this": [
        "1. Scan for nearby access points — how many use WPA2 vs WPA3?",
        "2. Check the encryption type of your own network",
        "3. Look at which channels are most congested",
        "4. Check if any nearby networks are still using WEP (yikes!)",
    ],
    "related_tools": ["Aircrack-ng", "Kismet", "Wifite", "Bettercap", "Fluxion"],
    "tips": [
        "WPS (WiFi Protected Setup) has a known brute-force vulnerability — disable it",
        "A 12+ character random WPA2 password is practically uncrackable",
        "Channels 1, 6, and 11 don't overlap on 2.4GHz — best choices",
        "5GHz has shorter range but more channels and less interference",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: Password Tools
# ─────────────────────────────────────────────────────────────────────
PASSWORD_LESSON = {
    "title": "Password Security & Cryptographic Hashing",
    "icon": "🔐",
    "difficulty": "Beginner-Intermediate",
    "overview": (
        "Passwords are the most common authentication method, and password "
        "cracking is one of the most common attacks. Understanding how passwords "
        "are stored (hashing), how they're attacked (dictionary, brute-force), "
        "and how to create strong ones is fundamental cybersecurity knowledge."
    ),
    "key_concepts": [
        {
            "term": "Hashing vs Encryption",
            "explanation": (
                "HASHING: One-way function. Input → hash. Cannot reverse.\n"
                "  'password' → '5f4dcc3b5aa765d61d8327deb882cf99' (MD5)\n\n"
                "ENCRYPTION: Two-way function. Input + key → ciphertext. CAN reverse.\n"
                "  'password' + key → 'x7kM9p2...' → 'password'\n\n"
                "Passwords should be HASHED, never encrypted. If the database is "
                "stolen, encrypted passwords can be reversed with the key."
            ),
        },
        {
            "term": "Salting",
            "explanation": (
                "A salt is a random value added to each password before hashing:\n"
                "  hash('password') = 5f4dcc3b... (same for every user!)\n"
                "  hash('x7k9m' + 'password') = a9f3c1... (unique per user)\n\n"
                "Without salt: attackers use precomputed 'rainbow tables'.\n"
                "With salt: each password must be cracked individually. "
                "bcrypt and argon2 handle salting automatically."
            ),
        },
        {
            "term": "Password Attacks",
            "explanation": (
                "1. DICTIONARY: Try common passwords (password, 123456, etc.)\n"
                "2. BRUTE-FORCE: Try every possible combination\n"
                "3. RAINBOW TABLE: Precomputed hash→password lookup table\n"
                "4. CREDENTIAL STUFFING: Try leaked passwords from other sites\n"
                "5. RULE-BASED: Dictionary + rules (append numbers, leet speak)\n"
                "6. MASK: Try patterns (Uppercase + lowercase*5 + digit*2)\n\n"
                "Defense: Long passwords + slow hashing (bcrypt/argon2)"
            ),
        },
        {
            "term": "Password Entropy",
            "explanation": (
                "Entropy measures password randomness in bits:\n"
                "  entropy = length × log₂(character_pool_size)\n\n"
                "Example pools:\n"
                "  lowercase only (26): 'password' = 8 × 4.7 = 37.6 bits\n"
                "  mixed + digits + symbols (95): 'P@ss1!' = 6 × 6.6 = 39.5 bits\n"
                "  passphrase (7776 words): '4 words' = 4 × 12.9 = 51.7 bits\n\n"
                "Recommendation: 80+ bits of entropy for important accounts."
            ),
        },
    ],
    "how_it_works": (
        "HOW PASSWORD CRACKING WORKS:\n"
        "1. Attacker gets hashed passwords (database breach, /etc/shadow)\n"
        "2. Identify the hash type (MD5, SHA256, bcrypt...)\n"
        "3. Choose attack method:\n"
        "   - Dictionary: hashcat -m 0 hash.txt rockyou.txt\n"
        "   - Brute-force: hashcat -m 0 -a 3 hash.txt ?a?a?a?a?a?a\n"
        "   - Rules: hashcat -m 0 -r rules/best64.rule hash.txt dict.txt\n"
        "4. GPU computes millions/billions of hashes per second\n"
        "5. Compare computed hashes to the target hash\n"
        "6. Match found → password cracked\n\n"
        "WHY BCRYPT WINS: Even with GPUs, bcrypt only manages ~10,000/sec\n"
        "vs MD5 at ~10,000,000,000/sec. That's a million times slower."
    ),
    "real_world": [
        "Audit: Test your organization's password policy effectiveness",
        "Forensics: Recover passwords from seized devices",
        "Defense: Choose the right hashing algorithm for your application",
        "Awareness: Show users why 'password123' is not secure",
    ],
    "ethical_notes": (
        "⚠️ Cracking passwords you don't own is illegal. Password tools should "
        "be used for: auditing your own systems, educational purposes, and "
        "authorized penetration testing only."
    ),
    "try_this": [
        "1. Hash the word 'hello' with MD5 and SHA256 — compare the outputs",
        "2. Hash 'hello' and 'hellp' — see the avalanche effect",
        "3. Check the strength of your passwords",
        "4. See how long it would take to crack different password lengths",
    ],
    "related_tools": ["Hashcat", "John the Ripper", "CrackStation", "Have I Been Pwned"],
    "tips": [
        "A 20-char random password is practically uncrackable even with MD5",
        "Use a password manager — humans are bad at creating random passwords",
        "Enable 2FA/MFA everywhere — it protects even if password is compromised",
        "Check haveibeenpwned.com to see if your email was in a breach",
    ],
}

# ─────────────────────────────────────────────────────────────────────
# LESSON: Dashboard (General Cybersecurity)
# ─────────────────────────────────────────────────────────────────────
DASHBOARD_LESSON = {
    "title": "Welcome to NetSentinel — Your Cybersecurity Lab",
    "icon": "🏠",
    "difficulty": "Getting Started",
    "overview": (
        "NetSentinel is your personal cybersecurity learning environment. "
        "Each tool in the sidebar is a real-world security tool that you can "
        "use to explore, test, and understand network security concepts. "
        "The Learn panel (this one!) provides educational context for everything."
    ),
    "key_concepts": [
        {
            "term": "The Cybersecurity Kill Chain",
            "explanation": (
                "Attacks follow a predictable lifecycle:\n"
                "1. Reconnaissance — Gather info (OSINT, scanning)\n"
                "2. Weaponization — Create exploit/payload\n"
                "3. Delivery — Send to target (email, web, USB)\n"
                "4. Exploitation — Trigger the vulnerability\n"
                "5. Installation — Establish persistence\n"
                "6. Command & Control — Remote control channel\n"
                "7. Actions on Objective — Steal data, ransomware, etc.\n\n"
                "NetSentinel tools cover steps 1-2 and defensive monitoring."
            ),
        },
        {
            "term": "Defense in Depth",
            "explanation": (
                "No single security control is perfect. Layer multiple defenses:\n"
                "• Firewall (network perimeter)\n"
                "• IDS/IPS (detection/prevention)\n"
                "• Encryption (data protection)\n"
                "• Authentication (access control)\n"
                "• Monitoring (anomaly detection)\n"
                "• Patching (vulnerability management)\n"
                "Each layer catches what the previous one missed."
            ),
        },
        {
            "term": "CIA Triad",
            "explanation": (
                "The three pillars of information security:\n"
                "• Confidentiality: Only authorized people see the data\n"
                "• Integrity: Data hasn't been tampered with\n"
                "• Availability: Systems are up and accessible\n"
                "Every security decision balances these three goals."
            ),
        },
    ],
    "how_it_works": (
        "HOW TO USE NETSENTINEL:\n"
        "1. Click a tool in the left sidebar\n"
        "2. Read the Learn panel (right) for context\n"
        "3. Try the tool on YOUR OWN network\n"
        "4. Watch the Terminal (bottom) for raw output\n"
        "5. Experiment! Change parameters, try different targets\n\n"
        "SUGGESTED LEARNING PATH:\n"
        "1. Dashboard → Understand your network interfaces\n"
        "2. Scanner → Discover devices on your network\n"
        "3. DNS Tools → Understand domain resolution\n"
        "4. Packet Sniffer → Watch traffic flow\n"
        "5. Traffic Monitor → Understand bandwidth usage\n"
        "6. OSINT → Research targets passively\n"
        "7. Vuln Scanner → Find weaknesses\n"
        "8. Packet Crafter → Build packets from scratch\n"
        "9. ARP Tools → Understand MITM attacks\n"
        "10. WiFi Tools → Wireless security\n"
        "11. Password Tools → Cryptographic hashing"
    ),
    "real_world": [
        "All these tools are used daily by security professionals",
        "Penetration testers use this same workflow: Recon → Scan → Exploit",
        "SOC analysts use monitoring tools to detect attacks in real-time",
        "Bug bounty hunters use OSINT and scanners to find vulnerabilities",
    ],
    "ethical_notes": (
        "⚠️ THE GOLDEN RULE: Only test systems you OWN or have WRITTEN "
        "PERMISSION to test. Unauthorized testing is ILLEGAL and can result "
        "in criminal charges. When in doubt, set up your own lab environment "
        "with virtual machines."
    ),
    "try_this": [
        "1. Start with the Scanner — discover all devices on your network",
        "2. Pick a device and explore what ports are open",
        "3. Try each tool module from left to right",
        "4. Read the Learn panel for every tool before using it",
    ],
    "related_tools": ["Kali Linux", "Parrot OS", "HackTheBox", "TryHackMe"],
    "tips": [
        "Start every security assessment with passive recon (OSINT)",
        "Document everything — good notes are essential in security work",
        "CTF (Capture The Flag) competitions are great for practice",
        "Follow security news: Krebs on Security, The Hacker News, Dark Reading",
    ],
}


# ─────────────────────────────────────────────────────────────────────
# LESSON REGISTRY - Maps module names to their lessons
# ─────────────────────────────────────────────────────────────────────
LESSONS = {
    "dashboard": DASHBOARD_LESSON,
    "scanner": SCANNER_LESSON,
    "sniffer": SNIFFER_LESSON,
    "arp": ARP_LESSON,
    "dns": DNS_LESSON,
    "traffic": TRAFFIC_LESSON,
    "osint": OSINT_LESSON,
    "vuln": VULN_LESSON,
    "crafter": CRAFTER_LESSON,
    "wifi": WIFI_LESSON,
    "password": PASSWORD_LESSON,
}

# Quick tips for the terminal panel (shown as tooltips with API responses)
QUICK_TIPS = {
    "scanner": [
        "ARP scans are the most reliable way to find devices on a local network",
        "Port scanning sends a SYN packet to each port and checks the response",
        "The top 1000 ports cover 95% of commonly used services",
        "TTL values: 64=Linux, 128=Windows, 255=Cisco",
    ],
    "sniffer": [
        "Use BPF filters to reduce noise: 'tcp port 80' for HTTP traffic only",
        "Watch for SYN→SYN-ACK→ACK to see TCP handshakes happening",
        "DNS queries (port 53) reveal which websites devices are visiting",
        "Encrypted traffic (HTTPS) still shows source/destination IPs",
    ],
    "arp": [
        "ARP has zero authentication — any device can claim any IP",
        "ARP spoofing is the most common MITM technique on local networks",
        "Static ARP entries can prevent spoofing but are hard to maintain",
        "Check 'arp -a' in terminal to see your current ARP table",
    ],
    "dns": [
        "DNS uses UDP port 53 (TCP for zone transfers and large responses)",
        "DNS queries are typically unencrypted — your ISP can see all lookups",
        "Certificate Transparency logs are the best passive subdomain source",
        "DNSSEC adds authentication but only ~5% of domains use it",
    ],
    "traffic": [
        "A sudden spike in outbound traffic could mean data exfiltration",
        "Many ESTABLISHED connections to the same IP might indicate C2 traffic",
        "TIME_WAIT states are normal — they last ~60 seconds after connections close",
        "Track bytes_sent vs bytes_recv — a server should send more than it receives",
    ],
    "osint": [
        "WHOIS privacy protection hides registrant info (GDPR increased adoption)",
        "crt.sh searches Certificate Transparency logs for free",
        "Google dork: 'site:target.com filetype:pdf' finds all PDFs",
        "The Wayback Machine shows historical versions of websites",
    ],
    "vuln": [
        "An exposed .env file is one of the most critical findings in web pentesting",
        "Always check robots.txt — it often reveals 'hidden' directories",
        "Use SSL Labs (ssllabs.com) for thorough SSL/TLS analysis",
        "Security headers are free to add and prevent many common attacks",
    ],
    "crafter": [
        "Raw packet crafting requires root/sudo (bypasses OS TCP/IP stack)",
        "SYN scan is 'stealthy' because it never completes the TCP handshake",
        "The Xmas scan (FIN+PSH+URG) is named because the packet is 'all lit up'",
        "TTL can reveal the OS: Linux=64, Windows=128, Cisco=255",
    ],
    "wifi": [
        "WPS (WiFi Protected Setup) has a known brute-force vulnerability — disable it",
        "Hidden SSIDs provide zero security — they're visible in many frame types",
        "A 12+ character random WPA2 password is practically uncrackable",
        "Channels 1, 6, 11 are non-overlapping on 2.4GHz",
    ],
    "password": [
        "Password length matters more than complexity — 'correct horse battery staple' > 'P@ss1!'",
        "bcrypt is ~1 million times slower than MD5 — that's a feature, not a bug",
        "Salting prevents rainbow table attacks by making each hash unique",
        "Use a password manager — humans are terrible at creating random passwords",
    ],
}


def get_lesson(module_name: str) -> dict:
    """Get the full lesson for a module."""
    lesson = LESSONS.get(module_name.lower())
    if lesson:
        return lesson
    return {
        "title": f"Module: {module_name}",
        "overview": "Lesson content coming soon!",
        "error": f"No lesson found for '{module_name}'",
        "available_modules": list(LESSONS.keys()),
    }


def get_tip(module_name: str) -> str:
    """Get a random quick tip for a module."""
    import random
    tips = QUICK_TIPS.get(module_name.lower(), [])
    if tips:
        return random.choice(tips)
    return "Explore and learn! Every tool teaches you something new about networking."


def get_all_modules() -> list:
    """Get a list of all available lesson modules with their metadata."""
    modules = []
    for key, lesson in LESSONS.items():
        modules.append({
            "id": key,
            "title": lesson.get("title", key),
            "icon": lesson.get("icon", "📘"),
            "difficulty": lesson.get("difficulty", "Unknown"),
            "overview": lesson.get("overview", "")[:150] + "...",
        })
    return modules
