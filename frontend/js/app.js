/**
 * NetSentinel - Cybersecurity Dashboard
 * Frontend Application (Vanilla JS)
 */

const NetSentinel = (() => {
    // =========================================
    // Configuration
    // =========================================
    const API_BASE = 'http://localhost:8000';
    const WS_URL = 'ws://localhost:8000/ws';
    let ws = null;
    let wsReconnectTimer = null;
    let packetCount = 0;
    let terminalLineCount = 0;
    let currentModule = 'dashboard';
    let snifferRunning = false;
    let trafficMonitoring = false;
    let bandwidthHistory = [];
    const MAX_BANDWIDTH_BARS = 30;
    let interfaceData = {}; // Stores network info per interface

    // =========================================
    // API Helper
    // =========================================
    async function api(endpoint, method = 'GET', data = null) {
        const opts = {
            method,
            headers: { 'Content-Type': 'application/json' },
        };
        if (data && method !== 'GET') {
            opts.body = JSON.stringify(data);
        }
        const url = `${API_BASE}${endpoint}`;
        terminal.log(`API ${method} ${endpoint}`, 'info');
        try {
            const res = await fetch(url, opts);
            const json = await res.json();
            if (!res.ok) {
                const errMsg = json.detail || json.message || res.statusText;
                terminal.log(`Error ${res.status}: ${errMsg}`, 'error');
                return { error: true, status: res.status, message: errMsg };
            }
            terminal.log(`Response OK from ${endpoint}`, 'success');
            // Display code snippet in terminal and learn panel
            if (json.code) {
                terminal.logCode(json.code);
                learn.showCode(json.code);
            }
            // Unwrap {status, data, learn, code} envelope
            if (json.status === 'success' && json.data !== undefined) {
                return json.data;
            }
            if (json.status === 'error') {
                terminal.log(`Server error: ${json.data || 'Unknown error'}`, 'error');
                return { error: true, message: json.data };
            }
            return json;
        } catch (err) {
            terminal.log(`Network error: ${err.message}`, 'error');
            return { error: true, message: err.message };
        }
    }

    // =========================================
    // WebSocket Handler
    // =========================================
    function wsConnect() {
        if (ws && ws.readyState === WebSocket.OPEN) return;
        setConnectionStatus('connecting');
        terminal.log('Connecting to WebSocket...', 'system');
        try {
            ws = new WebSocket(WS_URL);
        } catch (e) {
            terminal.log(`WebSocket creation failed: ${e.message}`, 'error');
            setConnectionStatus('disconnected');
            scheduleReconnect();
            return;
        }

        ws.onopen = () => {
            setConnectionStatus('connected');
            terminal.log('WebSocket connected', 'success');
            if (wsReconnectTimer) {
                clearTimeout(wsReconnectTimer);
                wsReconnectTimer = null;
            }
        };

        ws.onmessage = (evt) => {
            try {
                const msg = JSON.parse(evt.data);
                routeWsMessage(msg);
            } catch (e) {
                terminal.log(`WS parse error: ${e.message}`, 'warning');
            }
        };

        ws.onerror = () => {
            terminal.log('WebSocket error', 'error');
        };

        ws.onclose = () => {
            setConnectionStatus('disconnected');
            terminal.log('WebSocket disconnected', 'warning');
            scheduleReconnect();
        };
    }

    function scheduleReconnect() {
        if (wsReconnectTimer) return;
        wsReconnectTimer = setTimeout(() => {
            wsReconnectTimer = null;
            wsConnect();
        }, 5000);
    }

    function routeWsMessage(msg) {
        switch (msg.type) {
            case 'packet':
                sniffer.onPacket(msg.data);
                break;
            case 'traffic':
            case 'traffic_stats':
                traffic.onStats(msg.data);
                break;
            case 'scan_progress':
                handleScanProgress(msg.data);
                break;
            case 'sniffer_error':
                terminal.log(`Sniffer error: ${msg.data}`, 'error');
                break;
            default:
                // Ignore ack/status messages from the server
                if (msg.status === 'ack') break;
                terminal.log(`WS unknown type: ${msg.type}`, 'warning');
        }
    }

    function setConnectionStatus(status) {
        const el = document.getElementById('connection-status');
        const dot = el.querySelector('.status-dot');
        const text = el.querySelector('.status-text');
        dot.className = 'status-dot ' + status;
        const labels = { connected: 'Connected', disconnected: 'Disconnected', connecting: 'Connecting...' };
        text.textContent = labels[status] || status;
    }

    function handleScanProgress(data) {
        const progress = data.progress || 0;
        const panel = data.panel || 'scanner';
        const container = document.getElementById(`${panel}-progress`);
        if (container) {
            container.classList.remove('hidden');
            const fill = container.querySelector('.progress-fill');
            const text = container.querySelector('.progress-text');
            fill.style.width = progress + '%';
            text.textContent = progress >= 100 ? 'Complete!' : `${Math.round(progress)}%`;
            if (progress >= 100) {
                setTimeout(() => container.classList.add('hidden'), 2000);
            }
        }
    }

    // =========================================
    // Navigation System
    // =========================================
    function nav(panelName) {
        currentModule = panelName;
        // Update sidebar active state
        document.querySelectorAll('.nav-item').forEach(item => {
            item.classList.toggle('active', item.dataset.panel === panelName);
        });
        // Show/hide panels
        document.querySelectorAll('.panel').forEach(p => {
            p.classList.toggle('active', p.id === panelName + '-panel');
        });
        // Load learn content
        learn.loadModule(panelName);
        // Add activity
        addActivity(`Opened ${panelName} module`);
    }

    function setupNavigation() {
        document.querySelectorAll('.nav-item').forEach(item => {
            item.addEventListener('click', () => nav(item.dataset.panel));
        });
    }

    // =========================================
    // Terminal Controller
    // =========================================
    const terminal = {
        log(message, type = 'info') {
            const output = document.getElementById('terminal-output');
            if (!output) return;
            const line = document.createElement('div');
            line.className = `terminal-line ${type}`;
            const ts = new Date().toLocaleTimeString('en-US', { hour12: false });
            line.innerHTML = `<span class="time">[${ts}]</span> <span class="msg">${escapeHtml(message)}</span>`;
            output.appendChild(line);
            terminalLineCount++;
            const counter = document.getElementById('terminal-line-count');
            if (counter) counter.textContent = `${terminalLineCount} lines`;
            output.scrollTop = output.scrollHeight;
        },

        logCode(code) {
            if (!code) return;
            const output = document.getElementById('terminal-output');
            if (!output) return;
            const block = document.createElement('div');
            block.className = 'terminal-code-block';
            const header = document.createElement('div');
            header.className = 'terminal-code-header';
            header.innerHTML = '<span class="code-icon">&#60;/&#62;</span> Code Executed <span class="code-lang">Python</span>';
            const pre = document.createElement('pre');
            pre.className = 'terminal-code';
            pre.textContent = code;
            block.appendChild(header);
            block.appendChild(pre);
            output.appendChild(block);
            terminalLineCount += code.split('\n').length;
            const counter = document.getElementById('terminal-line-count');
            if (counter) counter.textContent = `${terminalLineCount} lines`;
            output.scrollTop = output.scrollHeight;
        },

        clear() {
            const output = document.getElementById('terminal-output');
            if (output) output.innerHTML = '';
            terminalLineCount = 0;
            const counter = document.getElementById('terminal-line-count');
            if (counter) counter.textContent = '0 lines';
        },

        toggle() {
            const panel = document.getElementById('terminal-panel');
            panel.classList.toggle('collapsed');
            document.body.classList.toggle('terminal-open', !panel.classList.contains('collapsed'));
        }
    };

    // =========================================
    // Learn Panel Controller
    // =========================================
    const learn = {
        toggle() {
            const panel = document.getElementById('learn-panel');
            panel.classList.toggle('collapsed');
            document.body.classList.toggle('learn-open', !panel.classList.contains('collapsed'));
        },

        async loadModule(module) {
            const content = document.getElementById('learn-content');
            // Try fetching from API first, fallback to built-in
            const result = await api(`/api/learn/${module}`);
            if (result && !result.error && result.content) {
                this.render(result);
            } else {
                content.innerHTML = this.getBuiltinLesson(module);
            }
        },

        render(lesson) {
            const content = document.getElementById('learn-content');
            let html = '';
            if (lesson.title) html += `<h4>${escapeHtml(lesson.title)}</h4>`;
            if (lesson.content) {
                // Simple markdown-ish rendering
                html += lesson.content
                    .replace(/^### (.+)$/gm, '<h4>$1</h4>')
                    .replace(/^- (.+)$/gm, '<li>$1</li>')
                    .replace(/(<li>.*<\/li>)/gs, '<ul>$1</ul>')
                    .replace(/`([^`]+)`/g, '<code>$1</code>')
                    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
                    .replace(/\n\n/g, '</p><p>')
                    .replace(/^(?!<[hul])/gm, '<p>')
                    ;
            }
            if (lesson.sections) {
                lesson.sections.forEach(s => {
                    html += `<h4>${escapeHtml(s.title)}</h4>`;
                    html += `<p>${escapeHtml(s.body)}</p>`;
                });
            }
            content.innerHTML = html || '<p>No content available.</p>';
        },

        showCode(code) {
            if (!code) return;
            const content = document.getElementById('learn-content');
            if (!content) return;
            // Append or replace the code section at the bottom of the learn panel
            let codeSection = content.querySelector('.learn-code-section');
            if (!codeSection) {
                codeSection = document.createElement('div');
                codeSection.className = 'learn-code-section';
                content.appendChild(codeSection);
            }
            codeSection.innerHTML = `
                <h4 class="code-section-title"><span class="code-icon">&lt;/&gt;</span> Code Being Executed</h4>
                <div class="learn-code-container">
                    <pre class="learn-code">${escapeHtml(code)}</pre>
                    <button class="copy-code-btn" onclick="navigator.clipboard.writeText(this.previousElementSibling.textContent).then(() => this.textContent = 'Copied!').catch(() => {})">Copy</button>
                </div>
            `;
        },

        getBuiltinLesson(module) {
            const lessons = {
                dashboard: `<h4>Welcome to NetSentinel</h4><p>NetSentinel is a cybersecurity learning and tools platform. Use the sidebar to navigate between modules.</p><p>Each tool includes educational content explaining the underlying concepts.</p><div class="learn-warning">Educational use only. Always get proper authorization before scanning networks you don't own.</div>`,
                scanner: `<h4>Network Scanning</h4><p>Network scanning discovers hosts and services on a network. Common techniques include:</p><ul><li><strong>ARP Scan</strong> - Uses Address Resolution Protocol to find devices on the local network. Fast and reliable for LAN discovery.</li><li><strong>Port Scan</strong> - Probes target ports to find running services. Common ports: 22 (SSH), 80 (HTTP), 443 (HTTPS).</li><li><strong>Ping Sweep</strong> - Sends ICMP echo requests to find live hosts in a range.</li><li><strong>Traceroute</strong> - Maps the path packets take to a destination by incrementing TTL.</li></ul><div class="learn-warning">Only scan networks you have permission to test.</div>`,
                sniffer: `<h4>Packet Sniffing</h4><p>Packet sniffing captures network traffic for analysis. Key concepts:</p><ul><li><strong>Promiscuous Mode</strong> - Captures all packets on the segment, not just those addressed to your NIC.</li><li><strong>BPF Filters</strong> - Berkeley Packet Filter syntax for targeted captures. E.g. <code>tcp port 80</code>, <code>host 10.0.0.1</code>.</li><li><strong>Protocols</strong> - Each packet has layers: Ethernet > IP > TCP/UDP > Application.</li></ul>`,
                arp: `<h4>ARP (Address Resolution Protocol)</h4><p>ARP maps IP addresses to MAC addresses on a LAN.</p><ul><li><strong>ARP Table</strong> - Cache of IP-to-MAC mappings maintained by each device.</li><li><strong>ARP Spoofing</strong> - Sending fake ARP replies to associate your MAC with another IP (MITM attack).</li><li><strong>ARP Cache Poisoning</strong> - Corrupting the ARP table of a target to redirect traffic.</li></ul><div class="learn-warning">ARP spoofing is illegal without authorization. Use for learning only.</div>`,
                dns: `<h4>DNS (Domain Name System)</h4><p>DNS translates domain names to IP addresses. Important record types:</p><ul><li><strong>A</strong> - Maps domain to IPv4 address</li><li><strong>AAAA</strong> - Maps domain to IPv6 address</li><li><strong>MX</strong> - Mail exchange servers</li><li><strong>NS</strong> - Nameservers for the domain</li><li><strong>TXT</strong> - Text records (SPF, DKIM, etc.)</li><li><strong>CNAME</strong> - Canonical name (alias)</li></ul><p>Subdomain enumeration discovers hidden subdomains using wordlists and DNS queries.</p>`,
                traffic: `<h4>Traffic Monitoring</h4><p>Monitoring network traffic reveals bandwidth usage, active connections, and potential anomalies.</p><ul><li><strong>Bandwidth</strong> - Data throughput measured in bytes/second.</li><li><strong>Top Talkers</strong> - Hosts generating the most traffic.</li><li><strong>Connections</strong> - Active TCP/UDP sessions on the system.</li></ul>`,
                osint: `<h4>OSINT (Open Source Intelligence)</h4><p>Gathering publicly available information about targets:</p><ul><li><strong>WHOIS</strong> - Domain registration info (registrar, dates, contacts).</li><li><strong>HTTP Headers</strong> - Reveal server software, frameworks, and misconfigurations.</li><li><strong>Subdomain Discovery</strong> - Finds related subdomains via various methods.</li><li><strong>Geolocation</strong> - Maps IP addresses to physical locations.</li></ul>`,
                vuln: `<h4>Vulnerability Assessment</h4><p>Identifying potential security weaknesses:</p><ul><li><strong>Banner Grabbing</strong> - Retrieves service banners to identify software versions.</li><li><strong>SSL/TLS Check</strong> - Analyzes certificate validity, cipher suites, and protocol versions.</li><li><strong>Security Headers</strong> - Checks for CSP, HSTS, X-Frame-Options, etc.</li><li><strong>Directory Scanning</strong> - Finds hidden files and directories on web servers.</li></ul>`,
                crafter: `<h4>Packet Crafting</h4><p>Creating custom network packets for testing:</p><ul><li><strong>TCP</strong> - Reliable, connection-oriented. Uses flags (SYN, ACK, FIN, RST).</li><li><strong>UDP</strong> - Connectionless, no handshake. Used for DNS, streaming.</li><li><strong>ICMP</strong> - Used for diagnostics (ping, traceroute).</li><li><strong>ARP</strong> - Layer 2 protocol for IP-to-MAC resolution.</li></ul><p>The TCP three-way handshake: SYN > SYN-ACK > ACK.</p>`,
                wifi: `<h4>WiFi Security</h4><p>Wireless network analysis tools:</p><ul><li><strong>Interface Modes</strong> - Managed (normal) vs Monitor (capture all frames).</li><li><strong>Access Points</strong> - Identified by SSID and BSSID (MAC).</li><li><strong>Encryption</strong> - WEP (broken), WPA/WPA2, WPA3.</li><li><strong>Signal Strength</strong> - Measured in dBm. -30 excellent, -90 unusable.</li></ul>`,
                password: `<h4>Password Security</h4><p>Understanding password hashing and strength:</p><ul><li><strong>Hash Types</strong> - MD5 (broken), SHA-1 (weak), SHA-256/512 (current), bcrypt/scrypt (preferred for passwords).</li><li><strong>Strength Factors</strong> - Length, character variety, unpredictability. 12+ chars recommended.</li><li><strong>Rainbow Tables</strong> - Precomputed hash-to-password mappings. Salting prevents this.</li></ul>`
            };
            return lessons[module] || '<p>No educational content available for this module.</p>';
        }
    };

    // =========================================
    // Scanner Module
    // =========================================
    const scanner = {
        async arpScan() {
            const target = document.getElementById('scanner-target').value;
            if (!target) return terminal.log('Please enter a target network', 'warning');
            showProgress('scanner');
            const result = await api('/api/scanner/arp-scan', 'POST', { network: target });
            hideProgress('scanner');
            if (result.error) return;
            this.renderDeviceTable(Array.isArray(result) ? result : (result.devices || result.data || result));
        },

        async portScan() {
            const target = document.getElementById('scanner-target').value;
            const ports = document.getElementById('scanner-ports').value;
            if (!target) return terminal.log('Please enter a target IP', 'warning');
            showProgress('scanner');
            const result = await api('/api/scanner/port-scan', 'POST', { target, ports: ports || '1-1024' });
            hideProgress('scanner');
            if (result.error) return;
            this.renderPortTable(Array.isArray(result) ? result : (result.ports || result.data || result));
        },

        async pingSweep() {
            const target = document.getElementById('scanner-target').value;
            if (!target) return terminal.log('Please enter a target network', 'warning');
            showProgress('scanner');
            const result = await api('/api/scanner/ping-sweep', 'POST', { network: target });
            hideProgress('scanner');
            if (result.error) return;
            this.renderDeviceTable(Array.isArray(result) ? result : (result.hosts || result.data || result));
        },

        async traceroute() {
            const target = document.getElementById('scanner-target').value;
            if (!target) return terminal.log('Please enter a target', 'warning');
            showProgress('scanner');
            const result = await api('/api/scanner/traceroute', 'POST', { target });
            hideProgress('scanner');
            if (result.error) return;
            this.renderTraceroute(Array.isArray(result) ? result : (result.hops || result.data || result));
        },

        renderDeviceTable(devices) {
            const tbody = document.querySelector('#scanner-results tbody');
            const empty = document.getElementById('scanner-empty');
            if (!Array.isArray(devices) || devices.length === 0) {
                tbody.innerHTML = '';
                empty.style.display = 'block';
                empty.textContent = 'No devices found';
                return;
            }
            empty.style.display = 'none';
            const thead = document.querySelector('#scanner-results thead tr');
            thead.innerHTML = '<th>IP Address</th><th>MAC Address</th><th>Hostname</th><th>Vendor</th><th>Status</th>';
            tbody.innerHTML = devices.map(d => `
                <tr>
                    <td class="text-cyan">${escapeHtml(d.ip || d.address || '--')}</td>
                    <td>${escapeHtml(d.mac || '--')}</td>
                    <td>${escapeHtml(d.hostname || '--')}</td>
                    <td>${escapeHtml(d.vendor || '--')}</td>
                    <td><span class="badge running">${escapeHtml(d.status || 'up')}</span></td>
                </tr>
            `).join('');
            updateStat('devices', devices.length);
            terminal.log(`Found ${devices.length} device(s)`, 'success');
        },

        renderPortTable(ports) {
            const tbody = document.querySelector('#scanner-results tbody');
            const empty = document.getElementById('scanner-empty');
            if (!Array.isArray(ports) || ports.length === 0) {
                tbody.innerHTML = '';
                empty.style.display = 'block';
                empty.textContent = 'No open ports found';
                return;
            }
            empty.style.display = 'none';
            const thead = document.querySelector('#scanner-results thead tr');
            thead.innerHTML = '<th>Port</th><th>State</th><th>Service</th><th>Version</th><th>Protocol</th>';
            tbody.innerHTML = ports.map(p => `
                <tr>
                    <td class="text-cyan">${escapeHtml(String(p.port || '--'))}</td>
                    <td><span class="badge ${p.state === 'open' ? 'running' : ''}">${escapeHtml(p.state || '--')}</span></td>
                    <td>${escapeHtml(p.service || '--')}</td>
                    <td>${escapeHtml(p.version || '--')}</td>
                    <td>${escapeHtml(p.protocol || 'tcp')}</td>
                </tr>
            `).join('');
            terminal.log(`Found ${ports.length} port(s)`, 'success');
        },

        renderTraceroute(hops) {
            const tbody = document.querySelector('#scanner-results tbody');
            const empty = document.getElementById('scanner-empty');
            if (!Array.isArray(hops) || hops.length === 0) {
                tbody.innerHTML = '';
                empty.style.display = 'block';
                empty.textContent = 'Traceroute returned no results';
                return;
            }
            empty.style.display = 'none';
            const thead = document.querySelector('#scanner-results thead tr');
            thead.innerHTML = '<th>Hop</th><th>IP Address</th><th>Hostname</th><th>RTT (ms)</th><th>Status</th>';
            tbody.innerHTML = hops.map((h, i) => `
                <tr>
                    <td>${i + 1}</td>
                    <td class="text-cyan">${escapeHtml(h.ip || h.address || '*')}</td>
                    <td>${escapeHtml(h.hostname || '--')}</td>
                    <td>${h.rtt !== undefined ? h.rtt.toFixed(2) : '*'}</td>
                    <td>${h.ip ? '<span class="text-green">OK</span>' : '<span class="text-muted">Timeout</span>'}</td>
                </tr>
            `).join('');
            terminal.log(`Traceroute: ${hops.length} hop(s)`, 'success');
        }
    };

    // =========================================
    // Sniffer Module
    // =========================================
    const sniffer = {
        async start() {
            const iface = document.getElementById('sniffer-interface').value;
            const filter = document.getElementById('sniffer-filter').value;
            const count = parseInt(document.getElementById('sniffer-count-input').value) || 0;
            const result = await api('/api/sniffer/start', 'POST', { interface: iface, filter, count });
            if (result.error) return;
            snifferRunning = true;
            this.updateUI();
            terminal.log('Packet capture started', 'success');
        },

        async stop() {
            const result = await api('/api/sniffer/stop', 'POST');
            if (result.error) return;
            snifferRunning = false;
            this.updateUI();
            terminal.log('Packet capture stopped', 'info');
        },

        clear() {
            document.querySelector('#sniffer-results tbody').innerHTML = '';
            packetCount = 0;
            document.getElementById('sniffer-count').textContent = '0';
        },

        onPacket(pkt) {
            if (!pkt) return;
            packetCount++;
            document.getElementById('sniffer-count').textContent = packetCount;
            updateStat('packets', packetCount);
            const tbody = document.querySelector('#sniffer-results tbody');
            const proto = (pkt.protocol || 'OTHER').toUpperCase();
            const protoClass = `proto-${proto.toLowerCase()}`;
            const row = document.createElement('tr');
            row.innerHTML = `
                <td>${packetCount}</td>
                <td>${escapeHtml(pkt.timestamp || formatTimestamp(Date.now() / 1000))}</td>
                <td class="text-cyan">${escapeHtml(pkt.src || '--')}</td>
                <td>${escapeHtml(pkt.dst || '--')}</td>
                <td class="${protoClass}">${escapeHtml(proto)}</td>
                <td>${pkt.length || 0}</td>
                <td class="text-muted">${escapeHtml(pkt.info || '')}</td>
            `;
            tbody.appendChild(row);
            // Auto-scroll
            const container = tbody.closest('.table-container');
            if (container) container.scrollTop = container.scrollHeight;
        },

        updateUI() {
            const statusBadge = document.getElementById('sniffer-status');
            const startBtn = document.getElementById('sniffer-start');
            const stopBtn = document.getElementById('sniffer-stop');
            if (snifferRunning) {
                statusBadge.textContent = 'Capturing';
                statusBadge.className = 'badge running';
                startBtn.disabled = true;
                stopBtn.disabled = false;
            } else {
                statusBadge.textContent = 'Stopped';
                statusBadge.className = 'badge';
                startBtn.disabled = false;
                stopBtn.disabled = true;
            }
        }
    };

    // =========================================
    // ARP Module
    // =========================================
    const arp = {
        spoofActive: false,
        blockedDevices: [],

        async loadTable() {
            const result = await api('/api/arp/table');
            if (result.error) return;
            const entries = Array.isArray(result) ? result : (result.entries || result.data || result);
            const tbody = document.querySelector('#arp-table tbody');
            const empty = document.getElementById('arp-empty');
            if (!Array.isArray(entries) || entries.length === 0) {
                tbody.innerHTML = '';
                empty.style.display = 'block';
                return;
            }
            empty.style.display = 'none';
            tbody.innerHTML = entries.map(e => `
                <tr>
                    <td class="text-cyan">${escapeHtml(e.ip || '--')}</td>
                    <td>${escapeHtml(e.mac || '--')}</td>
                    <td>${escapeHtml(e.interface || '--')}</td>
                    <td>${escapeHtml(e.type || 'dynamic')}</td>
                </tr>
            `).join('');
            terminal.log(`ARP table: ${entries.length} entries`, 'success');
        },

        async startSpoof() {
            const target = document.getElementById('arp-target').value;
            const gateway = document.getElementById('arp-gateway').value;
            if (!target || !gateway) return terminal.log('Target and Gateway IPs required', 'warning');
            const result = await api('/api/arp/spoof', 'POST', { target_ip: target, gateway_ip: gateway });
            if (result.error) return;
            this.spoofActive = true;
            this.updateStatus();
            terminal.log(`ARP spoof started: ${target} <-> ${gateway}`, 'warning');
            addActivity(`ARP spoof: ${target} <-> ${gateway}`);
        },

        async stopSpoof() {
            const result = await api('/api/arp/stop-spoof', 'POST');
            if (result.error) return;
            this.spoofActive = false;
            this.updateStatus();
            terminal.log('ARP spoof stopped — ARP tables restored', 'success');
            addActivity('ARP spoof stopped');
        },

        async blockDevice() {
            const target = document.getElementById('arp-target').value;
            const gateway = document.getElementById('arp-gateway').value;
            if (!target || !gateway) return terminal.log('Target and Gateway IPs required', 'warning');
            const result = await api('/api/arp/block', 'POST', { target_ip: target, gateway_ip: gateway });
            if (result.error) return;
            // Update blocked list from response
            if (result.blocked) {
                this.blockedDevices = result.blocked;
            } else {
                this.blockedDevices.push({ target_ip: target, gateway_ip: gateway, blocked_at: new Date().toLocaleTimeString('en-US', { hour12: false }) });
            }
            this.updateStatus();
            terminal.log(`Device ${target} BLOCKED — network access denied`, 'warning');
            addActivity(`Blocked device: ${target}`);
        },

        async unblockDevice() {
            const target = document.getElementById('arp-target').value;
            const gateway = document.getElementById('arp-gateway').value;
            if (!target || !gateway) return terminal.log('Target and Gateway IPs required', 'warning');
            const result = await api('/api/arp/unblock', 'POST', { target_ip: target, gateway_ip: gateway });
            if (result.error) return;
            // Update blocked list from response
            if (result.blocked) {
                this.blockedDevices = result.blocked;
            } else {
                this.blockedDevices = this.blockedDevices.filter(d => d.target_ip !== target);
            }
            this.updateStatus();
            terminal.log(`Device ${target} UNBLOCKED — network access restored`, 'success');
            addActivity(`Unblocked device: ${target}`);
        },

        updateStatus() {
            // Spoof badge
            const spoofBadge = document.getElementById('arp-spoof-status');
            if (this.spoofActive) {
                spoofBadge.textContent = 'Spoof: Active';
                spoofBadge.className = 'badge running';
            } else {
                spoofBadge.textContent = 'Spoof: Inactive';
                spoofBadge.className = 'badge';
            }

            // Block badge
            const blockBadge = document.getElementById('arp-block-status');
            if (this.blockedDevices.length > 0) {
                blockBadge.textContent = `Blocked: ${this.blockedDevices.length}`;
                blockBadge.className = 'badge badge-danger';
            } else {
                blockBadge.textContent = 'Block: Inactive';
                blockBadge.className = 'badge';
            }

            // Active operations panel
            const opsPanel = document.getElementById('arp-active-ops');
            const opsList = document.getElementById('arp-ops-list');
            const hasOps = this.spoofActive || this.blockedDevices.length > 0;
            opsPanel.classList.toggle('hidden', !hasOps);

            if (!hasOps) return;

            let html = '';
            if (this.spoofActive) {
                const target = document.getElementById('arp-target').value || '?';
                const gateway = document.getElementById('arp-gateway').value || '?';
                html += `<div class="arp-op-item arp-op-spoof">
                    <span class="arp-op-icon">&#x1f3ad;</span>
                    <div class="arp-op-info">
                        <strong>ARP Spoof Active</strong>
                        <span class="text-muted">${escapeHtml(target)} &harr; ${escapeHtml(gateway)}</span>
                    </div>
                    <span class="badge running pulse">MITM</span>
                </div>`;
            }
            this.blockedDevices.forEach(d => {
                html += `<div class="arp-op-item arp-op-block">
                    <span class="arp-op-icon">&#x1f6ab;</span>
                    <div class="arp-op-info">
                        <strong>${escapeHtml(d.target_ip)}</strong>
                        <span class="text-muted">blocked since ${escapeHtml(d.blocked_at || '?')}</span>
                    </div>
                    <button class="btn btn-sm btn-outline" onclick="NetSentinel.arp.quickUnblock('${escapeHtml(d.target_ip)}', '${escapeHtml(d.gateway_ip)}')">Unblock</button>
                    <span class="badge badge-danger pulse">BLOCKED</span>
                </div>`;
            });
            opsList.innerHTML = html;
        },

        async quickUnblock(targetIp, gatewayIp) {
            document.getElementById('arp-target').value = targetIp;
            document.getElementById('arp-gateway').value = gatewayIp;
            await this.unblockDevice();
        }
    };

    // =========================================
    // DNS Module
    // =========================================
    const dns = {
        async lookup() {
            const domain = document.getElementById('dns-domain').value;
            const type = document.getElementById('dns-type').value;
            if (!domain) return terminal.log('Please enter a domain', 'warning');
            const result = await api('/api/dns/lookup', 'POST', { domain, record_type: type });
            if (result.error) return;
            this.renderResults(result);
        },

        async reverseLookup() {
            const ip = document.getElementById('dns-domain').value;
            if (!ip) return terminal.log('Please enter an IP address', 'warning');
            const result = await api('/api/dns/reverse', 'POST', { ip });
            if (result.error) return;
            this.renderResults(result);
        },

        async zoneTransfer() {
            const domain = document.getElementById('dns-domain').value;
            if (!domain) return terminal.log('Please enter a domain', 'warning');
            const result = await api('/api/dns/zone-transfer', 'POST', { domain });
            if (result.error) return;
            this.renderResults(result);
        },

        async enumSubdomains() {
            const domain = document.getElementById('dns-domain').value;
            if (!domain) return terminal.log('Please enter a domain', 'warning');
            terminal.log('Starting subdomain enumeration (this may take a while)...', 'info');
            const result = await api('/api/dns/subdomains', 'POST', { domain });
            if (result.error) return;
            this.renderResults(result);
        },

        renderResults(data) {
            const container = document.getElementById('dns-results');
            const empty = document.getElementById('dns-empty');
            empty.style.display = 'none';
            if (data.records) {
                let html = '<div class="result-section"><h4>DNS Records</h4>';
                if (Array.isArray(data.records)) {
                    html += '<pre>' + data.records.map(r => escapeHtml(typeof r === 'string' ? r : JSON.stringify(r, null, 2))).join('\n') + '</pre>';
                } else {
                    html += `<pre>${escapeHtml(JSON.stringify(data.records, null, 2))}</pre>`;
                }
                html += '</div>';
                container.innerHTML = html;
            } else if (data.subdomains) {
                let html = `<div class="result-section"><h4>Found ${data.subdomains.length} Subdomain(s)</h4>`;
                html += '<pre>' + data.subdomains.map(s => escapeHtml(typeof s === 'string' ? s : `${s.subdomain} -> ${s.ip}`)).join('\n') + '</pre></div>';
                container.innerHTML = html;
            } else {
                container.innerHTML = `<pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
            }
            terminal.log('DNS query complete', 'success');
        }
    };

    // =========================================
    // Traffic Module
    // =========================================
    const traffic = {
        async startMonitoring() {
            const iface = document.getElementById('traffic-interface').value;
            if (!iface) return terminal.log('Please select an interface', 'warning');
            const result = await api('/api/traffic/monitor/start', 'POST', { interface: iface, filter_expr: '', count: 0 });
            if (result.error) return;
            trafficMonitoring = true;
            document.getElementById('traffic-start').disabled = true;
            document.getElementById('traffic-stop').disabled = false;
            const badge = document.getElementById('traffic-status');
            badge.textContent = 'Active';
            badge.className = 'badge running';
            terminal.log(`Traffic monitoring started on ${iface}`, 'success');
        },

        async stopMonitoring() {
            const result = await api('/api/traffic/monitor/stop', 'POST');
            if (result.error) return;
            trafficMonitoring = false;
            document.getElementById('traffic-start').disabled = false;
            document.getElementById('traffic-stop').disabled = true;
            const badge = document.getElementById('traffic-status');
            badge.textContent = 'Inactive';
            badge.className = 'badge';
            terminal.log('Traffic monitoring stopped', 'info');
        },

        async loadConnections() {
            const result = await api('/api/traffic/connections');
            if (result.error) return;
            const conns = Array.isArray(result) ? result : (result.connections || result.data || result);
            const tbody = document.querySelector('#connections-table tbody');
            if (!Array.isArray(conns)) {
                tbody.innerHTML = '';
                return;
            }
            tbody.innerHTML = conns.map(c => {
                // Build address strings from separate addr/port fields or combined fields
                const localAddr = c.local_address || (c.local_addr ? `${c.local_addr}:${c.local_port}` : (c.laddr || '--'));
                const remoteAddr = c.remote_address || (c.remote_addr ? `${c.remote_addr}:${c.remote_port}` : (c.raddr || '--'));
                const proc = c.process_name ? ` (${c.process_name})` : '';
                return `<tr>
                    <td>${escapeHtml(c.protocol || c.type || '--')}</td>
                    <td class="text-cyan">${escapeHtml(localAddr)}</td>
                    <td>${escapeHtml(remoteAddr)}</td>
                    <td><span class="badge ${c.status === 'ESTABLISHED' ? 'running' : 'info'}">${escapeHtml(c.status || '--')}</span></td>
                    <td>${escapeHtml(String(c.pid || '--'))}${escapeHtml(proc)}</td>
                </tr>`;
            }).join('');
            terminal.log(`Active connections: ${conns.length}`, 'success');
        },

        onStats(data) {
            if (!trafficMonitoring) return;
            // Backend sends bytes_sent_per_sec / bytes_recv_per_sec
            const tx = data.bytes_sent_per_sec || data.tx_rate || 0;
            const rx = data.bytes_recv_per_sec || data.rx_rate || 0;

            // Update bandwidth display
            document.getElementById('tx-rate').textContent = formatBytes(tx) + '/s';
            document.getElementById('rx-rate').textContent = formatBytes(rx) + '/s';

            // Update chart bars
            bandwidthHistory.push({ tx, rx });
            if (bandwidthHistory.length > MAX_BANDWIDTH_BARS) bandwidthHistory.shift();
            this.renderChart();

            // Update top talkers
            if (data.top_talkers) this.renderTopTalkers(data.top_talkers);
        },

        renderChart() {
            const container = document.getElementById('bandwidth-bars');
            const maxVal = Math.max(1, ...bandwidthHistory.map(h => Math.max(h.tx, h.rx)));
            container.innerHTML = bandwidthHistory.map(h => {
                const txH = Math.max(2, (h.tx / maxVal) * 100);
                const rxH = Math.max(2, (h.rx / maxVal) * 100);
                return `<div class="bar-col"><div class="bar-tx" style="height:${txH}%"></div><div class="bar-rx" style="height:${rxH}%"></div></div>`;
            }).join('');
        },

        renderTopTalkers(talkers) {
            const container = document.getElementById('top-talkers');
            if (!Array.isArray(talkers) || talkers.length === 0) {
                container.innerHTML = '<div class="empty-state">No data yet</div>';
                return;
            }
            const maxBytes = Math.max(1, ...talkers.map(t => t.bytes || 0));
            container.innerHTML = talkers.map(t => {
                const pct = ((t.bytes || 0) / maxBytes) * 100;
                return `
                    <div class="talker-item">
                        <span class="talker-ip">${escapeHtml(t.ip || t.address || '--')}</span>
                        <div class="talker-bar-wrap"><div class="talker-bar" style="width:${pct}%"></div></div>
                        <span class="talker-bytes">${formatBytes(t.bytes || 0)}</span>
                    </div>`;
            }).join('');
        }
    };

    // =========================================
    // OSINT Module
    // =========================================
    const osint = {
        async whois() {
            const target = document.getElementById('osint-target').value;
            if (!target) return terminal.log('Please enter a target', 'warning');
            showLoading('osint');
            const result = await api('/api/osint/whois', 'POST', { target });
            hideLoading('osint');
            if (result.error) return;
            this.render(result);
        },

        async headers() {
            const target = document.getElementById('osint-target').value;
            if (!target) return terminal.log('Please enter a URL', 'warning');
            showLoading('osint');
            const result = await api('/api/osint/headers', 'POST', { url: target });
            hideLoading('osint');
            if (result.error) return;
            this.render(result);
        },

        async subdomains() {
            const target = document.getElementById('osint-target').value;
            if (!target) return terminal.log('Please enter a domain', 'warning');
            showLoading('osint');
            const result = await api('/api/osint/subdomains', 'POST', { domain: target });
            hideLoading('osint');
            if (result.error) return;
            this.render(result);
        },

        async geolocate() {
            const target = document.getElementById('osint-target').value;
            if (!target) return terminal.log('Please enter an IP', 'warning');
            showLoading('osint');
            const result = await api('/api/osint/geolocation', 'POST', { ip: target });
            hideLoading('osint');
            if (result.error) return;
            this.render(result);
        },

        render(data) {
            const container = document.getElementById('osint-results');
            const empty = document.getElementById('osint-empty');
            empty.style.display = 'none';
            container.innerHTML = `<pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
        }
    };

    // =========================================
    // Vulnerability Scanner Module
    // =========================================
    const vuln = {
        async bannerGrab() {
            const target = document.getElementById('vuln-target').value;
            const port = parseInt(document.getElementById('vuln-port').value) || 80;
            if (!target) return terminal.log('Please enter a target', 'warning');
            showProgress('vuln');
            const result = await api('/api/vuln/banner', 'POST', { target, port });
            hideProgress('vuln');
            if (result.error) return;
            this.render(result);
        },

        async sslCheck() {
            const target = document.getElementById('vuln-target').value;
            const port = parseInt(document.getElementById('vuln-port').value) || 443;
            if (!target) return terminal.log('Please enter a target', 'warning');
            showProgress('vuln');
            const result = await api('/api/vuln/ssl-check', 'POST', { target, port });
            hideProgress('vuln');
            if (result.error) return;
            this.render(result);
        },

        async securityHeaders() {
            const url = document.getElementById('vuln-target').value;
            if (!url) return terminal.log('Please enter a URL', 'warning');
            showProgress('vuln');
            const result = await api('/api/vuln/security-headers', 'POST', { url });
            hideProgress('vuln');
            if (result.error) return;
            this.renderHeaders(result);
        },

        async dirScan() {
            const url = document.getElementById('vuln-target').value;
            if (!url) return terminal.log('Please enter a URL', 'warning');
            showProgress('vuln');
            const result = await api('/api/vuln/dir-scan', 'POST', { url });
            hideProgress('vuln');
            if (result.error) return;
            this.render(result);
        },

        render(data) {
            const container = document.getElementById('vuln-results');
            const empty = document.getElementById('vuln-empty');
            empty.style.display = 'none';
            container.innerHTML = `<pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
        },

        renderHeaders(data) {
            const container = document.getElementById('vuln-results');
            const empty = document.getElementById('vuln-empty');
            empty.style.display = 'none';

            const headers = data.headers || data;
            if (typeof headers !== 'object') {
                container.innerHTML = `<pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
                return;
            }

            let html = '<div class="result-section"><h4>Security Headers Analysis</h4>';
            const checks = data.checks || data.results || headers;
            if (Array.isArray(checks)) {
                html += checks.map(c => {
                    const sev = c.severity || 'info';
                    return `<div class="result-item"><span class="result-key">${escapeHtml(c.header || c.name || '--')}</span><span class="severity ${sev}">${sev.toUpperCase()}</span></div>`;
                }).join('');
            } else {
                html += `<pre>${escapeHtml(JSON.stringify(data, null, 2))}</pre>`;
            }
            html += '</div>';
            container.innerHTML = html;
        }
    };

    // =========================================
    // Packet Crafter Module
    // =========================================
    const crafter = {
        updateFields() {
            const type = document.getElementById('crafter-type').value;
            const portGroup = document.getElementById('crafter-port-group');
            const flagsGroup = document.getElementById('crafter-flags-group');
            portGroup.style.display = (type === 'tcp' || type === 'udp') ? '' : 'none';
            flagsGroup.style.display = (type === 'tcp') ? '' : 'none';
        },

        async send() {
            const type = document.getElementById('crafter-type').value;
            const dst_ip = document.getElementById('crafter-dst-ip').value;
            if (!dst_ip) return terminal.log('Destination IP required', 'warning');

            const params = { packet_type: type, dst_ip };

            if (type === 'tcp' || type === 'udp') {
                params.dst_port = parseInt(document.getElementById('crafter-dst-port').value) || 80;
            }
            if (type === 'tcp') {
                const flags = Array.from(document.querySelectorAll('input[name="tcp-flag"]:checked')).map(c => c.value).join('');
                params.flags = flags || 'S';
            }

            const payload = document.getElementById('crafter-payload').value;
            if (payload) params.payload = payload;

            const result = await api('/api/crafter/send', 'POST', params);
            if (result.error) return;

            const container = document.getElementById('crafter-results');
            const empty = document.getElementById('crafter-empty');
            empty.style.display = 'none';
            container.innerHTML = `<pre>${escapeHtml(JSON.stringify(result, null, 2))}</pre>`;
            terminal.log('Packet sent', 'success');
        }
    };

    // =========================================
    // WiFi Module
    // =========================================
    const wifi = {
        async scanInterfaces() {
            const result = await api('/api/wifi/interfaces');
            if (result.error) return;
            const ifaces = Array.isArray(result) ? result : (result.interfaces || result.data || result);
            const tbody = document.querySelector('#wifi-interfaces-table tbody');
            const select = document.getElementById('wifi-interface');
            select.innerHTML = '<option value="">Select interface...</option>';

            if (Array.isArray(ifaces)) {
                tbody.innerHTML = ifaces.map(i => {
                    select.innerHTML += `<option value="${escapeHtml(i.name || i.interface || '')}">${escapeHtml(i.name || i.interface || '--')}</option>`;
                    return `<tr>
                        <td class="text-cyan">${escapeHtml(i.name || i.interface || '--')}</td>
                        <td>${escapeHtml(i.driver || '--')}</td>
                        <td>${escapeHtml(i.mode || '--')}</td>
                        <td><span class="badge ${i.status === 'up' ? 'running' : ''}">${escapeHtml(i.status || '--')}</span></td>
                    </tr>`;
                }).join('');
            }
            terminal.log(`Found ${(ifaces || []).length} wireless interface(s)`, 'success');
        },

        async scanAPs() {
            const iface = document.getElementById('wifi-interface').value;
            if (!iface) return terminal.log('Please select a wireless interface', 'warning');
            const result = await api('/api/wifi/scan-aps', 'POST', { interface: iface });
            if (result.error) return;
            const aps = Array.isArray(result) ? result : (result.access_points || result.data || result);
            const tbody = document.querySelector('#wifi-ap-table tbody');
            const empty = document.getElementById('wifi-empty');

            if (!Array.isArray(aps) || aps.length === 0) {
                tbody.innerHTML = '';
                empty.style.display = 'block';
                return;
            }
            empty.style.display = 'none';
            tbody.innerHTML = aps.map(ap => {
                const signal = ap.signal || ap.rssi || -100;
                const bars = this.signalBars(signal);
                return `<tr>
                    <td class="text-green">${escapeHtml(ap.ssid || '<Hidden>')}</td>
                    <td>${escapeHtml(ap.bssid || '--')}</td>
                    <td>${ap.channel || '--'}</td>
                    <td>${bars} ${signal} dBm</td>
                    <td>${escapeHtml(ap.encryption || ap.security || '--')}</td>
                </tr>`;
            }).join('');
            terminal.log(`Found ${aps.length} access point(s)`, 'success');
        },

        signalBars(dbm) {
            const strength = Math.min(5, Math.max(0, Math.round((dbm + 100) / 15)));
            let html = '<span class="signal-bars">';
            for (let i = 0; i < 5; i++) {
                html += `<span class="bar ${i < strength ? 'active' : ''}"></span>`;
            }
            html += '</span>';
            return html;
        }
    };

    // =========================================
    // Password Module
    // =========================================
    const password = {
        async identify() {
            const hash = document.getElementById('hash-input').value;
            if (!hash) return terminal.log('Please enter a hash', 'warning');
            const result = await api('/api/password/identify', 'POST', { hash });
            if (result.error) return;
            const container = document.getElementById('hash-identify-results');
            if (result.types || result.possible_types) {
                const types = result.types || result.possible_types;
                container.innerHTML = `<div class="result-section"><h4>Possible Hash Types</h4><pre>${(Array.isArray(types) ? types : [types]).map(t => escapeHtml(typeof t === 'string' ? t : t.name || JSON.stringify(t))).join('\n')}</pre></div>`;
            } else {
                container.innerHTML = `<pre>${escapeHtml(JSON.stringify(result, null, 2))}</pre>`;
            }
        },

        async checkStrength() {
            const pw = document.getElementById('password-input').value;
            if (!pw) return terminal.log('Please enter a password', 'warning');
            const result = await api('/api/password/strength', 'POST', { password: pw });
            if (result.error) return;
            const container = document.getElementById('password-strength-results');
            container.innerHTML = `<pre>${escapeHtml(JSON.stringify(result, null, 2))}</pre>`;
        },

        liveStrength() {
            const pw = document.getElementById('password-input').value;
            const barContainer = document.getElementById('password-strength-bar');
            const fill = barContainer.querySelector('.strength-fill');
            const text = barContainer.querySelector('.strength-text');

            if (!pw) {
                barContainer.classList.add('hidden');
                return;
            }
            barContainer.classList.remove('hidden');

            // Simple client-side strength estimation
            let score = 0;
            if (pw.length >= 8) score++;
            if (pw.length >= 12) score++;
            if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
            if (/\d/.test(pw)) score++;
            if (/[^a-zA-Z0-9]/.test(pw)) score++;

            const levels = ['weak', 'weak', 'fair', 'good', 'strong', 'very-strong'];
            const labels = ['Very Weak', 'Weak', 'Fair', 'Good', 'Strong', 'Very Strong'];
            const colors = ['var(--accent-danger)', 'var(--accent-danger)', 'var(--accent-warning)', '#f59e0b', 'var(--accent-cyan)', 'var(--accent-green)'];

            fill.className = 'strength-fill ' + levels[score];
            text.textContent = labels[score];
            text.style.color = colors[score];
        },

        async generate() {
            const text = document.getElementById('hash-gen-input').value;
            const algorithm = document.getElementById('hash-algorithm').value;
            if (!text) return terminal.log('Please enter text to hash', 'warning');
            const result = await api('/api/password/hash', 'POST', { text, algorithm });
            if (result.error) return;
            const container = document.getElementById('hash-gen-results');
            const hash = result.hash || result.digest || result;
            container.innerHTML = `<div class="result-section"><h4>${escapeHtml(algorithm.toUpperCase())} Hash</h4><pre>${escapeHtml(typeof hash === 'string' ? hash : JSON.stringify(hash))}</pre></div>`;
        }
    };

    // =========================================
    // Dashboard
    // =========================================
    async function loadDashboard() {
        const result = await api('/api/dashboard');
        if (result.error) {
            terminal.log('Backend not reachable - running in offline mode', 'warning');
            return;
        }
        if (result.hostname) document.getElementById('sys-hostname').textContent = result.hostname;
        if (result.platform) document.getElementById('sys-platform').textContent = result.platform;
        if (result.local_ip) document.getElementById('sys-ip').textContent = result.local_ip;
        if (result.mac_address) document.getElementById('sys-mac').textContent = result.mac_address;
        if (result.gateway) document.getElementById('sys-gateway').textContent = result.gateway;

        // Populate interfaces
        if (result.interfaces) {
            // Store interface data globally for auto-fill
            interfaceData = {};
            result.interfaces.forEach(iface => { interfaceData[iface.name] = iface; });

            const tbody = document.querySelector('#interfaces-table tbody');
            const selects = ['active-interface', 'sniffer-interface', 'traffic-interface'];
            tbody.innerHTML = '';
            selects.forEach(id => {
                const sel = document.getElementById(id);
                if (sel) sel.innerHTML = '<option value="">Select interface...</option>';
            });
            result.interfaces.forEach(iface => {
                tbody.innerHTML += `<tr>
                    <td class="text-cyan">${escapeHtml(iface.name || '--')}</td>
                    <td>${escapeHtml(iface.ip || '--')}</td>
                    <td class="text-green">${escapeHtml(iface.cidr || '--')}</td>
                    <td>${escapeHtml(iface.gateway || '--')}</td>
                    <td>${escapeHtml(iface.mac || '--')}</td>
                    <td>${iface.num_hosts !== undefined ? iface.num_hosts : '--'}</td>
                    <td><span class="badge ${iface.status === 'up' ? 'running' : ''}">${escapeHtml(iface.status || '--')}</span></td>
                    <td><button class="btn btn-sm btn-outline" onclick="NetSentinel.useInterface('${escapeHtml(iface.name)}')">Use</button></td>
                </tr>`;
                const label = `${iface.name} (${iface.cidr || iface.ip})`;
                selects.forEach(id => {
                    const sel = document.getElementById(id);
                    if (sel) sel.innerHTML += `<option value="${escapeHtml(iface.name || '')}">${escapeHtml(label)}</option>`;
                });
            });
        }

        // Stats
        if (result.devices !== undefined) updateStat('devices', result.devices);
        if (result.active_operations !== undefined) updateStat('operations', result.active_operations);
    }

    function useInterface(ifaceName) {
        const info = interfaceData[ifaceName];
        if (!info) return terminal.log(`No data for interface ${ifaceName}`, 'warning');

        // Auto-fill all target inputs across modules
        const scanTarget = info.scan_target || info.cidr || info.ip;
        const fields = {
            'scanner-target': scanTarget,
            'arp-gateway': info.gateway || '',
        };
        for (const [id, val] of Object.entries(fields)) {
            const el = document.getElementById(id);
            if (el && val && val !== '--') el.value = val;
        }

        // Set interface selectors
        ['active-interface', 'sniffer-interface', 'traffic-interface'].forEach(id => {
            const sel = document.getElementById(id);
            if (sel) sel.value = ifaceName;
        });

        // Show network details in terminal
        terminal.log(`Interface: ${ifaceName}`, 'system');
        terminal.log(`  IP: ${info.ip}  CIDR: ${info.cidr}  Netmask: ${info.netmask}`, 'info');
        terminal.log(`  Gateway: ${info.gateway}  Broadcast: ${info.broadcast}`, 'info');
        terminal.log(`  Host Range: ${info.host_range}  (${info.num_hosts} hosts)`, 'info');
        terminal.log(`  MAC: ${info.mac}`, 'info');
        terminal.log(`  Scan target auto-filled: ${scanTarget}`, 'success');

        // Show code snippet for how to get this info programmatically
        terminal.logCode(`# Get network info for interface "${ifaceName}"
import netifaces, ipaddress

iface = "${ifaceName}"
addrs = netifaces.ifaddresses(iface)
ipv4 = addrs[netifaces.AF_INET][0]

ip = ipv4["addr"]           # ${info.ip}
netmask = ipv4["netmask"]   # ${info.netmask}

# Calculate CIDR and network range
network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
print(f"CIDR:      {network}")           # ${info.cidr}
print(f"Gateway:   {netifaces.gateways()['default'][netifaces.AF_INET][0]}")
print(f"Broadcast: {network.broadcast_address}")  # ${info.broadcast}
print(f"Hosts:     {network.num_addresses - 2}")   # ${info.num_hosts}
print(f"Range:     {list(network.hosts())[0]} - {list(network.hosts())[-1]}")
# ${info.host_range}`);

        addActivity(`Selected interface ${ifaceName} (${info.cidr})`);
    }

    async function quickScan() {
        nav('scanner');
        const iface = document.getElementById('active-interface').value;
        if (iface && interfaceData[iface]) {
            document.getElementById('scanner-target').value = interfaceData[iface].scan_target || interfaceData[iface].cidr || '192.168.1.0/24';
        }
        scanner.arpScan();
    }

    // =========================================
    // Utility Functions
    // =========================================
    function formatBytes(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function formatTimestamp(ts) {
        const d = new Date(typeof ts === 'number' && ts < 1e12 ? ts * 1000 : ts);
        return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }) +
            '.' + String(d.getMilliseconds()).padStart(3, '0');
    }

    function escapeHtml(str) {
        if (typeof str !== 'string') str = String(str);
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    function createTable(headers, rows) {
        let html = '<table><thead><tr>' + headers.map(h => `<th>${escapeHtml(h)}</th>`).join('') + '</tr></thead><tbody>';
        rows.forEach(row => {
            html += '<tr>' + row.map(cell => `<td>${escapeHtml(String(cell))}</td>`).join('') + '</tr>';
        });
        html += '</tbody></table>';
        return html;
    }

    function showLoading(panelId) {
        const overlay = document.getElementById('loading-overlay');
        overlay.classList.remove('hidden');
    }

    function hideLoading(panelId) {
        const overlay = document.getElementById('loading-overlay');
        overlay.classList.add('hidden');
    }

    function showProgress(panelId) {
        const container = document.getElementById(`${panelId}-progress`);
        if (container) {
            container.classList.remove('hidden');
            const fill = container.querySelector('.progress-fill');
            fill.style.width = '0%';
            // Animate to ~90%
            let pct = 0;
            const timer = setInterval(() => {
                pct += Math.random() * 15;
                if (pct > 90) { clearInterval(timer); pct = 90; }
                fill.style.width = pct + '%';
            }, 300);
            container._timer = timer;
        }
    }

    function hideProgress(panelId) {
        const container = document.getElementById(`${panelId}-progress`);
        if (container) {
            if (container._timer) clearInterval(container._timer);
            const fill = container.querySelector('.progress-fill');
            fill.style.width = '100%';
            const text = container.querySelector('.progress-text');
            text.textContent = 'Complete!';
            setTimeout(() => container.classList.add('hidden'), 1500);
        }
    }

    function updateStat(id, value) {
        const el = document.getElementById(`stat-${id}`);
        if (el) el.textContent = typeof value === 'number' ? value.toLocaleString() : value;
    }

    const activityLog = [];
    function addActivity(message) {
        const ts = new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' });
        activityLog.unshift({ time: ts, msg: message });
        if (activityLog.length > 50) activityLog.pop();
        renderActivity();
    }

    function renderActivity() {
        const container = document.getElementById('recent-activity');
        if (!container) return;
        if (activityLog.length === 0) {
            container.innerHTML = '<div class="activity-empty">No recent activity</div>';
            return;
        }
        container.innerHTML = activityLog.slice(0, 10).map(a =>
            `<div class="activity-item"><span class="activity-time">${escapeHtml(a.time)}</span><span class="activity-msg">${escapeHtml(a.msg)}</span></div>`
        ).join('');
    }

    function closeModal() {
        document.getElementById('modal-overlay').classList.add('hidden');
    }

    function openModal(title, bodyHtml) {
        document.getElementById('modal-title').textContent = title;
        document.getElementById('modal-body').innerHTML = bodyHtml;
        document.getElementById('modal-overlay').classList.remove('hidden');
    }

    // =========================================
    // Event Listeners & Init
    // =========================================
    function setupEventListeners() {
        // Toggle buttons
        document.getElementById('toggle-learn').addEventListener('click', () => learn.toggle());
        document.getElementById('toggle-terminal').addEventListener('click', () => terminal.toggle());

        // Terminal header click to toggle
        document.querySelector('.terminal-header').addEventListener('click', (e) => {
            if (e.target.closest('.terminal-actions')) return;
            terminal.toggle();
        });

        // Modal overlay click to close
        document.getElementById('modal-overlay').addEventListener('click', (e) => {
            if (e.target === document.getElementById('modal-overlay')) closeModal();
        });

        // Escape key closes modal
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') closeModal();
        });

        // Interface selector auto-fill
        const activeIface = document.getElementById('active-interface');
        if (activeIface) {
            activeIface.addEventListener('change', () => {
                if (activeIface.value) useInterface(activeIface.value);
            });
        }

        // Crafter initial field state
        crafter.updateFields();
    }

    function init() {
        setupNavigation();
        setupEventListeners();
        terminal.log('NetSentinel v1.0 initialized', 'system');
        terminal.log('Connecting to backend...', 'info');
        wsConnect();
        loadDashboard();
        addActivity('System started');
    }

    // Run on DOM ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    // =========================================
    // Public API
    // =========================================
    return {
        nav,
        quickScan,
        useInterface,
        closeModal,
        openModal,
        scanner,
        sniffer,
        arp,
        dns,
        traffic,
        osint,
        vuln,
        crafter,
        wifi,
        password,
        learn,
        terminal,
        // Utilities
        formatBytes,
        formatTimestamp,
        createTable,
    };
})();
