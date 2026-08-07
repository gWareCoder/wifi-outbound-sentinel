/**
 * NetExfil Sentinel - Frontend Client App Logic
 */

document.addEventListener('DOMContentLoaded', () => {
    // Global State
    let networkNodes = new vis.DataSet([]);
    let networkEdges = new vis.DataSet([]);
    let visNetwork = null;
    let bandwidthChart = null;
    let bandwidthHistory = [];
    let selectedPacket = null;
    let currentDevices = [];
    let currentPackets = [];

    // Initialize Components
    initTabNavigation();
    initVisTopology();
    initBandwidthChart();
    initSSEStream();
    fetchStatusAndData();
    initEventListeners();

    // Polling backup for stats refresh every 3 seconds
    setInterval(fetchStatusAndData, 3000);

    /* Tab Navigation */
    function initTabNavigation() {
        const navBtns = document.querySelectorAll('.nav-btn');
        navBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                const targetTab = btn.getAttribute('data-tab');
                navBtns.forEach(b => b.classList.remove('active'));
                document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
                
                btn.classList.add('active');
                const activeTabEl = document.getElementById(targetTab);
                if (activeTabEl) activeTabEl.classList.add('active');

                if (targetTab === 'tab-dashboard' && visNetwork) {
                    setTimeout(() => visNetwork.fit(), 100);
                }
            });
        });
    }

    /* Vis.js Topology Picture Graph */
    function initVisTopology() {
        const container = document.getElementById('networkTopologyGraph');
        if (!container) return;

        const data = { nodes: networkNodes, edges: networkEdges };
        const options = {
            nodes: {
                shape: 'dot',
                size: 18,
                font: { color: '#ffffff', size: 12, face: 'Inter' },
                borderWidth: 2,
                shadow: true
            },
            edges: {
                width: 1.5,
                color: { color: 'rgba(0, 242, 254, 0.4)', highlight: '#00f2fe' },
                arrows: { to: { enabled: true, scaleFactor: 0.5 } },
                smooth: { type: 'continuous' }
            },
            physics: {
                barnesHut: { gravitationalConstant: -3000, centralGravity: 0.3, springLength: 95 },
                stabilization: { iterations: 100 }
            },
            interaction: { hover: true, tooltipDelay: 100 }
        };

        visNetwork = new vis.Network(container, data, options);

        visNetwork.on('click', (params) => {
            if (params.nodes.length > 0) {
                const nodeId = params.nodes[0];
                if (nodeId.startsWith('dev-')) {
                    const ip = nodeId.replace('dev-', '');
                    openDeviceModal(ip);
                }
            }
        });

        document.getElementById('btnFitGraph')?.addEventListener('click', () => visNetwork.fit());
    }

    /* Bandwidth Chart.js */
    function initBandwidthChart() {
        const ctx = document.getElementById('bandwidthChart')?.getContext('2d');
        if (!ctx) return;

        const labels = Array(15).fill('');
        const dataPoints = Array(15).fill(0);

        bandwidthChart = new Chart(ctx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Outbound Throughput (KB/s)',
                    data: dataPoints,
                    borderColor: '#00f2fe',
                    backgroundColor: 'rgba(0, 242, 254, 0.1)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.4,
                    pointRadius: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: 'rgba(255, 255, 255, 0.05)' } },
                    y: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, beginAtZero: true }
                }
            }
        });
    }

    /* Real-Time SSE Packet Stream */
    function initSSEStream() {
        const evtSource = new EventSource('/api/stream');
        let lastByteCount = 0;

        evtSource.onmessage = (event) => {
            if (!event.data || event.data.startsWith(':')) return;
            try {
                const packet = JSON.parse(event.data);
                handleNewIncomingPacket(packet);
            } catch(e) {}
        };
    }

    function handleNewIncomingPacket(packet) {
        // Append to local packet buffer
        currentPackets.unshift(packet);
        if (currentPackets.length > 300) currentPackets.pop();

        // Update inspector table if visible
        renderPacketTable();

        // Trigger bandwidth pulse
        if (bandwidthChart) {
            const kb = (packet.length / 1024).toFixed(2);
            const data = bandwidthChart.data.datasets[0].data;
            data.shift();
            data.push(parseFloat(kb));
            bandwidthChart.update();
        }

        // Add dynamic edge flash in topology picture
        if (packet.is_outbound) {
            updateTopologyDynamicEdge(packet.src_ip, packet.dst_ip, packet.domain, packet.risk_level);
        }
    }

    /* Fetch Backend Status & Update UI */
    async function fetchStatusAndData() {
        try {
            const [statusRes, devRes, wanRes] = await Promise.all([
                fetch('/api/status').then(r => r.json()),
                fetch('/api/devices').then(r => r.json()),
                fetch('/api/packets?limit=100').then(r => r.json())
            ]);

            // Update Header Stats
            document.getElementById('statTotalDevices').textContent = statusRes.total_devices;
            document.getElementById('statOutboundDevices').textContent = statusRes.outbound_devices_count;
            document.getElementById('statOutboundVolume').textContent = formatBytes(statusRes.total_outbound_bytes);
            document.getElementById('statOutboundPackets').textContent = statusRes.total_outbound_packets;
            document.getElementById('statThreatAlerts').textContent = statusRes.high_risk_alerts_count;
            document.getElementById('navDeviceCount').textContent = statusRes.total_devices;
            document.getElementById('statusModeText').textContent = statusRes.mode === 'live' ? `LIVE INTERFACE: ${statusRes.interface}` : 'SIMULATED WI-FI NETWORK';

            currentDevices = devRes.devices || [];
            currentPackets = wanRes.packets || [];

            renderTopologyFromDevices(currentDevices);
            renderDeviceCards(currentDevices);
            renderWanTargetsTable(currentDevices);
            renderPacketTable();
            renderActiveAlerts(currentDevices);

        } catch (e) {
            console.error("Error fetching status:", e);
        }
    }

    /* Render Network Topology Picture */
    function renderTopologyFromDevices(devices) {
        const nodes = [];
        const edges = [];

        // 1. Gateway Node
        nodes.push({
            id: 'dev-192.168.1.1',
            label: 'Gateway\n192.168.1.1',
            color: { background: '#f9d423', border: '#e6c100' },
            size: 24,
            title: 'Local Wi-Fi Access Point / Gateway'
        });

        const wanDestMap = {};

        devices.forEach(d => {
            if (d.ip !== '192.168.1.1') {
                const nodeColor = d.threat_score >= 2 ? '#ff4b5c' : '#00f2fe';
                nodes.push({
                    id: `dev-${d.ip}`,
                    label: `${d.hostname}\n${d.ip}`,
                    color: { background: nodeColor, border: nodeColor },
                    title: `Device: ${d.hostname}\nVendor: ${d.vendor}\nOutbound Bytes: ${formatBytes(d.outbound_bytes_total)}`
                });

                // Edge to gateway
                edges.push({
                    from: `dev-${d.ip}`,
                    to: 'dev-192.168.1.1',
                    color: { color: 'rgba(255, 255, 255, 0.15)' }
                });
            }

            // External WAN Targets
            (d.destinations_list || []).forEach(dest => {
                if (!wanDestMap[dest.ip]) {
                    wanDestMap[dest.ip] = dest;
                    const wanColor = dest.country_code === 'RU' || dest.country_code === 'CN' ? '#ff4b5c' : '#7f53ac';
                    nodes.push({
                        id: `wan-${dest.ip}`,
                        label: `${dest.flag} ${dest.domain || dest.ip}\n(${dest.country})`,
                        color: { background: wanColor, border: wanColor },
                        shape: 'diamond',
                        size: 16,
                        title: `WAN Target: ${dest.ip}\nDomain: ${dest.domain}\nOrg: ${dest.org}`
                    });
                }

                edges.push({
                    from: 'dev-192.168.1.1',
                    to: `wan-${dest.ip}`,
                    color: { color: 'rgba(127, 83, 172, 0.4)' },
                    dashes: true
                });
            });
        });

        networkNodes.update(nodes);
        networkEdges.update(edges);
    }

    function updateTopologyDynamicEdge(srcIp, dstIp, domain, riskLevel) {
        const edgeId = `flash-${srcIp}-${dstIp}`;
        const edgeColor = riskLevel === 'HIGH' || riskLevel === 'CRITICAL' ? '#ff4b5c' : '#00f2fe';
        
        try {
            networkEdges.update({
                id: edgeId,
                from: `dev-${srcIp}`,
                to: `wan-${dstIp}`,
                color: { color: edgeColor, highlight: edgeColor },
                width: 3
            });
            setTimeout(() => {
                networkEdges.remove(edgeId);
            }, 1200);
        } catch(e) {}
    }

    /* Render Device Cards Grid */
    function renderDeviceCards(devices) {
        const container = document.getElementById('deviceCardsContainer');
        if (!container) return;

        const search = document.getElementById('searchDevicesInput')?.value.toLowerCase() || '';
        const riskFilter = document.getElementById('filterDeviceRisk')?.value || 'ALL';

        const filtered = devices.filter(d => {
            const matchesSearch = !search || 
                d.ip.toLowerCase().includes(search) || 
                d.hostname.toLowerCase().includes(search) || 
                d.vendor.toLowerCase().includes(search) ||
                d.mac.toLowerCase().includes(search);
            
            const matchesRisk = riskFilter === 'ALL' || d.threat_level === riskFilter;
            return matchesSearch && matchesRisk;
        });

        if (filtered.length === 0) {
            container.innerHTML = `<div class="empty-placeholder" style="grid-column: 1/-1;">No devices found matching filter criteria.</div>`;
            return;
        }

        container.innerHTML = filtered.map(d => `
            <div class="device-card ${d.threat_score >= 2 ? 'high-threat' : ''}">
                <div class="device-header">
                    <div class="device-title-area">
                        <div class="device-icon-box">
                            <i class="fa-solid ${d.icon}"></i>
                        </div>
                        <div>
                            <div class="device-name">${escapeHtml(d.hostname)}</div>
                            <div class="device-ip">${d.ip} <span class="text-muted">(${d.mac})</span></div>
                        </div>
                    </div>
                    <span class="badge badge-${d.threat_level.toLowerCase()}">${d.threat_level}</span>
                </div>

                <div class="device-metrics">
                    <div class="metric-item">
                        <span class="metric-label">Hardware Vendor</span>
                        <span class="metric-val">${escapeHtml(d.vendor)}</span>
                    </div>
                    <div class="metric-item">
                        <span class="metric-label">Device Type</span>
                        <span class="metric-val">${escapeHtml(d.category)}</span>
                    </div>
                    <div class="metric-item">
                        <span class="metric-label">Outbound Data</span>
                        <span class="metric-val text-cyan">${formatBytes(d.outbound_bytes_total)}</span>
                    </div>
                    <div class="metric-item">
                        <span class="metric-label">WAN Targets</span>
                        <span class="metric-val">${d.outbound_destinations_count} endpoints</span>
                    </div>
                </div>

                <div class="destinations-preview">
                    <span class="metric-label">Top Outbound Destinations:</span>
                    ${(d.destinations_list || []).slice(0, 2).map(dest => `
                        <div class="dest-preview-item">
                            <span>${dest.flag} ${escapeHtml(dest.domain || dest.ip)}</span>
                            <span class="text-muted">${formatBytes(dest.bytes)}</span>
                        </div>
                    `).join('') || '<div class="text-muted" style="font-size:11px;">No outbound WAN traffic logged yet</div>'}
                </div>

                <button class="btn btn-secondary btn-sm btn-inspect-dev" data-ip="${d.ip}" style="width: 100%;">
                    <i class="fa-solid fa-microscope"></i> Inspect Device & Packets
                </button>
            </div>
        `).join('');
    }

    /* Render WAN Targets Matrix Table */
    function renderWanTargetsTable(devices) {
        const tbody = document.getElementById('wanTargetsTbody');
        if (!tbody) return;

        const wanMap = {};
        devices.forEach(d => {
            (d.destinations_list || []).forEach(dest => {
                if (!wanMap[dest.ip]) {
                    wanMap[dest.ip] = {
                        ip: dest.ip,
                        country: dest.country,
                        flag: dest.flag,
                        code: dest.country_code,
                        org: dest.org,
                        domain: dest.domain,
                        devices_set: new Set(),
                        total_bytes: 0,
                        total_packets: 0,
                        protocols_set: new Set()
                    };
                }
                wanMap[dest.ip].devices_set.add(d.hostname);
                wanMap[dest.ip].total_bytes += dest.bytes;
                wanMap[dest.ip].total_packets += dest.packets;
                (dest.protocols || []).forEach(p => wanMap[dest.ip].protocols_set.add(p));
            });
        });

        const targets = Object.values(wanMap).sort((a, b) => b.total_bytes - a.total_bytes);

        if (targets.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" class="empty-placeholder">No WAN destinations detected yet.</td></tr>`;
            return;
        }

        tbody.innerHTML = targets.map(t => {
            const riskBadge = t.code === 'RU' || t.code === 'CN' ? 
                '<span class="badge badge-high">HIGH RISK JURISDICTION</span>' : 
                '<span class="badge badge-low">STANDARD WAN</span>';

            return `
                <tr>
                    <td class="font-mono"><strong>${t.ip}</strong></td>
                    <td>${t.flag} ${escapeHtml(t.country)}</td>
                    <td><strong>${escapeHtml(t.domain)}</strong> <br><small class="text-muted">${escapeHtml(t.org)}</small></td>
                    <td>${Array.from(t.devices_set).join(', ')}</td>
                    <td class="text-cyan"><strong>${formatBytes(t.total_bytes)}</strong></td>
                    <td>${t.total_packets} pkts</td>
                    <td>${Array.from(t.protocols_set).join(', ')}</td>
                    <td>${riskBadge}</td>
                </tr>
            `;
        }).join('');
    }

    /* Render Packet Table & Inspector */
    function renderPacketTable() {
        const tbody = document.getElementById('packetTbody');
        if (!tbody) return;

        const search = document.getElementById('packetSearch')?.value.toLowerCase() || '';
        const protoFilter = document.getElementById('packetProtoFilter')?.value || '';
        const riskFilter = document.getElementById('packetRiskFilter')?.value || '';

        const filtered = currentPackets.filter(p => {
            if (protoFilter && !p.protocol.includes(protoFilter)) return false;
            if (riskFilter && p.risk_level !== riskFilter) return false;
            if (search) {
                const match = p.summary.toLowerCase().includes(search) || 
                              p.src_ip.includes(search) || 
                              p.dst_ip.includes(search) ||
                              p.domain.toLowerCase().includes(search);
                if (!match) return false;
            }
            return true;
        });

        tbody.innerHTML = filtered.slice(0, 100).map(p => `
            <tr data-id="${p.id}" class="${selectedPacket && selectedPacket.id === p.id ? 'selected-row' : ''}">
                <td>#${p.packet_num}</td>
                <td class="text-muted">${p.timestamp_formatted}</td>
                <td class="font-mono">${p.src_ip}</td>
                <td class="font-mono">${p.dst_ip}</td>
                <td>${p.country_flag} ${p.country_code}</td>
                <td><span class="badge badge-pulse">${p.protocol}</span></td>
                <td>${p.length} B</td>
                <td><span class="badge badge-${p.risk_level.toLowerCase()}">${p.risk_level}</span></td>
            </tr>
        `).join('');

        // Attach click listeners to packet rows
        tbody.querySelectorAll('tr').forEach(tr => {
            tr.addEventListener('click', () => {
                const id = tr.getAttribute('data-id');
                const pkt = currentPackets.find(p => p.id === id);
                if (pkt) {
                    selectedPacket = pkt;
                    renderPacketTable(); // re-render selection highlight
                    renderPacketDetailView(pkt);
                }
            });
        });
    }

    /* Render Packet Detail & HexDump Inspector */
    function renderPacketDetailView(pkt) {
        const container = document.getElementById('packetDetailContent');
        if (!container) return;

        const layer = pkt.layer_breakdown;

        container.innerHTML = `
            <div style="margin-bottom: 16px;">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <h3 style="color:#fff; font-size:15px;">Packet ID: ${pkt.id} (#${pkt.packet_num})</h3>
                    <span class="badge badge-${pkt.risk_level.toLowerCase()}">${pkt.risk_level} RISK</span>
                </div>
                <div class="text-muted" style="margin-top:4px;">Captured at ${pkt.timestamp_formatted}</div>
            </div>

            ${pkt.anomalies && pkt.anomalies.length > 0 ? `
                <div class="alert-item" style="margin-bottom: 14px;">
                    <div class="alert-item-header"><i class="fa-solid fa-triangle-exclamation"></i> Security Anomalies Identified:</div>
                    <div class="alert-item-body">
                        ${pkt.anomalies.map(a => `<div>• ${escapeHtml(a)}</div>`).join('')}
                    </div>
                </div>
            ` : ''}

            <!-- Ethernet Layer -->
            <div class="layer-box">
                <div class="layer-title"><i class="fa-solid fa-ethernet"></i> Layer 2: Ethernet Frame</div>
                <div>Source MAC: <code>${layer.ethernet.src}</code> ➔ Dest MAC: <code>${layer.ethernet.dst}</code></div>
            </div>

            <!-- IP Layer -->
            <div class="layer-box">
                <div class="layer-title"><i class="fa-solid fa-network-wired"></i> Layer 3: Internet Protocol (IPv4)</div>
                <div>Source IP: <code>${pkt.src_ip}</code> ➔ Destination IP: <code>${pkt.dst_ip}</code></div>
                <div>WAN GeoIP: <strong>${pkt.country_flag} ${pkt.country}</strong> (${pkt.isp_org})</div>
            </div>

            <!-- Transport & Application Layer -->
            <div class="layer-box">
                <div class="layer-title"><i class="fa-solid fa-server"></i> Layer 4 & 7: ${pkt.protocol}</div>
                <div>Source Port: ${pkt.src_port} ➔ Destination Port: ${pkt.dst_port}</div>
                ${pkt.domain ? `<div>Target Domain / Host: <strong>${escapeHtml(pkt.domain)}</strong></div>` : ''}
                <div>Packet Payload Length: ${pkt.payload_len} bytes</div>
            </div>

            <!-- Text Payload Preview -->
            ${pkt.text_preview ? `
                <div style="margin-top: 14px; margin-bottom: 6px; font-weight: 600; color: #fff;">Decoded Text / HTTP Payload Snippet:</div>
                <div style="background: rgba(0,0,0,0.5); padding: 10px; border-radius: 6px; font-family: var(--font-mono); color: #00e676; margin-bottom: 14px; white-space: pre-wrap; font-size:11px;">
                    ${escapeHtml(pkt.text_preview)}
                </div>
            ` : ''}

            <!-- HexDump Box -->
            <div style="margin-top: 10px; font-weight: 600; color: #fff; margin-bottom: 6px;">Raw Frame HexDump & ASCII Preview:</div>
            <div class="hexdump-box" id="hexdumpView">${escapeHtml(pkt.hexdump)}</div>
        `;
    }

    /* Render Active Threat Alerts Panel */
    function renderActiveAlerts(devices) {
        const listEl = document.getElementById('activeAlertsList');
        if (!listEl) return;

        const alerts = [];
        devices.forEach(d => {
            (d.active_anomalies || []).forEach(anomaly => {
                alerts.push({
                    device: d.hostname,
                    ip: d.ip,
                    anomaly: anomaly,
                    level: d.threat_level
                });
            });
        });

        if (alerts.length === 0) {
            listEl.innerHTML = `<div class="empty-placeholder"><i class="fa-solid fa-shield-halved text-success"></i> Monitoring Wi-Fi network... No active outbound threat anomalies.</div>`;
            return;
        }

        listEl.innerHTML = alerts.map(a => `
            <div class="alert-item">
                <div class="alert-item-header">
                    <span><i class="fa-solid fa-circle-exclamation"></i> ${escapeHtml(a.device)} (${a.ip})</span>
                    <span class="badge badge-${a.level.toLowerCase()}">${a.level}</span>
                </div>
                <div class="alert-item-body">${escapeHtml(a.anomaly)}</div>
            </div>
        `).join('');
    }

    /* Device Inspector Modal */
    function openDeviceModal(ip) {
        const dev = currentDevices.find(d => d.ip === ip);
        if (!dev) return;

        const modal = document.getElementById('deviceModal');
        const title = document.getElementById('modalDeviceTitle');
        const body = document.getElementById('modalDeviceBody');

        title.innerHTML = `<i class="fa-solid ${dev.icon}"></i> ${escapeHtml(dev.hostname)} (${dev.ip})`;
        
        body.innerHTML = `
            <div class="device-metrics" style="margin-bottom: 20px;">
                <div class="metric-item"><span class="metric-label">Hardware Vendor:</span> <span class="metric-val">${escapeHtml(dev.vendor)}</span></div>
                <div class="metric-item"><span class="metric-label">MAC Address:</span> <span class="metric-val font-mono">${dev.mac}</span></div>
                <div class="metric-item"><span class="metric-label">Total Outbound Volume:</span> <span class="metric-val text-cyan">${formatBytes(dev.outbound_bytes_total)}</span></div>
                <div class="metric-item"><span class="metric-label">Risk Evaluation:</span> <span class="badge badge-${dev.threat_level.toLowerCase()}">${dev.threat_level}</span></div>
            </div>

            <h4 style="color:#fff; margin-bottom: 10px;">External WAN Destinations Contacted:</h4>
            <div class="table-responsive" style="margin-bottom: 20px;">
                <table class="data-table">
                    <thead>
                        <tr><th>Target WAN IP</th><th>Country</th><th>Domain</th><th>Bytes Sent</th><th>Packets</th></tr>
                    </thead>
                    <tbody>
                        ${(dev.destinations_list || []).map(dest => `
                            <tr>
                                <td class="font-mono">${dest.ip}</td>
                                <td>${dest.flag} ${escapeHtml(dest.country)}</td>
                                <td>${escapeHtml(dest.domain || dest.org)}</td>
                                <td class="text-cyan">${formatBytes(dest.bytes)}</td>
                                <td>${dest.packets}</td>
                            </tr>
                        `).join('') || '<tr><td colspan="5">No WAN connections logged</td></tr>'}
                    </tbody>
                </table>
            </div>

            <h4 style="color:#fff; margin-bottom: 10px;">Recent Packet Transmissions (${(dev.sample_packets || []).length}):</h4>
            <div class="table-responsive" style="max-height: 220px; overflow-y: auto; margin-bottom: 14px;">
                <table class="data-table">
                    <thead>
                        <tr><th>Time</th><th>Destination</th><th>Protocol</th><th>Summary</th></tr>
                    </thead>
                    <tbody>
                        ${(dev.sample_packets || []).map(p => `
                            <tr class="packet-row" data-pkt-id="${p.id}" style="cursor:pointer;" title="Click to view full packet content & HexDump">
                                <td>${p.timestamp_formatted}</td>
                                <td class="font-mono">${p.dst_ip}</td>
                                <td><span class="badge badge-pulse">${p.protocol}</span></td>
                                <td>${escapeHtml(p.summary)}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>

            <button class="btn btn-primary btn-sm btn-filter-packets-dev" data-ip="${dev.ip}" style="width: 100%;">
                <i class="fa-solid fa-list-check"></i> Filter All Packets for ${dev.ip} in Packet Inspector
            </button>
        `;

        modal.classList.add('active');
    }

    /* Modal Packet Inspector Viewer */
    function showPacketModal(pkt) {
        if (!pkt) return;
        const modal = document.getElementById('packetModal');
        const title = document.getElementById('modalPacketTitle');
        const body = document.getElementById('modalPacketBody');

        if (!modal || !title || !body) return;

        title.innerHTML = `<i class="fa-solid fa-cube"></i> Packet #${pkt.packet_num} (${pkt.id}) Content Inspector`;
        
        body.innerHTML = `
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom: 16px;">
                <div>
                    <h3 style="color:#fff; font-size:16px;">${escapeHtml(pkt.summary)}</h3>
                    <div class="text-muted" style="margin-top:4px;">Captured at ${pkt.timestamp_formatted} | Total Frame Size: ${pkt.length} bytes</div>
                </div>
                <span class="badge badge-${pkt.risk_level.toLowerCase()}" style="font-size:12px; padding:6px 12px;">${pkt.risk_level} RISK</span>
            </div>

            ${pkt.anomalies && pkt.anomalies.length > 0 ? `
                <div class="alert-item" style="margin-bottom: 16px;">
                    <div class="alert-item-header"><i class="fa-solid fa-triangle-exclamation"></i> Security Anomalies Identified:</div>
                    <div class="alert-item-body">
                        ${pkt.anomalies.map(a => `<div>• ${escapeHtml(a)}</div>`).join('')}
                    </div>
                </div>
            ` : ''}

            <div class="device-metrics" style="margin-bottom: 16px;">
                <div class="metric-item"><span class="metric-label">Source Host / MAC:</span> <span class="metric-val font-mono">${pkt.src_ip} (${pkt.src_mac})</span></div>
                <div class="metric-item"><span class="metric-label">Destination Host / WAN:</span> <span class="metric-val font-mono">${pkt.dst_ip} (${pkt.dst_mac})</span></div>
                <div class="metric-item"><span class="metric-label">GeoIP Location:</span> <span class="metric-val">${pkt.country_flag} ${pkt.country} (${pkt.isp_org})</span></div>
                <div class="metric-item"><span class="metric-label">Domain / Service:</span> <span class="metric-val text-cyan">${escapeHtml(pkt.domain || 'N/A')} [Port :${pkt.dst_port}]</span></div>
            </div>

            <!-- Layer Breakdown -->
            <div class="layer-box" style="margin-bottom: 14px;">
                <div class="layer-title"><i class="fa-solid fa-layer-group"></i> Protocol Layer Headers</div>
                <div><strong>Ethernet L2:</strong> <code>${pkt.layer_breakdown.ethernet.src}</code> ➔ <code>${pkt.layer_breakdown.ethernet.dst}</code></div>
                <div><strong>IPv4 L3:</strong> <code>${pkt.src_ip}</code> ➔ <code>${pkt.dst_ip}</code> (TTL 64)</div>
                <div><strong>Transport L4:</strong> <code>:${pkt.src_port}</code> ➔ <code>:${pkt.dst_port}</code> [${pkt.protocol}]</div>
            </div>

            <!-- Decoded Text Content -->
            ${pkt.text_preview ? `
                <div style="margin-top: 14px; margin-bottom: 6px; font-weight: 600; color: #fff;">Decoded Text / String Content Snippet:</div>
                <div style="background: rgba(0,230,118,0.06); border: 1px solid rgba(0,230,118,0.2); padding: 12px; border-radius: 8px; font-family: var(--font-mono); color: #00e676; margin-bottom: 16px; white-space: pre-wrap; font-size:12px; max-height: 180px; overflow-y: auto;">${escapeHtml(pkt.text_preview)}</div>
            ` : ''}

            <!-- HexDump Content -->
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom: 6px;">
                <div style="font-weight: 600; color: #fff;">Raw 16-Byte HexDump & ASCII Matrix:</div>
                <button class="btn btn-secondary btn-sm" id="btnCopyHexModal"><i class="fa-regular fa-copy"></i> Copy Hex</button>
            </div>
            <div class="hexdump-box" id="modalHexdumpView" style="max-height:220px; overflow-y:auto;">${escapeHtml(pkt.hexdump)}</div>
        `;

        modal.classList.add('active');

        document.getElementById('btnCopyHexModal')?.addEventListener('click', () => {
            navigator.clipboard.writeText(pkt.hexdump);
            alert("HexDump content copied to clipboard!");
        });
    }

    /* Event Listeners Initialization */
    function initEventListeners() {
        // Delegated click listener for dynamic inspect buttons, packet rows, and tab filter jumps
        document.addEventListener('click', async (e) => {
            // Packet Row Click Handler
            const packetRow = e.target.closest('.packet-row');
            if (packetRow) {
                const pktId = packetRow.getAttribute('data-pkt-id');
                if (pktId) {
                    let pkt = currentPackets.find(p => p.id === pktId);
                    if (!pkt) {
                        try {
                            const res = await fetch(`/api/packets/${pktId}`).then(r => r.json());
                            if (res.success) pkt = res.packet;
                        } catch(err) {}
                    }
                    if (pkt) {
                        selectedPacket = pkt;
                        renderPacketDetailView(pkt);
                        showPacketModal(pkt);
                    }
                }
                return;
            }

            const inspectBtn = e.target.closest('.btn-inspect-dev');
            if (inspectBtn) {
                const ip = inspectBtn.getAttribute('data-ip');
                if (ip) openDeviceModal(ip);
                return;
            }

            const filterBtn = e.target.closest('.btn-filter-packets-dev');
            if (filterBtn) {
                const ip = filterBtn.getAttribute('data-ip');
                if (ip) {
                    document.getElementById('deviceModal')?.classList.remove('active');
                    const packetTabBtn = document.querySelector('[data-tab="tab-packets"]');
                    if (packetTabBtn) packetTabBtn.click();
                    const searchInput = document.getElementById('packetSearch');
                    if (searchInput) {
                        searchInput.value = ip;
                        renderPacketTable();
                    }
                }
            }
        });

        // Close packet content modal button
        document.getElementById('btnClosePacketModal')?.addEventListener('click', () => {
            document.getElementById('packetModal')?.classList.remove('active');
        });

        // Modal close button
        document.getElementById('btnCloseModal')?.addEventListener('click', () => {
            document.getElementById('deviceModal')?.classList.remove('active');
        });

        // Scan refresh button
        document.getElementById('btnScanNow')?.addEventListener('click', async () => {
            const res = await fetch('/api/scan', { method: 'POST' }).then(r => r.json());
            fetchStatusAndData();
        });

        // Export report button
        document.getElementById('btnExportData')?.addEventListener('click', () => {
            window.open('/api/export?format=json', '_blank');
        });

        // Filter event triggers
        document.getElementById('searchDevicesInput')?.addEventListener('input', () => renderDeviceCards(currentDevices));
        document.getElementById('filterDeviceRisk')?.addEventListener('change', () => renderDeviceCards(currentDevices));
        document.getElementById('packetSearch')?.addEventListener('input', () => renderPacketTable());
        document.getElementById('packetProtoFilter')?.addEventListener('change', () => renderPacketTable());
        document.getElementById('packetRiskFilter')?.addEventListener('change', () => renderPacketTable());

        // Copy Hex button
        document.getElementById('btnCopyHex')?.addEventListener('click', () => {
            const hexText = document.getElementById('hexdumpView')?.innerText;
            if (hexText) {
                navigator.clipboard.writeText(hexText);
                alert("Raw HexDump copied to clipboard!");
            }
        });

        // Config Form Submit
        document.getElementById('configForm')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const configData = {
                interface: document.getElementById('cfgInterface').value,
                subnet_cidr: document.getElementById('cfgSubnetCidr').value,
                high_volume_threshold_bytes: parseInt(document.getElementById('cfgHighVolume').value),
                alert_unencrypted: document.getElementById('cfgUnencrypted').checked,
                mode: document.getElementById('cfgInterface').value === 'simulation' ? 'simulation' : 'live'
            };

            const res = await fetch('/api/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(configData)
            }).then(r => r.json());

            if (res.success) {
                alert("Configuration updated successfully!");
                fetchStatusAndData();
            }
        });

        // Log File Drag & Drop Importer
        const dropzone = document.getElementById('logDropzone');
        const fileInput = document.getElementById('logFileInput');

        if (dropzone && fileInput) {
            dropzone.addEventListener('dragover', (e) => {
                e.preventDefault();
                dropzone.style.borderColor = '#00f2fe';
            });
            dropzone.addEventListener('dragleave', () => {
                dropzone.style.borderColor = 'rgba(0, 242, 254, 0.3)';
            });
            dropzone.addEventListener('drop', (e) => {
                e.preventDefault();
                dropzone.style.borderColor = 'rgba(0, 242, 254, 0.3)';
                if (e.dataTransfer.files.length > 0) {
                    uploadLogFile(e.dataTransfer.files[0]);
                }
            });

            fileInput.addEventListener('change', () => {
                if (fileInput.files.length > 0) {
                    uploadLogFile(fileInput.files[0]);
                }
            });
        }
    }

    async function uploadLogFile(file) {
        const formData = new FormData();
        formData.append('file', file);

        const res = await fetch('/api/upload-log', {
            method: 'POST',
            body: formData
        }).then(r => r.json());

        if (res.success) {
            const resultsDiv = document.getElementById('importResults');
            const resultsText = document.getElementById('importResultsText');
            if (resultsDiv && resultsText) {
                resultsText.textContent = `Processed ${res.result.processed_lines} entries from ${res.result.filename}. Outbound traffic profiler updated!`;
                resultsDiv.style.display = 'block';
            }
            fetchStatusAndData();
        }
    }

    /* Helper Utilities */
    function formatBytes(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function escapeHtml(str) {
        if (!str) return '';
        return str.replace(/[&<>"']/g, function(m) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[m];
        });
    }
});
