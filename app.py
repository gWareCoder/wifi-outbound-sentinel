"""
Wi-Fi Outbound Data Sentinel - Main Flask Server
"""
import os
import time
import json
import queue
from flask import Flask, render_template, jsonify, request, Response, send_file
from oui_database import lookup_vendor
from geo_utils import get_ip_geo
from packet_processor import PacketProcessor
from device_manager import DeviceManager
from sniffer import NetworkSniffer

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB max upload

# Global System State
SYS_CONFIG = {
    "interface": "wlan0",
    "subnet_cidr": "192.168.86.0/24",
    "mode": "live", # Live interface & real Wi-Fi network scanning
    "high_volume_threshold_bytes": 1500,
    "alert_unencrypted": True,
    "alert_foreign_jurisdiction": True,
    "refresh_rate_ms": 2000
}

device_mgr = DeviceManager()
packet_proc = PacketProcessor()
sniffer = NetworkSniffer(device_mgr, packet_proc, SYS_CONFIG)

# Start background sniffer
sniffer.start()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status', methods=['GET'])
def get_status():
    devices = device_mgr.get_all_devices_list()
    total_devices = len(devices)
    outbound_devices = sum(1 for d in devices if d["outbound_destinations_count"] > 0)
    total_outbound_bytes = sum(d["outbound_bytes_total"] for d in devices)
    total_outbound_packets = sum(d["outbound_packets_count"] for d in devices)
    high_risk_alerts = sum(1 for d in devices if d["threat_score"] >= 2)

    return jsonify({
        "status": "active",
        "mode": SYS_CONFIG["mode"],
        "interface": SYS_CONFIG["interface"],
        "subnet_cidr": SYS_CONFIG["subnet_cidr"],
        "total_devices": total_devices,
        "outbound_devices_count": outbound_devices,
        "total_outbound_bytes": total_outbound_bytes,
        "total_outbound_packets": total_outbound_packets,
        "high_risk_alerts_count": high_risk_alerts,
        "captured_packets_count": len(sniffer.packet_history),
        "config": SYS_CONFIG
    })

@app.route('/api/devices', methods=['GET'])
def get_devices():
    devices = device_mgr.get_all_devices_list()
    return jsonify({"devices": devices})

@app.route('/api/devices/<ip>', methods=['GET'])
def get_device_detail(ip):
    dev = device_mgr.get_device_details(ip)
    if dev:
        return jsonify({"success": True, "device": dev})
    return jsonify({"success": False, "error": "Device not found"}), 404

@app.route('/api/packets', methods=['GET'])
def get_packets():
    limit = int(request.args.get('limit', 100))
    ip_filter = request.args.get('ip', '').strip()
    risk_filter = request.args.get('risk', '').strip().upper()
    proto_filter = request.args.get('protocol', '').strip().upper()
    search = request.args.get('search', '').strip().lower()

    packets = sniffer.packet_history[::-1] # Newest first

    filtered = []
    for p in packets:
        if ip_filter and ip_filter not in (p["src_ip"], p["dst_ip"]):
            continue
        if risk_filter and p["risk_level"] != risk_filter:
            continue
        if proto_filter and proto_filter not in p["protocol"].upper():
            continue
        if search:
            match = (search in p["summary"].lower() or 
                     search in p["domain"].lower() or 
                     search in p["country"].lower() or 
                     search in p["src_ip"] or 
                     search in p["dst_ip"])
            if not match:
                continue
        filtered.append(p)
        if len(filtered) >= limit:
            break

    return jsonify({"packets": filtered, "total_captured": len(sniffer.packet_history)})

@app.route('/api/packets/<pkt_id>', methods=['GET'])
def get_packet_by_id(pkt_id):
    for p in sniffer.packet_history:
        if p["id"] == pkt_id:
            return jsonify({"success": True, "packet": p})
    return jsonify({"success": False, "error": "Packet not found"}), 404

@app.route('/api/stream')
def stream_events():
    """Server-Sent Events (SSE) endpoint for real-time packet & alert updates"""
    def event_generator():
        q = queue.Queue(maxsize=100)
        
        def on_packet(record):
            try:
                q.put_nowait(record)
            except queue.Full:
                pass

        sniffer.add_listener(on_packet)
        try:
            while True:
                try:
                    record = q.get(timeout=10)
                    yield f"data: {json.dumps(record)}\n\n"
                except queue.Empty:
                    # Ping keepalive
                    yield f": keepalive\n\n"
        finally:
            sniffer.remove_listener(on_packet)

    return Response(event_generator(), mimetype="text/event-stream")

@app.route('/api/config', methods=['POST'])
def update_config():
    data = request.json or {}
    if "interface" in data:
        SYS_CONFIG["interface"] = data["interface"]
    if "subnet_cidr" in data:
        SYS_CONFIG["subnet_cidr"] = data["subnet_cidr"]
    if "mode" in data:
        new_mode = data["mode"]
        if new_mode != SYS_CONFIG["mode"]:
            SYS_CONFIG["mode"] = new_mode
            sniffer.stop()
            sniffer.start()
    if "high_volume_threshold_bytes" in data:
        SYS_CONFIG["high_volume_threshold_bytes"] = int(data["high_volume_threshold_bytes"])
    if "alert_unencrypted" in data:
        SYS_CONFIG["alert_unencrypted"] = bool(data["alert_unencrypted"])

    return jsonify({"success": True, "config": SYS_CONFIG})

@app.route('/api/scan', methods=['POST'])
def trigger_scan():
    """Trigger ARP scan and device refresh"""
    # Seed/Refresh network devices
    sniffer._seed_default_devices()
    devices = device_mgr.get_all_devices_list()
    return jsonify({"success": True, "message": "Network scan completed", "devices_found": len(devices)})

@app.route('/api/upload-log', methods=['POST'])
def upload_log():
    if 'file' not in request.files:
        return jsonify({"success": False, "error": "No file uploaded"}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({"success": False, "error": "No file selected"}), 400
        
    content = file.read().decode('utf-8', errors='ignore')
    result = sniffer.process_uploaded_log(content, file.filename)
    
    return jsonify({"success": True, "result": result})

@app.route('/api/export', methods=['GET'])
def export_report():
    fmt = request.args.get('format', 'json').lower()
    devices = device_mgr.get_all_devices_list()
    packets = sniffer.packet_history
    
    if fmt == 'csv':
        lines = ["Packet_ID,Timestamp,Src_IP,Src_MAC,Dst_IP,Dst_Country,Protocol,Domain,Length,Risk_Level,Summary"]
        for p in packets:
            lines.append(f'"{p["id"]}","{p["timestamp_formatted"]}","{p["src_ip"]}","{p["src_mac"]}","{p["dst_ip"]}","{p["country"]}","{p["protocol"]}","{p["domain"]}",{p["length"]},"{p["risk_level"]}","{p["summary"]}"')
        
        csv_data = "\n".join(lines)
        return Response(csv_data, mimetype="text/csv", headers={"Content-disposition": "attachment; filename=outbound_traffic_report.csv"})
        
    # JSON default
    report = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "network_config": SYS_CONFIG,
        "total_devices_analyzed": len(devices),
        "devices": devices,
        "packets_sample_count": len(packets),
        "packets": packets[:100] # top 100 sample packets
    }
    return jsonify(report)

if __name__ == '__main__':
    print("Starting Wi-Fi Outbound Data Sentinel on http://0.0.0.0:5000 ...")
    app.run(host='0.0.0.0', port=5000, debug=False)
