# 🛡️ NetExfil Sentinel - Wi-Fi Outbound Data & Device Analyzer

**NetExfil Sentinel** is a modern, real-time cybersecurity web application designed to profile devices connected to your local Wi-Fi network, inspect data being transmitted outside the network (WAN traffic), detect potential exfiltration/telemetry anomalies, and display formatted packet examples with colorized HexDump inspection.

![NetExfil Sentinel Dashboard](static/images/screenshot.png)

---

## ✨ Features

- 📡 **Wi-Fi Network & Device Profiler**: Scans local subnets (`192.168.x.x`) to discover connected devices, MAC addresses, hostnames, and hardware vendors (via OUI database matching for *Google Nest, Apple, Samsung, Sonos, Wyze, Tuya, LG, Sony, etc.*).
- 🌐 **Outbound WAN Traffic Analyzer**: Tracks outbound bytes, packets, destination IP addresses, GeoIP locations (Country, Flag, ISP/Org), and destination domain names.
- 🖼️ **Interactive Network Picture (Topology Graph)**: Built-in node graph (`Gateway` ➔ `Local Wi-Fi Devices` ➔ `External Internet Destinations`) with dynamic packet transmission pulse lines.
- 🔬 **Packet Inspector & Example Viewer**: Live packet stream with protocol filters (`TLS/HTTPS`, `HTTP`, `DNS`, `UDP`, `TCP`), risk rating filters, and split-screen packet detail viewer featuring:
  - Layer 2/3/4 header breakdowns
  - Real TLS Client Hello SNI domain extraction
  - Formatted 16-byte HexDump + ASCII payload inspector with one-click raw hex copy
  - Automated threat flags (e.g. *Unencrypted Sensitive Telemetry*, *Foreign Jurisdiction Destination*, *Large Payload Outbound Frame*)
- 📁 **Custom Log & PCAP Importer**: Drag-and-drop file analyzer supporting `syslog`, `dnsmasq.log`, Wireshark export files, Zeek logs, and CSV network dumps.
- ⚙️ **Configurable & Easy to Use**: Custom subnet CIDR selection, interface picker (`wlan0`, `eth0`, `any`), alert byte thresholds, and one-click JSON/CSV report exporting.

---

## 🚀 Quick Start & Installation

### Prerequisites
- Linux OS (Ubuntu, Debian, Raspberry Pi OS, Arch, Fedora)
- Python 3.9+
- Wi-Fi or Ethernet network interface (`wlan0`, `eth0`)

### 1. Clone the Repository
```bash
git clone https://github.com/gWareCoder/wifi-outbound-sentinel.git
cd wifi-outbound-sentinel
```

### 2. Create Virtual Environment & Install Dependencies
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Run the Application
For 100% real live packet sniffing on `wlan0`, run with `sudo` to grant raw socket permissions (`CAP_NET_RAW`):

```bash
sudo ./venv/bin/python app.py
```

Open your browser and navigate to:
👉 **[http://localhost:5000](http://localhost:5000)**

---

## 📊 REST API Endpoints

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/status` | `GET` | System metrics, mode, total devices, outbound byte volume, alert counts |
| `/api/devices` | `GET` | List of all discovered Wi-Fi devices, MACs, vendors, and WAN target profiles |
| `/api/devices/<ip>` | `GET` | Detailed profile for a specific local IP |
| `/api/packets` | `GET` | Filtered list of captured outbound packet records |
| `/api/packets/<id>` | `GET` | Detailed packet layer breakdown and HexDump |
| `/api/stream` | `GET` | Server-Sent Events (SSE) live real-time packet stream |
| `/api/config` | `POST` | Update active network interface, CIDR subnet, and anomaly thresholds |
| `/api/scan` | `POST` | Trigger immediate ARP & IP neighbor sweep of local subnet |
| `/api/upload-log` | `POST` | Upload log files or PCAPs for analysis |
| `/api/export` | `GET` | Download full report in `JSON` or `CSV` format |

---

## 🛠️ Project Structure

```
wifi-outbound-sentinel/
├── app.py                   # Flask server & REST API routes
├── sniffer.py               # Real raw socket packet sniffer & subnet ARP scanner
├── device_manager.py        # Wi-Fi device register & outbound profiler
├── packet_processor.py      # Packet decoder, TLS SNI extractor & HexDump generator
├── geo_utils.py             # GeoIP mapping & reverse DNS utilities
├── oui_database.py          # OUI hardware MAC vendor dictionary
├── requirements.txt         # Python package dependencies
├── templates/
│   └── index.html           # HTML5 Dashboard interface
└── static/
    ├── css/style.css        # Obsidian dark theme CSS stylesheet
    ├── js/app.js            # Vis.js graph topology & SSE stream logic
    └── images/screenshot.png# Dashboard preview screenshot
```

---

## ⚖️ License
MIT License - feel free to modify and distribute for network security & monitoring research.
