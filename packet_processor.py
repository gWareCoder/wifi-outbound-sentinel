"""
Packet Processor & Anomaly Inspector Module - 100% Real Live Packet Decoder
"""
import time
import json
import re
from geo_utils import is_private_ip, get_ip_geo, reverse_dns_lookup

class PacketProcessor:
    def __init__(self):
        self.packet_counter = 0

    def generate_hexdump(self, raw_bytes: bytes) -> str:
        """Formats raw bytes into standard 16-byte hex + ASCII view"""
        if not raw_bytes:
            return "0000   (No payload data attached to frame)"
        lines = []
        for i in range(0, len(raw_bytes), 16):
            chunk = raw_bytes[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            lines.append(f"{i:04x}   {hex_part:<48}  |{ascii_part}|")
        return "\n".join(lines)

    def extract_tls_sni(self, payload: bytes) -> str:
        """Extract Server Name Indication (SNI) extension from raw TLS Client Hello"""
        try:
            if len(payload) > 43 and payload[0] == 0x16 and payload[5] == 0x01: # Handshake, Client Hello
                session_id_len = payload[43]
                idx = 44 + session_id_len
                if len(payload) > idx + 2:
                    cipher_len = int.from_bytes(payload[idx:idx+2], 'big')
                    idx += 2 + cipher_len
                    if len(payload) > idx + 1:
                        comp_len = payload[idx]
                        idx += 1 + comp_len
                        if len(payload) > idx + 2:
                            ext_len = int.from_bytes(payload[idx:idx+2], 'big')
                            idx += 2
                            end = idx + ext_len
                            while idx + 4 < len(payload) and idx < end:
                                ext_type = int.from_bytes(payload[idx:idx+2], 'big')
                                ext_data_len = int.from_bytes(payload[idx+2:idx+4], 'big')
                                idx += 4
                                if ext_type == 0: # SNI Extension
                                    server_name_len = int.from_bytes(payload[idx+3:idx+5], 'big')
                                    sni = payload[idx+5:idx+5+server_name_len].decode('utf-8', errors='ignore')
                                    return sni
                                idx += ext_data_len
        except Exception:
            pass
        return ""

    def analyze_packet(self, packet_data: dict, config: dict) -> dict:
        """
        Processes a REAL raw packet dictionary into a rich structured packet record.
        """
        self.packet_counter += 1
        
        src_ip = packet_data.get("src_ip", "0.0.0.0")
        dst_ip = packet_data.get("dst_ip", "0.0.0.0")
        src_mac = packet_data.get("src_mac", "00:00:00:00:00:00")
        dst_mac = packet_data.get("dst_mac", "ff:ff:ff:ff:ff:ff")
        protocol = packet_data.get("protocol", "TCP")
        src_port = packet_data.get("src_port", 0)
        dst_port = packet_data.get("dst_port", 0)
        payload_bytes = packet_data.get("payload_bytes", b"")
        domain = packet_data.get("domain", "")
        summary = packet_data.get("summary", "")
        timestamp = packet_data.get("timestamp", time.time())

        # Determine if outbound from local network
        subnet_cidr = config.get("subnet_cidr", "192.168.86.0/24")
        subnet_prefix = subnet_cidr.rsplit('.', 1)[0] if '.' in subnet_cidr else "192.168.86"
        
        is_src_local = is_private_ip(src_ip) or src_ip.startswith(subnet_prefix)
        is_dst_local = is_private_ip(dst_ip) or dst_ip.startswith(subnet_prefix)
        is_outbound = is_src_local and not is_dst_local

        # Try extracting TLS SNI domain if empty
        if not domain and payload_bytes and (dst_port == 443 or src_port == 443):
            domain = self.extract_tls_sni(payload_bytes)

        # Reverse DNS resolution fallback for remote IP
        if not domain and not is_dst_local:
            domain = reverse_dns_lookup(dst_ip)

        # GeoIP info for destination
        geo_info = get_ip_geo(dst_ip)

        # Protocol display string
        protocol_display = protocol
        if dst_port == 53 or src_port == 53:
            protocol_display = "DNS"
        elif dst_port == 80 or src_port == 80:
            protocol_display = "HTTP"
        elif dst_port == 443 or src_port == 443:
            protocol_display = "TLS / HTTPS"
        elif dst_port in (1883, 8883):
            protocol_display = "MQTT (IoT)"
        elif dst_port == 123 or src_port == 123:
            protocol_display = "NTP"

        # Risk Analysis & Anomaly Detection on REAL data
        risk_score = 0
        anomalies = []

        if is_outbound:
            # Check 1: Unencrypted HTTP / MQTT Outbound Traffic
            if config.get("alert_unencrypted", True) and protocol_display in ("HTTP", "MQTT (IoT)"):
                try:
                    text_payload = payload_bytes.decode('utf-8', errors='ignore')
                    if any(kw in text_payload.lower() for kw in ["password", "token", "auth", "secret", "user", "key", "login", "cookie"]):
                        risk_score = max(risk_score, 2)
                        anomalies.append("Unencrypted Sensitive Payload Transmission (HTTP/MQTT)")
                    else:
                        risk_score = max(risk_score, 1)
                        anomalies.append("Unencrypted Cleartext HTTP Outbound Data")
                except Exception:
                    pass

            # Check 2: Foreign Jurisdiction / High Risk Country
            if geo_info.get("code") in ("RU", "CN", "NL"):
                risk_score = max(risk_score, 2 if geo_info.get("code") != "NL" else 1)
                anomalies.append(f"Outbound Traffic to Foreign Destination ({geo_info['country']} {geo_info['flag']})")

            # Check 3: Non-standard High Port Direct Outbound Connection
            if not domain and not geo_info.get("is_local") and dst_port not in (80, 443, 53, 123, 8080, 8443):
                risk_score = max(risk_score, 1)
                anomalies.append(f"Direct WAN IP Connection to non-standard port :{dst_port}")

            # Check 4: Large Outbound Packet Payload
            payload_len = len(payload_bytes)
            if payload_len > config.get("high_volume_threshold_bytes", 1500):
                risk_score = max(risk_score, 1)
                anomalies.append(f"Large Outbound Packet Frame ({payload_len} bytes)")

        risk_level = "LOW"
        if risk_score == 1:
            risk_level = "MEDIUM"
        elif risk_score == 2:
            risk_level = "HIGH"
        elif risk_score >= 3:
            risk_level = "CRITICAL"

        hexdump_str = self.generate_hexdump(payload_bytes)

        text_preview = ""
        if payload_bytes:
            try:
                decoded = payload_bytes.decode('utf-8', errors='ignore')
                text_preview = re.sub(r'[^\x20-\x7E\n\r\t]', '.', decoded)[:300]
            except Exception:
                text_preview = "(Binary Payload)"

        if not summary:
            summary = f"REAL: {src_ip}:{src_port} ➔ {dst_ip}:{dst_port} [{protocol_display}]"

        return {
            "id": f"pkt-{self.packet_counter:06d}",
            "packet_num": self.packet_counter,
            "timestamp": timestamp,
            "timestamp_formatted": time.strftime("%H:%M:%S", time.localtime(timestamp)),
            "src_ip": src_ip,
            "src_mac": src_mac,
            "dst_ip": dst_ip,
            "dst_mac": dst_mac,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol_display,
            "domain": domain or geo_info.get("org", ""),
            "country": geo_info["country"],
            "country_code": geo_info["code"],
            "country_flag": geo_info["flag"],
            "isp_org": geo_info["org"],
            "is_outbound": is_outbound,
            "length": len(payload_bytes) + 54,
            "payload_len": len(payload_bytes),
            "summary": summary,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "anomalies": anomalies,
            "hexdump": hexdump_str,
            "text_preview": text_preview,
            "layer_breakdown": {
                "ethernet": {"src": src_mac, "dst": dst_mac, "type": "IPv4 (0x0800)"},
                "ip": {"src": src_ip, "dst": dst_ip, "proto": protocol, "is_outbound": is_outbound},
                "transport": {"src_port": src_port, "dst_port": dst_port, "type": protocol},
                "application": {
                    "protocol": protocol_display,
                    "domain": domain,
                    "info": summary
                }
            }
        }
