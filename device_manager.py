"""
Device Manager & Outbound Traffic Profiler Module
"""
import time
from oui_database import lookup_vendor
from geo_utils import get_ip_geo

class DeviceManager:
    def __init__(self):
        self.devices = {} # ip -> device dict
        self.gateway_ip = "192.168.86.1"

    def register_device(self, ip: str, mac: str = "N/A", hostname: str = "") -> dict:
        if ip not in self.devices:
            vendor_info = lookup_vendor(mac)
            
            # Default hostname heuristics if blank
            if not hostname:
                if vendor_info["vendor"] == "Apple, Inc.":
                    hostname = f"Apples-MacBook-Pro.local"
                elif "Samsung" in vendor_info["vendor"]:
                    hostname = f"Samsung-SmartTV-LivingRoom"
                elif "Ring" in vendor_info["vendor"]:
                    hostname = f"Ring-Doorbell-FrontDoor"
                elif "Tuya" in vendor_info["vendor"] or "Espressif" in vendor_info["vendor"]:
                    hostname = f"IoT-SmartPlug-{ip.split('.')[-1]}"
                elif "Google" in vendor_info["vendor"]:
                    hostname = f"Google-Nest-Hub"
                elif ip.endswith(".1"):
                    hostname = f"Wi-Fi-Gateway.home"
                else:
                    hostname = f"Device-{ip.split('.')[-1]}"

            self.devices[ip] = {
                "ip": ip,
                "mac": mac,
                "hostname": hostname,
                "vendor": vendor_info["vendor"],
                "category": vendor_info["type"],
                "icon": vendor_info["icon"],
                "first_seen": time.time(),
                "last_seen": time.time(),
                "packets_sent_total": 0,
                "bytes_sent_total": 0,
                "outbound_packets_count": 0,
                "outbound_bytes_total": 0,
                "threat_score": 0,
                "threat_level": "LOW",
                "active_anomalies": set(),
                "destinations": {}, # dst_ip -> {ip, country, flag, org, domain, bytes, packets, last_active}
                "sample_packets": [], # list of last 10 packet summary objects
                "protocols_used": set()
            }
        else:
            if mac != "N/A" and self.devices[ip]["mac"] == "N/A":
                self.devices[ip]["mac"] = mac
                vendor_info = lookup_vendor(mac)
                self.devices[ip]["vendor"] = vendor_info["vendor"]
                self.devices[ip]["category"] = vendor_info["type"]
                self.devices[ip]["icon"] = vendor_info["icon"]
            if hostname and (not self.devices[ip]["hostname"] or self.devices[ip]["hostname"].startswith("Device-")):
                self.devices[ip]["hostname"] = hostname

        return self.devices[ip]

    def process_packet_for_device(self, packet_record: dict):
        src_ip = packet_record["src_ip"]
        dst_ip = packet_record["dst_ip"]
        src_mac = packet_record["src_mac"]
        is_outbound = packet_record["is_outbound"]
        payload_len = packet_record["payload_len"]
        total_len = packet_record["length"]
        protocol = packet_record["protocol"]
        domain = packet_record["domain"]
        risk_score = packet_record["risk_score"]
        anomalies = packet_record["anomalies"]

        if not src_ip or src_ip == "0.0.0.0":
            return

        device = self.register_device(src_ip, mac=src_mac)
        device["last_seen"] = time.time()
        device["packets_sent_total"] += 1
        device["bytes_sent_total"] += total_len
        device["protocols_used"].add(protocol)

        # Record high risk threats
        if risk_score > device["threat_score"]:
            device["threat_score"] = risk_score
            if risk_score == 1:
                device["threat_level"] = "MEDIUM"
            elif risk_score == 2:
                device["threat_level"] = "HIGH"
            elif risk_score >= 3:
                device["threat_level"] = "CRITICAL"

        for anomaly in anomalies:
            device["active_anomalies"].add(anomaly)

        # Store sample packet (up to 15 per device)
        if len(device["sample_packets"]) >= 15:
            device["sample_packets"].pop(0)
        device["sample_packets"].append(packet_record)

        # Track Outbound Traffic Destinations
        if is_outbound:
            device["outbound_packets_count"] += 1
            device["outbound_bytes_total"] += total_len

            if dst_ip not in device["destinations"]:
                geo = get_ip_geo(dst_ip)
                device["destinations"][dst_ip] = {
                    "ip": dst_ip,
                    "country": geo["country"],
                    "country_code": geo["code"],
                    "flag": geo["flag"],
                    "org": geo["org"],
                    "domain": domain or geo["org"],
                    "bytes": 0,
                    "packets": 0,
                    "last_active": time.time(),
                    "protocols": set()
                }

            dst_entry = device["destinations"][dst_ip]
            dst_entry["bytes"] += total_len
            dst_entry["packets"] += 1
            dst_entry["last_active"] = time.time()
            dst_entry["protocols"].add(protocol)
            if domain and not dst_entry["domain"]:
                dst_entry["domain"] = domain

    def get_all_devices_list(self) -> list:
        result = []
        for ip, dev in self.devices.items():
            dev_copy = dict(dev)
            dev_copy["active_anomalies"] = list(dev["active_anomalies"])
            dev_copy["protocols_used"] = list(dev["protocols_used"])
            
            # Format destinations array & ensure no sets remain
            dest_list = []
            for d_ip, d_val in dev["destinations"].items():
                d_copy = {
                    "ip": d_val["ip"],
                    "country": d_val["country"],
                    "country_code": d_val["country_code"],
                    "flag": d_val["flag"],
                    "org": d_val["org"],
                    "domain": d_val["domain"],
                    "bytes": d_val["bytes"],
                    "packets": d_val["packets"],
                    "last_active": d_val["last_active"],
                    "protocols": list(d_val["protocols"])
                }
                dest_list.append(d_copy)
            
            # Sort destinations by byte volume descending
            dest_list.sort(key=lambda x: x["bytes"], reverse=True)
            dev_copy["destinations"] = {d["ip"]: d for d in dest_list}
            dev_copy["destinations_list"] = dest_list
            dev_copy["outbound_destinations_count"] = len(dest_list)
            
            # Strip internal sample packet binary data if any
            sample_clean = []
            for sp in dev["sample_packets"]:
                sp_clean = dict(sp)
                sample_clean.append(sp_clean)
            dev_copy["sample_packets"] = sample_clean

            result.append(dev_copy)

        # Sort devices by outbound bytes transferred descending
        result.sort(key=lambda x: (x["threat_score"], x["outbound_bytes_total"]), reverse=True)
        return result

    def get_device_details(self, ip: str) -> dict:
        if ip in self.devices:
            dev_list = self.get_all_devices_list()
            for d in dev_list:
                if d["ip"] == ip:
                    return d
        return None
