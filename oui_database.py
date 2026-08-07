"""
OUI Database for MAC address hardware vendor lookup & device profiling
"""

OUI_DICT = {
    # Google / Nest
    "70:3a:cb": {"vendor": "Google Nest (WiFi Router / Point)", "type": "Network Infrastructure", "icon": "fa-wifi"},
    "34:3e:a4": {"vendor": "Google LLC (Nest Smart Device)", "type": "Smart Home Hub", "icon": "fa-braille"},
    "3c:5a:b4": {"vendor": "Google LLC (Nest Hub / Chromecast)", "type": "Smart Speaker / Display", "icon": "fa-tv"},
    "a4:77:33": {"vendor": "Google LLC (Pixel / Chromecast)", "type": "Mobile / Media Player", "icon": "fa-mobile-alt"},
    "18:b4:30": {"vendor": "Nest Labs", "type": "Smart Home Thermostat", "icon": "fa-temperature-high"},

    # Apple Inc.
    "64:16:66": {"vendor": "Apple, Inc.", "type": "MacBook / iPhone", "icon": "fa-laptop"},
    "f0:5c:77": {"vendor": "Apple, Inc.", "type": "iPhone / iPad", "icon": "fa-mobile-alt"},
    "e0:63:da": {"vendor": "Apple, Inc.", "type": "iPad / Apple TV", "icon": "fa-tv"},
    "f0:18:98": {"vendor": "Apple, Inc.", "type": "Apple Watch", "icon": "fa-clock"},
    "88:a2:9e": {"vendor": "Raspberry Pi / Broadcom", "type": "Linux Host / SBC", "icon": "fa-microchip"},

    # Smart Home / IoT / Manufacturers
    "10:63:c8": {"vendor": "Samsung Electronics", "type": "Smart TV / Phone", "icon": "fa-tv"},
    "9c:4f:5f": {"vendor": "TP-Link Corporation", "type": "Smart Plug / Switch", "icon": "fa-plug"},
    "50:2e:91": {"vendor": "Espressif Systems", "type": "ESP32 IoT Sensor", "icon": "fa-microchip"},
    "38:42:0b": {"vendor": "Tuya Smart", "type": "IoT Smart Appliance", "icon": "fa-plug"},
    "d8:a3:5c": {"vendor": "Sonos, Inc.", "type": "Smart Speaker", "icon": "fa-volume-up"},
    "c8:34:8e": {"vendor": "Wyze Labs", "type": "Smart Security Camera", "icon": "fa-video"},
    "90:48:6c": {"vendor": "LG Electronics", "type": "Smart TV / Appliance", "icon": "fa-tv"},
    "dc:54:d7": {"vendor": "Amazon Technologies", "type": "Echo / Fire TV", "icon": "fa-cube"},
    "5c:60:ba": {"vendor": "Sony Corporation", "type": "PlayStation / Smart TV", "icon": "fa-gamepad"},
    "2c:cf:67": {"vendor": "Xiaomi Communications", "type": "Smart Phone / IoT", "icon": "fa-mobile-alt"},
    "48:5f:2d": {"vendor": "Intel Corporation", "type": "Laptop / Workstation", "icon": "fa-laptop"},
    "10:ce:02": {"vendor": "Hewlett Packard", "type": "Printer / Host", "icon": "fa-print"},
    "94:9f:3e": {"vendor": "AzureWave Technology", "type": "Wi-Fi IoT Module", "icon": "fa-microchip"},

    # Standard
    "00:17:88": {"vendor": "Philips Hue", "type": "Smart Lighting", "icon": "fa-lightbulb"},
    "08:00:27": {"vendor": "Oracle VirtualBox", "type": "Virtual Machine", "icon": "fa-desktop"},
    "18:e8:29": {"vendor": "Tuya Smart", "type": "IoT Smart Plug", "icon": "fa-plug"},
    "24:a1:60": {"vendor": "Espressif Systems", "type": "ESP32 / Microcontroller", "icon": "fa-microchip"},
    "2c:aa:8e": {"vendor": "Wyze Labs", "type": "Smart Security Camera", "icon": "fa-video"},
    "9c:76:13": {"vendor": "Ring LLC (Amazon)", "type": "Video Doorbell", "icon": "fa-door-closed"},
    "b8:27:eb": {"vendor": "Raspberry Pi Foundation", "type": "Single Board Computer", "icon": "fa-microchip"},
    "dc:a6:32": {"vendor": "Raspberry Pi Foundation", "type": "Raspberry Pi 4", "icon": "fa-microchip"},
    "fc:fb:fb": {"vendor": "Sonos, Inc.", "type": "Smart Speaker System", "icon": "fa-volume-up"},
}

def lookup_vendor(mac_address: str) -> dict:
    if not mac_address or mac_address == "N/A":
        return {"vendor": "Unknown Vendor", "type": "Generic Device", "icon": "fa-laptop"}
    
    clean_mac = mac_address.lower().replace("-", ":")
    prefix = ":".join(clean_mac.split(":")[:3]) if len(clean_mac.split(":")) >= 3 else ""
    
    if prefix in OUI_DICT:
        return OUI_DICT[prefix]
    
    # Generic heuristics
    if clean_mac.startswith("02:") or clean_mac.startswith("06:") or clean_mac.startswith("0a:") or clean_mac.startswith("0e:"):
        return {"vendor": "Randomized MAC (Privacy)", "type": "Mobile Device / Laptop", "icon": "fa-user-shield"}
        
    return {"vendor": "Generic Network Device", "type": "Workstation / Host", "icon": "fa-laptop"}
