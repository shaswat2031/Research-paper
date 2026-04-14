"""
🌍 Geo-Location Resolver (Sentinel-API Helpers)
-----------------------------------------------
Handles the conversion of raw IP addresses into City/Country locations.
Professional grade for research paper demonstrations.
"""

import requests
import functools

@functools.lru_cache(maxsize=100) # Fast cache to avoid hitting API repeatedly
def resolve_geo_location(ip):
    """
    Resolves IP to Location. 
    Production: Use local MaxMind (.mmdb) for 0.1ms latency.
    Research: Use ip-api.com for instant visual representation.
    """
    if ip == "127.0.0.1" or ip.startswith("192.168"):
        return "Internal Research Lab"
        
    try:
        # Using a reliable, free-tier Geo-IP service
        # (Replace with binary DB for commercial deployment)
        response = requests.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,city", timeout=1)
        data = response.json()
        
        if data.get("status") == "success":
            return f"{data.get('city')}, {data.get('country')}"
        return "Obfuscated / Unknown"
    except Exception:
        return "Resolution Timeout"
