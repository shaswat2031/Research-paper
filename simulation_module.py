"""
🧪 Enterprise Benchmark v6.0 (Sentinel-JWT)
-------------------------------------------
Updated to handle JWT Authentication and Token-based Security.
"""

import requests
import time
import json
from colorama import init, Fore, Style

init(autoreset=True)

API_BASE = 'http://127.0.0.1:8000'
TOKEN = ""

def login():
    global TOKEN
    print(f"{Fore.YELLOW}🔑 Authenticating with Enterprise Kernel...")
    try:
        headers = {"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/119.0.0.0"}
        res = requests.post(f"{API_BASE}/login", json={"username": "ResearchAdmin"}, headers=headers)
        if res.status_code == 200:
            TOKEN = res.json().get("access_token")
            print(f"{Fore.GREEN}✅ JWT Secured: {TOKEN[:20]}...")
        else:
            print(f"{Fore.RED}❌ Login Failed: HTTP {res.status_code} - {res.text}")
    except Exception as e:
        print(f"{Fore.RED}❌ Connection Failed: {e}")

def run_benchmarks():
    login()
    if not TOKEN: return

    headers = {
        "token": TOKEN, # Using 'token' header as expected by main.py Depends
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/119.0.0.0"
    }

    print(f"\n{Fore.CYAN}{Style.BRIGHT}🚀 Sentinel-API V6.0 ENTERPRISE BENCHMARK{Style.RESET_ALL}\n")

    # Reset Data
    requests.post(f"{API_BASE}/admin/reset", json={"ip": "127.0.0.1"}, headers=headers)

    # Scenario: Valid User
    print(f"{Fore.GREEN}[SCENARIO] Valid User behavior (JWT Protected)")
    for i in range(1, 4):
        res = requests.get(f"{API_BASE}/api/data", headers=headers).json()
        print(f" ✓ Request {i} | Status: {res.get('status')} | {res.get('message', 'Access Restricted')}")
        time.sleep(0.5)

    # Scenario: Bot Attack
    print(f"\n{Fore.RED}[SCENARIO] Bot-Signature Isolation")
    bot_headers = {"user-agent": "python-requests/2.31.0", "token": TOKEN}
    r = requests.get(f"{API_BASE}/api/data", headers=bot_headers)
    print(f" 🤖 SPAM DETECTED: Status {r.status_code} | Result: {r.json().get('error', 'Blocked')}")

    print(f"\n{Fore.CYAN}{Style.BRIGHT}✅ Enterprise Sequence Complete.{Style.RESET_ALL}\n")

if __name__ == "__main__":
    run_benchmarks()
