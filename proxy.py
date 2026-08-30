# proxy.py
from fastapi import FastAPI, Request, HTTPException, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
import httpx, jwt, json, os, psutil
import socket, subprocess, platform, uuid
from datetime import datetime
from urllib.parse import urlparse
import asyncio

if not os.path.exists("tokens.json"):
    print("❌ Error: Run 'python setup.py' first!")
    exit()

app = FastAPI(title="AI-Powered Network Intrusion Detection System")
security = HTTPBearer()
SECRET_KEY = "my_super_secret_key"
templates = Jinja2Templates(directory="templates")

# Load configuration dynamically for local simulated internet
CONFIG_FILE = "config.json"
WEBSITES = {}
if os.path.exists(CONFIG_FILE):
    try:
        with open(CONFIG_FILE, "r") as f:
            WEBSITES = json.load(f).get("websites", {})
    except:
        pass

class URLRequest(BaseModel):
    url: str

def load_tokens():
    try:
        with open("tokens.json", "r") as f:
            return json.load(f)
    except:
        return {}

# ==================================================
# 🔍 ACTIVE ROUTE NETWORK SCANNER
# ==================================================
def get_active_network_info():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        active_ip = s.getsockname()[0]; s.close()
    except: active_ip = "127.0.0.1"

    active_interface = "Unknown Adapter"
    is_vpn = False

    try:
        for iface, addrs in psutil.net_if_addrs().items():
            if any(a.address == active_ip for a in addrs):
                active_interface = iface
                break
    except: pass

    iface_lower = active_interface.lower()
    vpn_keywords = ["vpn", "warp", "tun", "tap", "wg", "nord", "cisco", "psiphon", "openvpn", "wireguard"]
    
    if any(k in iface_lower for k in vpn_keywords) or "utun" in iface_lower:
        is_vpn = True

    wifi_ssid = None
    try:
        sys = platform.system()
        if sys == "Windows":
            out = subprocess.check_output(['netsh', 'wlan', 'show', 'interfaces'], stderr=subprocess.DEVNULL).decode(errors="ignore")
            for line in out.split('\n'):
                if "SSID" in line and "BSSID" not in line: wifi_ssid = line.split(':')[1].strip(); break
        elif sys == "Darwin":
            # Dynamic Interface Detection for macOS (Error 3 Fix)
            wifi_interface = "en0"
            try:
                ports = subprocess.check_output(['networksetup', '-listallhardwareports'], stderr=subprocess.DEVNULL).decode(errors="ignore")
                lines = ports.split('\n')
                for idx, line in enumerate(lines):
                    if "Wi-Fi" in line or "Wireless" in line:
                        if idx + 1 < len(lines) and "Device:" in lines[idx+1]:
                            wifi_interface = lines[idx+1].split("Device:")[1].strip()
                            break
            except:
                pass
            out = subprocess.check_output(['networksetup', '-getairportnetwork', wifi_interface], stderr=subprocess.DEVNULL).decode(errors="ignore")
            if "Current Wi-Fi" in out: wifi_ssid = out.split(': ')[1].strip()
        elif sys == "Linux":
            out = subprocess.check_output(['iwgetid', '-r'], stderr=subprocess.DEVNULL).decode(errors="ignore").strip()
            if out: wifi_ssid = out
    except: pass

    if not wifi_ssid or wifi_ssid == "": wifi_ssid = f"Adapter: {active_interface}"

    try:
        mac_num = hex(uuid.getnode()).replace('0x', '').upper()
        mac_address = ':'.join(mac_num[i: i + 2] for i in range(0, 11, 2))
    except: mac_address = "Hidden"

    return {"status": "vpn" if is_vpn else "standard", "wifi_name": wifi_ssid, "ip_address": active_ip, "mac_address": mac_address}

# ==================================================
# 🗄️ JSON FILE HELPER FUNCTIONS (Error 4 Fix)
# ==================================================
def _read_json(filepath):
    if not os.path.exists(filepath):
        return [] if "logs" in filepath else {}
    try:
        with open(filepath, "r") as f:
            return json.load(f)
    except:
        return [] if "logs" in filepath else {}

def _write_json(filepath, data):
    try:
        with open(filepath, "w") as f:
            json.dump(data, f, indent=4)
    except:
        pass

# ==================================================
# 🧠 AUTO-LEARNING DATABASE UPDATER
# ==================================================
async def update_site_database_async(domain, current_mode):
    db = await asyncio.to_thread(_read_json, "site_database.json")
    if isinstance(db, list):
        db = {}
    if domain not in db: db[domain] = {"working_modes": []}
    
    if current_mode not in db[domain]["working_modes"]:
        db[domain]["working_modes"].append(current_mode)
        await asyncio.to_thread(_write_json, "site_database.json", db)

async def log_traffic_async(username, url, mode, status, action, threat_level="None", signature="Normal Traffic"):
    log_entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "user": username,
        "url": url,
        "mode": mode,
        "action": action,
        "status_code": status,
        "threat_level": threat_level,
        "signature": signature
    }
    logs = await asyncio.to_thread(_read_json, "traffic_logs.json")
    if not isinstance(logs, list):
        logs = []
    logs.insert(0, log_entry) 
    await asyncio.to_thread(_write_json, "traffic_logs.json", logs[:50]) 

# ==================================================
# 🛡️ AI NIDS ANOMALY DETECTION ENGINE
# ==================================================
def analyze_traffic_with_ai(url: str, user: str, ip: str) -> dict:
    url_lower = url.lower()
    
    # 1. SQL Injection Detection
    sql_keywords = ["union select", "select * from", "' or 1=1", '" or 1=1', "or 'a'='a", "drop table", "insert into", "database()"]
    if any(k in url_lower for k in sql_keywords):
        return {
            "is_anomaly": True,
            "threat_level": "High",
            "signature": "SQL Injection (SQLi) Attempt"
        }
        
    # 2. XSS (Cross-Site Scripting) Detection
    xss_keywords = ["<script>", "javascript:", "onerror=", "onload=", "alert(", "src=", "document.cookie"]
    if any(k in url_lower for k in xss_keywords):
        return {
            "is_anomaly": True,
            "threat_level": "High",
            "signature": "Cross-Site Scripting (XSS) Pattern"
        }
        
    # 3. Path Traversal & Remote File Inclusion
    traversal_keywords = ["../", "..\\", "/etc/passwd", "/etc/shadow", "/boot.ini", "win.ini", "proc/self/environ"]
    if any(k in url_lower for k in traversal_keywords):
        return {
            "is_anomaly": True,
            "threat_level": "High",
            "signature": "Directory Traversal Attack"
        }
        
    # 4. Unauthorized Admin Interface Probing
    admin_probes = ["/admin", "/wp-admin", "/config.php", "/.env", "/setup.py", "/backup", "/private"]
    try:
        parsed = urlparse(url)
        path_lower = parsed.path.lower()
        if any(probe in path_lower for probe in admin_probes) and user != "admin":
            return {
                "is_anomaly": True,
                "threat_level": "Medium",
                "signature": "Unauthorized Endpoint Probing"
            }
    except:
        pass
        
    return {
        "is_anomaly": False,
        "threat_level": "None",
        "signature": "Normal Traffic"
    }

# --- API ENDPOINTS ---
@app.get("/api/network-scan")
async def network_scan(): 
    return get_active_network_info()

@app.get("/api/logs")
async def get_logs():
    return await asyncio.to_thread(_read_json, "traffic_logs.json")

@app.get("/api/sites")
async def get_sites():
    return await asyncio.to_thread(_read_json, "site_database.json")

@app.get("/", response_class=HTMLResponse)
async def captive_portal(request: Request):
    # Error 1 Fix (Templating signature)
    tokens_db = await asyncio.to_thread(load_tokens)
    return templates.TemplateResponse(request, "index.html", {"tokens": tokens_db})

async def verify_token(credentials: HTTPAuthorizationCredentials = Security(security)):
    try: 
        decoded = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=["HS256"])
        username = decoded.get("username")
        # Error 6 Fix (Identity database verification)
        tokens_db = await asyncio.to_thread(load_tokens)
        if username not in tokens_db:
            raise HTTPException(status_code=401, detail="User session is not registered.")
        return decoded
    except Exception as e: 
        if isinstance(e, HTTPException):
            raise e
        raise HTTPException(status_code=401, detail="Invalid session token.")

# ==================================================
# 🚀 NEW: BATCH AUTO-DISCOVER SITES
# ==================================================
@app.post("/proxy/auto-discover")
async def auto_discover(user: dict = Security(verify_token)):
    username = user.get("username")
    net_info = get_active_network_info()
    mode = "VPN/DNS" if net_info["status"] == "vpn" else "Standard"
    
    # Error 2 Fix: Read configurations from config.json to test local simulated servers
    test_sites = []
    if WEBSITES:
        for site_name, site_data in WEBSITES.items():
            test_sites.append((f"{site_name}.com", site_data["url"]))
    else:
        # Fallback to standard external sites
        test_sites = [
            ("google.com", "https://www.google.com"),
            ("youtube.com", "https://www.youtube.com"),
            ("netflix.com", "https://www.netflix.com"),
            ("github.com", "https://www.github.com"),
            ("reddit.com", "https://www.reddit.com"),
            ("wikipedia.org", "https://www.wikipedia.org")
        ]
        
    results = []

    async with httpx.AsyncClient(verify=False, timeout=3.0) as client:
        for site_name, url in test_sites:
            # AI Intrusion scan
            ai_result = analyze_traffic_with_ai(url, username, net_info["ip_address"])
            if ai_result["is_anomaly"]:
                await log_traffic_async(
                    username, url, mode, 403, 
                    f"INTRUSION BLOCKED ({ai_result['signature']})", 
                    ai_result["threat_level"], ai_result["signature"]
                )
                results.append(f"{site_name} -> Blocked (NIDS Threat)")
                continue

            try:
                resp = await client.get(url)
                if resp.status_code < 400:
                    await update_site_database_async(site_name, mode)
                    await log_traffic_async(username, url, mode, resp.status_code, "DISCOVERED (Allowed)")
                    results.append(f"{site_name} -> Allowed")
                else:
                    await log_traffic_async(username, url, mode, resp.status_code, "DISCOVERED (Blocked)")
                    results.append(f"{site_name} -> Blocked")
            except:
                await log_traffic_async(username, url, mode, 0, "DISCOVERED (Blocked by ISP)")
                results.append(f"{site_name} -> Blocked")
                
    return {"message": "Auto-scan complete!", "mode_tested": mode, "details": results}

# --- REAL INTERNET PROXY (Single URL) ---
@app.post("/proxy/visit")
async def visit_site(req: URLRequest, user: dict = Security(verify_token)):
    username = user.get("username")
    target_url = req.url.strip()
    
    # Error 5 Fix: Input validation
    if not target_url:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
        
    if not (target_url.startswith("http://") or target_url.startswith("https://")):
        if "." not in target_url:
            raise HTTPException(status_code=400, detail="Invalid host or domain name.")
        target_url = "https://" + target_url

    try:
        parsed_url = urlparse(target_url)
        if not parsed_url.netloc:
            raise ValueError()
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed URL structure.")

    domain = parsed_url.netloc.replace("www.", "")
    net_info = get_active_network_info()
    mode = "VPN/DNS" if net_info["status"] == "vpn" else "Standard"

    # AI NIDS Threat Analysis
    ai_result = analyze_traffic_with_ai(target_url, username, net_info["ip_address"])
    if ai_result["is_anomaly"]:
        await log_traffic_async(
            username=username,
            url=target_url,
            mode=mode,
            status=403,
            action=f"INTRUSION BLOCKED ({ai_result['signature']})",
            threat_level=ai_result["threat_level"],
            signature=ai_result["signature"]
        )
        raise HTTPException(
            status_code=403, 
            detail=f"Security Violation: Request blocked by NIDS. Signature: {ai_result['signature']} [Threat Level: {ai_result['threat_level']}]"
        )

    try:
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            response = await client.get(target_url)
            await update_site_database_async(domain, mode)
            await log_traffic_async(
                username=username,
                url=target_url,
                mode=mode,
                status=response.status_code,
                action="ALLOWED",
                threat_level="None",
                signature="Normal Traffic"
            )
            return {"message": f"Successfully reached {domain}", "status": response.status_code}
            
    except Exception as e:
        await log_traffic_async(
            username=username,
            url=target_url,
            mode=mode,
            status=0,
            action="FAILED (Connection Blocked)",
            threat_level="None",
            signature="Normal Traffic"
        )
        raise HTTPException(status_code=500, detail="Could not reach the website. Your network/ISP might be blocking it.")