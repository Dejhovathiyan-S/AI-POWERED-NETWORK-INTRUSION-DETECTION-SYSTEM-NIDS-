# 🛡️ AI-Powered Network Intrusion Detection System (NIDS) & Auto-Learning Firewall

An advanced, adaptive Network Intrusion Detection System (NIDS) and captive proxy gateway. It monitors network profiles (Wi-Fi, VPNs, interfaces), intercepts web traffic, and executes signature-based AI inspection to detect and neutralize common web vulnerabilities in real-time. It features an automated internet sandbox simulation for secure testing.

---

## 📖 Problem Statement & Solution

### The Problem
* **Static Rulesets**: Traditional firewalls require manual configuration of IP rules or domain blocklists, which is slow and reactive.
* **Lack of Application Awareness**: Basic routers/gateways check port/IP traffic but fail to analyze the *payload* of incoming HTTP requests for cyber attacks (like SQL injections).
* **Changing Networks**: When users switch networks (Standard Wi-Fi, corporate VPNs, public hotspots), site accessibility changes dynamically. Manually maintaining list configurations for different networks is tedious.

### The Solution
* **AI-Powered NIDS Engine**: Real-time inspection of HTTP requests for signatures of injection and traversal attacks, blocking threats with `403 Forbidden` before they reach the target servers.
* **Context-Aware Sensed Firewall**: Automatically detects active network profiles (Wi-Fi SSID, VPN tunnels, MAC/IP info) and maps domain availability to specific adapters.
* **Simulated Internet Sandbox**: A multi-process FastAPI stack that mocks target web servers (Google, Netflix, YouTube, etc.) locally on separate ports, allowing secure testing of the proxy's routing and intrusion prevention.

---

## 🛠️ Tech Stack

* **Web Framework**: FastAPI (Python 3.12+)
* **Application Server**: Uvicorn
* **HTTP Client**: HTTPX (Asynchronous)
* **Authentication**: JSON Web Tokens (PyJWT) with HTTP Bearer Auth
* **Networking & Hardware Metrics**: `psutil`, `socket`, `uuid`
* **Concurrency**: `multiprocessing` (for background mock servers), `asyncio`
* **Frontend**: HTML5, Vanilla CSS, Jinja2 Templates

---

## 📐 Architecture Flow

```mermaid
graph TD
    Client[User Browser / Captive Portal] -->|HTTP Request| Gateway[FastAPI NIDS Gateway :8000]
    Gateway -->|Verify JWT Token| Auth[Token Database / tokens.json]
    Gateway -->|Run Scan| NIDS[AI Intrusion Scan Engine]
    NIDS -->|Signature Check| ScanRule{Anomaly Detected?}
    ScanRule -->|Yes| Block[Log Threat & Block 403 Forbidden]
    ScanRule -->|No| Adapter[Sensing Interface Standard/VPN/Wi-Fi]
    Adapter -->|Route Request| NetworkClient[HTTPx Async Client]
    NetworkClient -->|Simulated Internet| SimInternet[Simulated Servers :8001-8005]
    NetworkClient -->|Real Internet| PublicWeb[Public Websites]
    NetworkClient -->|Response Status| LogSystem[Log Traffic traffic_logs.json]
    NetworkClient -->|Auto-Learn| DBUpdate[Update site_database.json]
```

---

## 🔍 Threat Detection & Resolution

The NIDS engine actively inspects incoming target URLs and payloads. Here is what it finds and how it fixes/handles it:

| Threat Category | Example Signature / Payload Detected | Action Taken |
| :--- | :--- | :--- |
| **SQL Injection (SQLi)** | `union select`, `select * from`, `' or 1=1`, `database()` | Blocks request instantly with `403 Forbidden`; logs threat as `High`. |
| **Cross-Site Scripting (XSS)** | `<script>`, `onerror=`, `onload=`, `alert(`, `document.cookie` | Blocks request instantly with `403 Forbidden`; logs threat as `High`. |
| **Directory Traversal** | `../`, `..\`, `/etc/passwd`, `/etc/shadow`, `win.ini` | Blocks request instantly with `403 Forbidden`; logs threat as `High`. |
| **Unauthorized Probing** | Accessing `/admin`, `/wp-admin`, `/.env` (Non-Admin users) | Blocks request with `403 Forbidden`; logs threat as `Medium`. |
| **Network Profile Blocking**| Domain unreachable on Standard/VPN profile | Automatically routes request, logs status code `0`, and labels as `Blocked`. |

---

## 🚀 How to Run the Project

Follow these steps to run the NIDS setup on your system:

### 1. Install Dependencies
Make sure you are using Python 3.12+ (or activate your virtual environment) and install the required libraries:
```bash
# Activate your virtual environment (if using one)
source venv/bin/activate

# Install the packages
pip install -r requirements.txt
```

### 2. Run Setup Wizard
Generate the necessary configuration databases, logs, and user session tokens:
```bash
python setup.py
```
*Follow the terminal prompts to register users (e.g. `admin`, `student`). Type `done` when finished.*

### 3. Launch Simulated Internet Sandbox
Start the background servers mocking external web applications:
```bash
python dynamic_apps.py
```
*You should see output indicating that sites like Google, Netflix, and Wikipedia are online on ports 8001-8005.*

### 4. Start the NIDS Proxy Gateway
In a new terminal window (with the venv activated), run the gateway proxy:
```bash
uvicorn proxy:app --reload
```

### 5. Access the Web Dashboard
Open your web browser and navigate to:
**[http://127.0.0.1:8000](http://127.0.0.1:8000)**

Enter your registered user token from `tokens.json` to log in, test URL routing, view live intrusion logs, and watch the system learn your network interface status in real-time.
