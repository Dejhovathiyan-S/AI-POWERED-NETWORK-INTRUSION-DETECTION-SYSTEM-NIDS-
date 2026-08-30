# dynamic_apps.py
import uvicorn
from fastapi import FastAPI
import multiprocessing
import json
import os

if not os.path.exists("config.json"):
    print("❌ Error: Run 'python setup.py' first!")
    exit()

with open("config.json", "r") as f: config = json.load(f)
websites = config["websites"]

def run_website_server(site_name, port_url):
    app = FastAPI()
    port = int(port_url.split(":")[-1])
    
    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE"])
    async def home():
        return {"message": f"Welcome to WWW.{site_name.upper()}.COM! (Traffic securely routed to Port {port})"}
    
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="critical")

if __name__ == "__main__":
    print(f"\n🌍 Booting up simulated internet...")
    processes = []
    for site_name, site_data in websites.items():
        port_url = site_data["url"]
        port = int(port_url.split(":")[-1])
        p = multiprocessing.Process(target=run_website_server, args=(site_name, port_url))
        p.start()
        processes.append(p)
        print(f"🟢 [ONLINE] Website '{site_name}.com' is hosted on Port {port}")
    
    print("\n✅ Internet simulation running. Press Ctrl+C to stop.")