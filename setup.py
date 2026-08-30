import json
import jwt
import os

SECRET_KEY = "my_super_secret_key"

print("=" * 60)
print("🌐 AUTO-LEARNING FIREWALL SETUP WIZARD")
print("=" * 60)


# ============================================
# CREATE USERS
# ============================================

print("\n👤 CREATE NETWORK USERS")

tokens = {}

while True:
    username = input(
        "Enter username (admin/student/guest) or type 'done': "
    ).lower().strip()

    if username == "done":
        break

    if username:

        token = jwt.encode(
            {
                "username": username
            },
            SECRET_KEY,
            algorithm="HS256"
        )

        tokens[username] = token

        print(f"✅ User created: {username}")


# ============================================
# CREATE TOKEN DATABASE
# ============================================

with open("tokens.json", "w") as file:
    json.dump(tokens, file, indent=4)


# ============================================
# CREATE LOG DATABASE
# ============================================

with open("traffic_logs.json", "w") as file:
    json.dump([], file, indent=4)


# ============================================
# CREATE LEARNING DATABASE
# ============================================

with open("site_database.json", "w") as file:
    json.dump({}, file, indent=4)


# ============================================
# CREATE SIMULATED INTERNET CONFIG
# ============================================

websites = {

    "google": {
        "url": "http://127.0.0.1:8001"
    },

    "youtube": {
        "url": "http://127.0.0.1:8002"
    },

    "github": {
        "url": "http://127.0.0.1:8003"
    },

    "netflix": {
        "url": "http://127.0.0.1:8004"
    },

    "wikipedia": {
        "url": "http://127.0.0.1:8005"
    }

}


config = {
    "websites": websites
}


with open("config.json", "w") as file:
    json.dump(config, file, indent=4)



print("\n" + "=" * 60)
print("✅ SETUP COMPLETED SUCCESSFULLY")
print("=" * 60)

print(
"""
Created files:

✔ tokens.json
✔ traffic_logs.json
✔ site_database.json
✔ config.json


Next steps:

1. Install packages:

pip install -r requirements.txt


2. Start simulated internet:

python dynamic_apps.py


3. Start firewall gateway:

uvicorn proxy:app --reload


4. Open browser:

http://127.0.0.1:8000

"""
)