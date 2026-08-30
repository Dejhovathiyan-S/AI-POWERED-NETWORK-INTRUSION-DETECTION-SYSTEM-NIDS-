import json
import os
import socket
import subprocess
import platform
from datetime import datetime


DATABASE = "data/auto_learning.json"



# =========================================
# Detect WiFi Automatically
# =========================================

def detect_wifi():

    wifi = "Unknown_WIFI"

    try:

        system = platform.system()


        if system == "Windows":

            result = subprocess.check_output(
                [
                    "netsh",
                    "wlan",
                    "show",
                    "interfaces"
                ]
            ).decode()


            for line in result.split("\n"):

                if "SSID" in line and "BSSID" not in line:

                    wifi = line.split(":")[1].strip()
                    break



        elif system == "Linux":

            wifi = subprocess.check_output(
                [
                    "iwgetid",
                    "-r"
                ]
            ).decode().strip()



        elif system == "Darwin":

            result = subprocess.check_output(
                [
                    "networksetup",
                    "-getairportnetwork",
                    "en0"
                ]
            ).decode()


            wifi = result.split(":")[1].strip()



    except:

        pass


    return wifi




# =========================================
# Create Database Automatically
# =========================================

def load_database():

    folder="data"


    if not os.path.exists(folder):

        os.makedirs(folder)



    if not os.path.exists(DATABASE):

        with open(DATABASE,"w") as f:

            json.dump({},f,indent=4)



    with open(DATABASE,"r") as f:

        return json.load(f)




# =========================================
# Save Database
# =========================================

def save_database(data):

    with open(
        DATABASE,
        "w"
    ) as f:

        json.dump(
            data,
            f,
            indent=4
        )




# =========================================
# Learn Website
# =========================================

def learn_domain(domain,status):


    wifi = detect_wifi()


    db = load_database()



    if wifi not in db:


        db[wifi]={

            "created":
            str(datetime.now()),

            "allowed_domains":[],

            "blocked_domains":[]

        }



    if status=="allowed":

        if domain not in db[wifi]["allowed_domains"]:

            db[wifi]["allowed_domains"].append(domain)



    else:

        if domain not in db[wifi]["blocked_domains"]:

            db[wifi]["blocked_domains"].append(domain)



    save_database(db)



    return wifi




# =========================================
# Check Permission
# =========================================

def check_domain(domain):


    wifi = detect_wifi()


    db = load_database()



    if wifi not in db:

        return "UNKNOWN"



    if domain in db[wifi]["allowed_domains"]:

        return "ALLOW"



    if domain in db[wifi]["blocked_domains"]:

        return "BLOCK"



    return "UNKNOWN"