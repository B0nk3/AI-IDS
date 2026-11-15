import ipaddress
import os
from datetime import datetime
import csv
import requests
from dotenv import load_dotenv

load_dotenv()
THREATFOX_API_KEY=os.getenv("THREATFOX_API_KEY")
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
feed_path = os.path.join(
    base_dir,
    "data",
    "threat_intelligence",
    "malicious_ips.txt"
)

def load_feed():
    if not os.path.exists(feed_path):
        return set()
    with open(feed_path, "r", encoding="UTF-8") as f:
        entries = set()

        for line in f:
            value = line.strip()

            if not value or value.startswith("#"):
                continue

            try:
                entries.add(str(ipaddress.ip_address(value)))
            except ValueError:
                continue
    return entries


def check_ip(ip):
    try:
        normalized_ip = str(ipaddress.ip_address(ip.strip()))
    except (ValueError, AttributeError):
        return{
            "ip": str(ip),
            "known_malicious": False,
            "status": "INVALID_IP"
        }
    result = search_threat_fox(ip)

    if "error" in result:
        return {
            "ip": normalized_ip,
            "status": "API_ERROR",
            "error": result["error"],
            "known_malicious": False
        }
    known_malicious = result["found"]
    status = "MATCH" if known_malicious else "NO_MATCH"
    threat_intelligence_log(normalized_ip, known_malicious)
    return {
        "ip": normalized_ip,
        "known_malicious": known_malicious,
        "status": "MATCH" if known_malicious else "NO_MATCH",
        "details": result.get("details")
    }

def threat_intelligence_log(ip, status):
    folder = os.path.join(os.path.dirname(os.path.dirname(__file__)),"logs")
    log_file = os.path.join(folder, "checked-ips.csv")

    if not os.path.exists(log_file):
        print("Threat intelligence file not found")
        with open(log_file, "w") as f:
            f.write("Date; IP; Malicious Status\n")

    Time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(log_file, "a") as f:
        f.write(f"{Time};{ip};{status}\n")



def load_threat_intelligence_history():
    folder = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "logs"
    )
    log_file = os.path.join(folder, "checked-ips.csv")

    if not os.path.exists(log_file):
        return []

    with open(log_file, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter=";")
        logs = [
            {
                key.strip(): value for key, value in row.items()
            }
            for row in reader
        ]

    logs.reverse()

    return logs[:50]


def search_threat_fox(ip):
    if not THREATFOX_API_KEY:
        return {
            "error": "ThreatFox API key is missing"
        }

    headers = {
        "Auth-Key": THREATFOX_API_KEY
    }
    payload = {
        "query": "search_ioc",
        "search_term": ip,
        "exact_math": True
    }

    try:
        response = requests.post(
            THREATFOX_URL,
            headers=headers,
            json=payload,
            timeout=15
        )
        response.raise_for_status()
        data = response.json()

        if data.get("query_status") == "ok":
            results = data.get("data", [])

            if results:
                return {
                    "fouund": True,
                    "details": results[0]
                }
        if data.get("query_status") == "no_result":
            return {
                "found": False
            }

        return {
            "error": data.get("query_status", "Unknown API response")
        }

    except requests.RequestException as error:
        return{
            "error": str(error)
        }