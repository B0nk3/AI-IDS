import ipaddress
import os
import re
from urllib.parse import urlparse
from datetime import datetime
import csv
import requests
from dotenv import load_dotenv

load_dotenv()
THREATFOX_API_KEY = os.getenv("THREATFOX_API_KEY")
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
    with open(feed_path, "r", encoding="utf-8") as f:
        entries = set()
        for line in f:
            value = line.strip()
            if not value or value.startswith("#"):
                continue  
            entries.add(value.lower())     
    return entries


def check_ip(ioc_input):
    normalized_ioc, ioc_type, = classify_ioc(ioc_input)

    if not normalized_ioc:
        return {
            "ip": str(ioc_input),
            "known_malicious": False,
            "status": "INVALID_IOC",
            "error": "Invalid IP, URL, domain or file hash"
        }

    # Local feed check
    local_feed = load_feed()
    if normalized_ioc.lower in local_feed:
        threat_intelligence_log(normalized_ioc, ioc_type, True)
        return {
            "ip": normalized_ioc,
            "ioc_type": ioc_type,
            "known_malicious": True,
            "status": "MATCH",
            "details": {
                "malware_printable": "Local Threat Feed",
                "threat_type_desc": "Listed in local threat feed",
                "confidence_level": 100
            }
        }

    # ThreatFox API check
    result = search_threat_fox(normalized_ioc, ioc_type)

    if "error" in result:
        return {
            "ip": normalized_ioc,
            "ioc_type": ioc_type,
            "status": "API_ERROR",
            "error": result["error"],
            "known_malicious": False
        }

    known_malicious = result["found"]
    status = "MATCH" if known_malicious else "NO_MATHC"
    threat_intelligence_log(normalized_ioc, ioc_type, known_malicious)

    return {
        "ip": normalized_ioc,
        "ioc_type": ioc_type,
        "known_malicious": known_malicious,
        "status": status,
        "details": result.get("details")
    }


def threat_intelligence_log(ip, ioc_type, status):
    folder = os.path.join(base_dir, "logs")
    os.makedirs(folder, exist_ok=True)
    log_file = os.path.join(folder, "checked-ips.csv")

    if not os.path.exists(log_file):
        with open(log_file, "w", encoding="utf-8") as f:
            f.write("Date;IP;Type;Malicious Status\n")

    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open(log_file, "a", encoding="utf-8") as f:
        f.write(f"{current_time};{ip};{ioc_type};{status}\n")


def load_threat_intelligence_history():
    folder = os.path.join(base_dir, "logs")
    log_file = os.path.join(folder, "checked-ips.csv")

    if not os.path.exists(log_file):
        return []

    with open(log_file, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter=";")
        logs = [
            {key.strip(): value for key, value in row.items()}
            for row in reader
        ]

    logs.reverse()
    return logs[:50]


def search_threat_fox(ip, ioc_type):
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
        "exact_match": ioc_type not in ("ip", "domain")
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
                    "found": True,
                    "details": results[0]
                }
            return {"found": False}

        if data.get("query_status") == "no_result":
            return {
                "found": False
            }

        return {
            "error": data.get("query_status", "Unknown API response")
        }

    except requests.RequestException as error:
        return {
            "error": str(error)
        }


#Identifies automatically the indicator type: ip, ip:port, url, domain, hash
def classify_ioc(raw_value):
    value = raw_value.strip()

    if not value:
        return None, None
    # URL
    if value.lower().startswith(("http://", "https://")):
        parsed = urlparse(value)
        if parsed.netloc:
            return value, "url"
        return None, None

    # HASH
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", value):
        return value.lower()

    # Simple IP
    try:
        normalized_ip = str(ipaddress.ip_address(value))
        return normalized_ip, "ip"
    except ValueError:
        pass

    # IP:Port
    if ":" in value and not value.startswith("["):
        host, port = value.rsplit(":", 1)
        if port.isdigit() and 1 <= int(port) <= 65535:
            try:
                normalized_ip = str(ipaddress.ip_address(host))
                return f"{normalized_ip}:{port}", "ip:port"
            except ValueError:
                pass