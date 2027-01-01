import threading
import time
import tempfile
import os
from datetime import datetime
from scapy.all import sniff, wrpcap
from pcap_processor import extract_flows_from_pcap

class LiveSniffer:
    def __init__(self, model, window_seconds=10, interface=None):
        self.model = model
        self.windows_seconds = window_seconds
        self.interface = "Ethernet 2"
        self.running = False
        self.thread = None
        self.latest_results = {
            "status": "STOPPED",
            "last_update": None,
            "total_traffic": 0,
            "benign_traffic": 0,
            "malicious_traffic": 0,
            "alerts": []
        }
        self.analyzed_traffic = {
            "total_traffic": 0,
            "benign_traffic": 0,
            "malicious_traffic": 0,
            "total_packets": 0,
            "alerts": []
        }

    def capture_loop(self):
        while self.running:
            try:
                packets = sniff(
                    iface=self.interface,
                    timeout = self.windows_seconds,
                    store=True
                )

                if not packets:
                    continue

                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_pcap = os.path.join(tmp_dir, "live.pcap")
                    wrpcap(tmp_pcap, packets)

                    df = extract_flows_from_pcap(tmp_pcap, self.model.feature_names_in_)
                    predictions = self.model.predict(df).tolist()

                benign = predictions.count(0)
                malicious = len(predictions) - benign

                self.latest_results = {
                    "status": "RUNNING",
                    "last_update": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "total_traffic": len(predictions),
                    "benign_traffic": benign,
                    "malicious_traffic": malicious,
                    "packets_captured": len(packets),
                }
                self.analyzed_traffic ={
                    "total_traffic": self.analyzed_traffic["total_traffic"] + len(predictions),
                    "benign_traffic": self.analyzed_traffic["benign_traffic"] + benign,
                    "malicious_traffic": self.analyzed_traffic["malicious_traffic"] + malicious,
                    "total_packets": self.analyzed_traffic["total_packets"] + len(packets)
                }
            except Exception as e:
                print(f"[LiveSniffer] Error in capture window: {e}")
                time.sleep(4)

    def start(self):
        if self.running:
            return
        self.running = True
        self.latest_results["status"] = "RUNNING"
        self.thread = threading.Thread(target=self.capture_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.latest_results["status"] = "STOPPED"