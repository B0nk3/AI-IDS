
from flask import Flask, request, render_template, jsonify
from detection import detect as run_detection
import os
import csv
import json
from threat_intelligence import check_ip, load_threat_intelligence_history
from live_capture import LiveSniffer
from detection import model

app = Flask(__name__)

def read_history():
    history = []

    log_file = os.path.join(
        os.path.dirname(os.path.dirname(__file__)),
        "logs",
        "alerts.csv"
    )

    if os.path.exists(log_file):
        with open(log_file, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            history = list(reader)

    return history


def read_evaluation():
    eval_file = os.path.join("logs", "randomForestEvaluation.json")

    with open(eval_file, "r", encoding="utf-8") as f:
        return json.load(f)


@app.route("/")
def home():
    return render_template(
        "index.html",
        history=read_history(),
        results=read_evaluation(),
    )


@app.route("/detect", methods=["POST"])
def detect():
    if "file" not in request.files:
        return "No file given"

    file = request.files["file"]

    if file.filename == "":
        return "No file selected"

    detection_result = run_detection(file)

    return render_template(
        "index.html",
        detection_result=detection_result,
        file_name=file.filename,
        history=read_history(),
        results=read_evaluation()
    )


@app.route("/check-ip", methods=["GET"])
def check_ip_route():
    ip = request.args.get("ip", "").strip()

    if not ip:
        return {
            "error": "Missing IP address"
        }, 400
    return check_ip(ip)



@app.route("/checked-ips", methods=["GET"])
def checked_ips_route():
    return jsonify(load_threat_intelligence_history())


live_sniffer = LiveSniffer(model=model, window_seconds=10)

@app.route("/live/start", methods=["POST"])
def start_live():
    live_sniffer.start()
    return jsonify({"status": "RUNNING"})

@app.route("/live/stop", methods=["POST"])
def stop_live():
    live_sniffer.stop()
    return jsonify({"status":"STOPPED"})

@app.route("/live/status", methods=["GET"])
def live_status():
    return jsonify({
        "latest_traffic": live_sniffer.latest_results, 
        "total_traffic_analyzed":live_sniffer.analyzed_traffic}
        )

if __name__ == "__main__":
    app.run()
