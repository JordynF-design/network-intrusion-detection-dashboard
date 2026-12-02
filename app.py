from flask import Flask, render_template, jsonify
from threading import Lock
from datetime import datetime
import json
import ipaddress
from pathlib import Path


app = Flask(__name__)

# Network monitoring data
data_lock = Lock()

dashboard_data = {
    "total_packets": 0,
    "active_ips": 0,
    "suspicious_events": 0,
    "protocol_count": 0,
    "recent_activity": []
}

seen_ips = set()
protocols_seen = set()

def is_suspicious_source(ip, count):
    return count >= 10 and ipaddress.ip_address(ip).is_global


def load_packet_data():
    packet_file = Path(__file__).parent / "captured_packets.jsonl"
    packets = []

    if packet_file.exists():
        with packet_file.open("r") as file:
            for line in file:
                try:
                    packets.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    protocol_names = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }

    seen_ips = set()
    protocols_seen = set()
    recent_activity = []
    source_counts = {}

    for packet in packets:
        seen_ips.add(packet["source"])
        source_counts[packet["source"]] = source_counts.get(packet["source"], 0) + 1

        protocol_number = packet["protocol"]
        protocol = protocol_names.get(
            protocol_number, f"Protocol {protocol_number}"
        )

        protocols_seen.add(protocol)

        recent_activity.append({
            "source": packet["source"],
            "destination": packet["destination"],
            "protocol": protocol,
            "time": packet["time"]
        })


    suspicious_sources = [
    {
        "ip": ip,
        "packet_count": count,
        "reason": f"Source IP generated {count} captured packets (threshold: 10)."
    }
    for ip, count in source_counts.items()
    if is_suspicious_source(ip, count)
]

    return {
        "total_packets": len(packets),
        "active_ips": len(seen_ips),
        "suspicious_events": len(suspicious_sources),
        "protocol_count": len(protocols_seen),
        "recent_activity": recent_activity[-10:],
        "alerts": suspicious_sources,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/stats")
def api_stats():
    return jsonify(load_packet_data())


if __name__ == "__main__":

    app.run(debug=False, port=5002, use_reloader=False)