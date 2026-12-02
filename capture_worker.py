from scapy.all import sniff, IP
from datetime import datetime
import json


def process_packet(packet):
    if IP in packet:
        packet_data = {
            "source": packet[IP].src,
            "destination": packet[IP].dst,
            "protocol": packet[IP].proto,
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }

        with open("captured_packets.jsonl", "a") as file:
            file.write(json.dumps(packet_data) + "\n")


def start_capture():
    print("Capturing up to 20 IP packets...")
    sniff(
        filter="ip",
        prn=process_packet,
        store=False,
        count=20
    )




if __name__ == "__main__":
    start_capture()