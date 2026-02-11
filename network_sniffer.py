from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
import csv

DEST_IP = "10.69.204.104"
CSV_FILE = "dest_packets.csv"

# Create CSV header
with open(CSV_FILE, mode="w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow([
        "Time",
        "Source_IP",
        "Destination_IP",
        "Protocol",
        "Source_Port",
        "Destination_Port",
        "Packet_Length",
        "Payload"
    ])

def process_packet(packet):
    if IP not in packet:
        return

    src = packet[IP].src
    dst = packet[IP].dst

    # Filter: only packets going to destination IP
    if dst != DEST_IP:
        return

    proto = "OTHER"
    sport = ""
    dport = ""
    payload = ""

    if TCP in packet:
        proto = "TCP"
        sport = packet[TCP].sport
        dport = packet[TCP].dport

    elif UDP in packet:
        proto = "UDP"
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    elif ICMP in packet:
        proto = "ICMP"

    # Extract payload
    if Raw in packet:
        try:
            payload = packet[Raw].load.decode("utf-8", errors="ignore")
        except:
            payload = str(packet[Raw].load)

    time_now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pkt_len = len(packet)

    # Print live output
    print(f"[{time_now}] {src} -> {dst} | {proto} | {sport}->{dport} | Len={pkt_len}")

    # Save to CSV
    with open(CSV_FILE, mode="a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            time_now, src, dst, proto, sport, dport, pkt_len, payload[:200]
        ])

print(f"🔍 Capturing packets where Destination IP = {DEST_IP}")
print("Press CTRL+C to stop.\n")

try:
    sniff(prn=process_packet, store=False)
except KeyboardInterrupt:
    print("\n🛑 Capture stopped.")
    print(f"✅ Packets saved in: {CSV_FILE}")

