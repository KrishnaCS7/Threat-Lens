from scapy.all import IP, TCP, UDP, sniff, ICMP
from datetime import datetime
import csv


file=open("capture/packets.csv", "w", newline="")

writer=csv.writer(file)


writer.writerow(["Timestamp", "Source IP", "Destination IP", "Protocol", "Source Port", "Destination Port", "TTL", "Packet Size"])


def process(packet):
    timestamp = datetime.now().isoformat()

    if packet.haslayer(IP):

        src_ip=packet[IP].src
        dst_ip=packet[IP].dst
        ttl=packet[IP].ttl
        packet_size=len(packet)

        protocol="Other"
        src_port=""
        dst_port=""
        
        if packet.haslayer(TCP):

            protocol="TCP"
            src_port=packet[TCP].sport
            dst_port=packet[TCP].dport

        
        elif packet.haslayer(UDP):

            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport

        elif packet.haslayer(ICMP):

            protocol = "ICMP"

        writer.writerow([
            timestamp,
            src_ip,
            dst_ip,
            protocol,
            src_port,
            dst_port,
            ttl,
            packet_size
        ])

        file.flush()

        
        print(f"{timestamp} | {src_ip} -> {dst_ip} | {protocol} | TTL:{ttl} | Size:{packet_size}")

try:
    sniff(prn=process, store=False)
finally:
    file.close()
    print("\n[*] Capture stopped. File saved.")