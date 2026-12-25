
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

total_packets = 0
tcp_count = 0
udp_count = 0
icmp_count = 0

log_file = open("packet_log.txt", "a", encoding="utf-8")


def analyze_packet(packet):
    global total_packets, tcp_count, udp_count, icmp_count

    if IP in packet:
        total_packets += 1

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        packet_size = len(packet)

        if TCP in packet:
            protocol = "TCP"
            tcp_count += 1
            payload = bytes(packet[TCP].payload)

        elif UDP in packet:
            protocol = "UDP"
            udp_count += 1
            payload = bytes(packet[UDP].payload)

        elif ICMP in packet:
            protocol = "ICMP"
            icmp_count += 1
            payload = bytes(packet[ICMP].payload)

        else:
            protocol = "Other"
            payload = b""

        payload_size = len(payload)

        if payload_size > 0:
            payload_preview = payload[:16].hex(" ")
        else:
            payload_preview = "No payload data"

        details = (
            f"Time: {datetime.now()}\n"
            f"Source IP: {source_ip}\n"
            f"Destination IP: {destination_ip}\n"
            f"Protocol: {protocol}\n"
            f"Packet Size: {packet_size} bytes\n"
            f"Payload Size: {payload_size} bytes\n"
            f"Payload Preview (Hex): {payload_preview}\n"
            + "-" * 45 + "\n"
        )

        print(details)
        log_file.write(details)
        log_file.flush()


print("=" * 50)
print("          CODEALPHA NETWORK SNIFFER")
print("=" * 50)

try:
    print("Capturing 20 packets...")
    print("Press Ctrl+C to stop if needed.\n")

    sniff(prn=analyze_packet, count=20, store=False)

except KeyboardInterrupt:
    print("\nPacket capturing stopped by user.")

finally:
    log_file.close()

    print("\n========== FINAL STATISTICS ==========")
    print("Total Packets :", total_packets)
    print("TCP Packets   :", tcp_count)
    print("UDP Packets   :", udp_count)
    print("ICMP Packets  :", icmp_count)
    print("Packet log saved in packet_log.txt")
