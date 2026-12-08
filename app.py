

from scapy.all import sniff, IP, TCP, UDP
from collections import Counter
import pandas as pd
import matplotlib.pyplot as plt

# Store captured packet details
packets_data = []

# Analyze each packet
def analyze_packet(packet):

    if IP in packet:

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:
            protocol = "TCP"

        elif UDP in packet:
            protocol = "UDP"

        else:
            protocol = "Other"

        packet_size = len(packet)

        packet_info = {
            "Source IP": source_ip,
            "Destination IP": destination_ip,
            "Protocol": protocol,
            "Packet Size": packet_size
        }

        packets_data.append(packet_info)

        print("\nPacket Detected")
        print("Source IP:", source_ip)
        print("Destination IP:", destination_ip)
        print("Protocol:", protocol)
        print("Packet Size:", packet_size, "bytes")
        print("-" * 40)


# Main program
print("=" * 45)
print("       NETWORK TRAFFIC ANALYSIS")
print("=" * 45)

print("\nStarting network packet capture...")
print("Capturing 30 packets from your own network.")

try:
    sniff(
        filter="ip",
        prn=analyze_packet,
        count=30,
        store=False
    )

    if packets_data:
        df = pd.DataFrame(packets_data)

        df.to_csv("traffic_report.csv", index=False)

        print("\nNETWORK TRAFFIC REPORT")
        print(df.to_string(index=False))

        print("\nPROTOCOL DISTRIBUTION")
        print(df["Protocol"].value_counts())

        df["Protocol"].value_counts().plot(
            kind="bar",
            title="Network Protocol Distribution"
        )

        plt.xlabel("Network Protocol")
        plt.ylabel("Number of Packets")
        plt.tight_layout()
        plt.savefig("traffic_analysis.png")

        print("\nAnalysis Completed Successfully!")
        plt.show()

    else:
        print("No packets captured.")

except PermissionError:
    print("Permission denied. Check packet capture permissions.")

except Exception as error:
    print("An error occurred:", error)
