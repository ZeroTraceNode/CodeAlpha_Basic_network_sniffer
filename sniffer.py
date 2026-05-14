from scapy.all import sniff, IP, TCP, UDP

def packet_callback(packet):

    print("\n=== New Packet Captured ===")

    # Check if packet contains IP layer
    if packet.haslayer(IP):

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        print(f"Source IP: {src_ip}")
        print(f"Destination IP: {dst_ip}")

        # Check protocol type
        if packet.haslayer(TCP):
            print("Protocol: TCP")

            print(f"Source Port: {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")

        elif packet.haslayer(UDP):
            print("Protocol: UDP")

            print(f"Source Port: {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")

        else:
            print("Protocol: Other")

        # Show packet payload
        print("Payload:")
        print(packet.payload)

# Start sniffing
sniff(prn=packet_callback, count=10)