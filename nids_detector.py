import time
from collections import defaultdict
from scapy.all import sniff, IP, TCP

scan_tracker = defaultdict(list)

PORT_THRESHOLD = 10
TIME_WINDOW = 5

def detect_port_scan(packet):
    if packet.haslayer(IP) and packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        if tcp_layer.flags == "S":
            src_ip = packet[IP].src
            dst_port = tcp_layer.dport
            current_time = time.time()

            scan_tracker[src_ip] = [
                (port, t) for port, t in scan_tracker[src_ip]
                if current_time - t <= TIME_WINDOW
            ]

            scan_tracker[src_ip].append((dst_port, current_time))
            unique_ports = {port for port, _ in scan_tracker[src_ip]}

            if len(unique_ports) >= PORT_THRESHOLD:
                print(f"\n🚨 [SECURITY ALERT] Port Scan Detected! 🚨")
                print(f"   Attacker IP   : {src_ip}")
                print(f"   Scanned Ports : {len(unique_ports)} unique ports in {TIME_WINDOW}s")
                print(f"   MITRE ATT&CK  : T1046 (Network Service Discovery)\n")
                scan_tracker[src_ip].clear()

if __name__ == "__main__":
    print("🛡️ Network Intrusion Detection System (NIDS) Active...")
    print("Monitoring live network traffic for Port Scans (Press Ctrl + C to stop)...\n")
    sniff(iface=["en0", "lo0"], filter="tcp", prn=detect_port_scan, store=0)
