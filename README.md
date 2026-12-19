# 🛡️ Python Real-Time Network Intrusion Detection System (NIDS)

A lightweight, real-time Network Intrusion Detection System built with Python and **Scapy**. It monitors live network interfaces (`en0`, `lo0`) to detect reconnaissance attacks such as **TCP SYN Port Scans** (e.g., Nmap scans) and maps detected threats to the **MITRE ATT&CK** framework.

## 🚀 Key Features
* **Live Packet Sniffing:** Captures and inspects raw TCP/IP headers in real time without relying on external tools.
* **Port Scan Detection:** Tracks unique destination ports accessed per source IP within a sliding time window (`10+ ports in 5 seconds`).
* **MITRE ATT&CK Mapping:** Automatically categorizes reconnaissance activity under **T1046 (Network Service Discovery)** for rapid SOC triage.

## 🛠️ Tech Stack
* **Language:** Python 3
* **Networking Library:** Scapy

## ⚙️ How to Run
1. Install dependencies:
   ```bash
   pip3 install -r requirements.txt
   ```
2. Run the NIDS detector with root privileges (required for packet capture):
   ```bash
   sudo python3 nids_detector.py
   ```
