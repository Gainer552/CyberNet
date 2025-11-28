
CyberNet - Network Threat Capture & Analysis Tool

Description

CyberNet is a Bash-based network traffic analyzer designed for real-time and post-capture detection of suspicious network activity.

It uses tcpdump to capture traffic based on a refined set of filters, then leverages tshark to parse and analyze the resulting .pcap file. It flags anomalies such as:

- XMAS scans, NULL scans.
- DNS misuse (e.g., DNS over port 80).
- High TTL packets (evasion tactics).
- Oversized packets (MTU attacks).
- Fragmentation abuse (evasion or DoS).

It then produces a detailed, immutable .txt report including:

- Tagged suspicious packets with labels like [SUSPECT].
- Top talkers and ports.
- Protocol breakdown.
- ASCII-based packet flow chart.
- Beaconing detection (same host, regular interval).


How It Works

1. Interface Prompt
   Prompts user to choose an interface (e.g., eth0, wlan0).

2. Live Capture
   Captures traffic using a custom tcpdump BPF filter.

3. PCAP Parsing
   Prompts user to specify the .pcap file (defaults to the one just captured).

4. Threat Analysis 
   Parses the .pcap using tshark, flagging and tagging suspicious behavior.

5. Reporting
   Saves analysis to a .txt report with read-only permissions.

Usage

chmod +x cybernet.sh
sudo ./cybernet.sh

- Press Ctrl+C to stop capture at any time.
- When prompted, specify the PCAP file for analysis (or press Enter to use the captured one).

Output

- capture_TIMESTAMP.pcap — raw packet capture
- capture_TIMESTAMP_report.txt — parsed report (immutable)


Dependencies

- tcpdump — for live packet capture
- tshark — for pcap parsing
- awk, bash, coreutils — standard tools

Install with:

sudo pacman -S tcpdump wireshark-cli

Legal Disclaimer

This tool is provided for educational and authorized testing purposes only.

CyberNet should only be used on networks where you have explicit permission to capture and analyze traffic. Unauthorized use may violate laws and could result in severe penalties.

The author assumes no liability for misuse. You are responsible for your actions.