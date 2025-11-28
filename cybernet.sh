#!/bin/bash

# Colors
RED=$(tput setaf 1)
YELLOW=$(tput setaf 3)
GREEN=$(tput setaf 2)
RESET=$(tput sgr0)

# === Ask for interface ===
echo "${YELLOW}[?] Enter the interface to capture on (e.g., wlan0, eth0):${RESET}"
read -rp "Interface [default: eth0]: " IFACE
IFACE=${IFACE:-eth0}

if ! ip link show "$IFACE" > /dev/null 2>&1; then
    echo "${RED}[!] Interface '$IFACE' not found.${RESET}"
    exit 1
fi

TS=$(date +%s)
PCAP_FILE="capture_${TS}.pcap"
REPORT_FILE="capture_${TS}_report.txt"

echo "[*] Capturing on $IFACE"
echo "[*] Saving to $PCAP_FILE"

# === FIXED TCPDUMP FILTER (VALID BPF) ===
FILTER='(tcp[13] = 0x29) or (tcp[13] = 0) or (udp port 80) or (ip[8] > 200) or (ip[2:2] > 1500) or (ip[6:2] & 0x1fff != 0)'

tcpdump -i "$IFACE" -w "$PCAP_FILE" -nn -U "$FILTER" &
CAP_PID=$!

trap "echo; echo '[*] Stopping capture...'; kill $CAP_PID 2>/dev/null" INT
wait $CAP_PID 2>/dev/null

echo
read -rp "Enter path of PCAP file to analyze (default: $PCAP_FILE): " PCAP_INPUT
PCAP_INPUT=${PCAP_INPUT:-$PCAP_FILE}

echo "[*] Writing analysis to $REPORT_FILE"
echo > "$REPORT_FILE"

if ! command -v tshark >/dev/null; then
    echo "${RED}[!] tshark is required.${RESET}"
    exit 1
fi

write_section() {
    echo -e "\n=== $1 ===\n" | tee -a "$REPORT_FILE"
}

# === Tagged Suspicious Packets ===
write_section "Tagged Suspicious Traffic"

tshark -r "$PCAP_INPUT" -T fields \
  -e frame.number -e ip.src -e ip.dst -e ip.ttl \
  -e frame.len -e ip.flags.mf -e ip.frag_offset \
  -e udp.port -e tcp.port -e _ws.col.Protocol | \
while IFS=$'\t' read -r frame src dst ttl len mf fragoff udpport tcpport proto; do
    tags=""
    [[ "$proto" == "DNS" && "$udpport" != "53" ]] && tags+="[SUSPECT: DNS misuse] "
    [[ "$ttl" -gt 200 ]] && tags+="[SUSPECT: High TTL] "
    [[ "$len" -gt 1500 ]] && tags+="[SUSPECT: Oversized] "
    [[ "$mf" == "1" || "$fragoff" != "0" ]] && tags+="[SUSPECT: Fragmented] "

    if [[ -n "$tags" ]]; then
        out="Frame #$frame $src → $dst $proto $tags"
        echo -e "${RED}${out}${RESET}"
        echo "$out" >> "$REPORT_FILE"
    fi
done

# === Top Talkers ===
write_section "Top Talkers"
tshark -r "$PCAP_INPUT" -T fields -e ip.src -e ip.dst |
awk '{print $1; print $2}' |
sort | uniq -c | sort -rn | head -10 |
awk '{printf "%-16s %s\n", $2, $1}' | tee -a "$REPORT_FILE"

# === Top Ports ===
write_section "Top Ports"
tshark -r "$PCAP_INPUT" -T fields -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport |
awk '{for(i=1;i<=NF;i++) if ($i ~ /^[0-9]+$/) print $i}' |
sort | uniq -c | sort -rn | head -10 |
awk '{printf "%-8s %s\n", $2, $1}' | tee -a "$REPORT_FILE"

# === Protocol Breakdown ===
write_section "Protocol Breakdown"
tshark -r "$PCAP_INPUT" -T fields -e _ws.col.Protocol |
sort | uniq -c | sort -rn |
awk '{printf "%-10s %s\n", $2, $1}' | tee -a "$REPORT_FILE"

# === Beaconing ===
write_section "Beaconing Pattern Detection"

tshark -r "$PCAP_INPUT" -T fields -e frame.time_epoch -e ip.dst |
awk '{
    arr[$2] = arr[$2] " " $1
}
END {
    for (ip in arr) {
        split(arr[ip], t, " ")
        if (length(t) > 5) {
            printf "%-16s : ", ip
            for (i=2;i<=length(t);i++) printf "%.1fs ", t[i]-t[i-1]
            print ""
        }
    }
}' | tee -a "$REPORT_FILE"

# === ASCII Flow Chart ===
write_section "ASCII Packet Flow Chart"

tshark -r "$PCAP_INPUT" -T fields -e ip.src |
sort | uniq -c | sort -rn |
awk '{
    printf "%-16s | ", $2
    for(i=0;i<$1 && i<60;i++) printf "*"
    print ""
}' | tee -a "$REPORT_FILE"

chmod 444 "$REPORT_FILE"

echo
echo "${GREEN}[✓] Analysis complete.${RESET}"
echo "${GREEN}[✓] Report saved (immutable): $REPORT_FILE${RESET}"
