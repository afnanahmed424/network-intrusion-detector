import csv
import math
import sys
from collections import Counter, defaultdict

PORT_SCAN_LIMIT = 8
SYN_LIMIT = 15
DNS_LENGTH_LIMIT = 20
DNS_ENTROPY_LIMIT = 3.2


def entropy(text):
    if not text:
        return 0
    counts = Counter(text)
    total = len(text)
    value = 0
    for count in counts.values():
        p = count / total
        value -= p * math.log2(p)
    return value


def read_packets(filename):
    packets = []
    skipped = 0
    with open(filename, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                packet = {
                    "time": row["time"].strip(),
                    "src_ip": row["src_ip"].strip(),
                    "src_mac": row["src_mac"].strip(),
                    "dst_ip": row["dst_ip"].strip(),
                    "protocol": row["protocol"].strip(),
                    "src_port": row["src_port"].strip(),
                    "dst_port": row["dst_port"].strip(),
                    "flags": row["flags"].strip(),
                    "dns_query": row["dns_query"].strip(),
                }
            except (KeyError, AttributeError):
                skipped += 1
                continue
            if not packet["src_ip"] or not packet["dst_ip"]:
                skipped += 1
                continue
            packets.append(packet)
    return packets, skipped


def detect(packets):
    alerts = []
    ports_by_src = defaultdict(set)
    syn_by_src = Counter()
    macs_by_ip = defaultdict(set)
    dns_seen = set()

    for p in packets:
        if p["dst_port"]:
            ports_by_src[p["src_ip"]].add(p["dst_port"])
        if p["flags"].upper() == "SYN":
            syn_by_src[p["src_ip"]] += 1
        if p["src_mac"]:
            macs_by_ip[p["src_ip"]].add(p["src_mac"])
        if p["dns_query"]:
            label = p["dns_query"].split(".")[0]
            key = (p["src_ip"], p["dns_query"])
            if key not in dns_seen and len(label) > DNS_LENGTH_LIMIT and entropy(label) > DNS_ENTROPY_LIMIT:
                dns_seen.add(key)
                alerts.append(("DNS tunneling", p["src_ip"], p["dns_query"]))

    for src, ports in ports_by_src.items():
        if len(ports) >= PORT_SCAN_LIMIT:
            alerts.append(("Port scan", src, str(len(ports)) + " different ports"))
    for src, count in syn_by_src.items():
        if count >= SYN_LIMIT:
            alerts.append(("SYN flood", src, str(count) + " SYN packets"))
    for ip, macs in macs_by_ip.items():
        if len(macs) > 1:
            alerts.append(("ARP spoofing", ip, str(len(macs)) + " MAC addresses"))

    return alerts


def main():
    filename = sys.argv[1] if len(sys.argv) > 1 else "sample_packets.csv"
    try:
        packets, skipped = read_packets(filename)
    except FileNotFoundError:
        print("Error: file not found:", filename, file=sys.stderr)
        sys.exit(1)
    alerts = detect(packets)

    print("Packets read:", len(packets))
    print("Rows skipped:", skipped)
    print()
    if alerts:
        for kind, src, detail in alerts:
            print("[ALERT]", kind, "-", src, "-", detail)
    else:
        print("No alerts.")
    print()
    print("Total alerts:", len(alerts))


if __name__ == "__main__":
    main()
