# Network Intrusion Detector

Semester project for Information Security (Fall 2024) — rebuilt and documented for this portfolio.

This version reads packet records from a CSV file and checks them for common attack patterns. It does not capture live traffic, so it can be run and tested on any machine without special permissions.

## What it detects

- **Port scan** — one source IP touching many different destination ports
- **SYN flood** — one source IP sending a large number of SYN packets
- **ARP spoofing** — one IP address appearing with more than one MAC address
- **DNS tunneling** — long, random-looking subdomains in DNS queries

The limits are written at the top of `detector.py` and can be changed if a network needs different values.

## Running it

```
python detector.py sample_packets.csv
```

The sample file contains normal traffic mixed with the four attack patterns above. Output:

```
Packets read: 37
Rows skipped: 0

[ALERT] DNS tunneling - 192.168.1.70 - x7f9k2p8q4z1m5v3n6b8c2d4.example.net
[ALERT] DNS tunneling - 192.168.1.70 - a3b8c1d9e7f2g6h5j4k0m9n8.example.net
[ALERT] Port scan - 192.168.1.50 - 10 different ports
[ALERT] SYN flood - 192.168.1.60 - 16 SYN packets
[ALERT] ARP spoofing - 192.168.1.1 - 2 MAC addresses

Total alerts: 5
```

## Packet format

Each row in the CSV is one packet record with these columns:

`time, src_ip, src_mac, dst_ip, protocol, src_port, dst_port, flags, dns_query`

Rows with missing IP addresses are skipped and counted in the output.
