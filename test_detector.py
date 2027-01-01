import unittest

from detector import detect, entropy


def packet(src_ip="192.168.1.10", dst_port="80", flags="ACK",
           src_mac="aa:bb:cc:dd:ee:ff", dns_query=""):
    return {
        "time": "10:00:00",
        "src_ip": src_ip,
        "src_mac": src_mac,
        "dst_ip": "192.168.1.1",
        "protocol": "TCP",
        "src_port": "50000",
        "dst_port": dst_port,
        "flags": flags,
        "dns_query": dns_query,
    }


class TestDetector(unittest.TestCase):
    def test_entropy_of_repeated_text_is_zero(self):
        self.assertEqual(entropy("aaaa"), 0)

    def test_normal_traffic_raises_no_alerts(self):
        packets = [packet(dst_port="80"), packet(dst_port="443")]
        self.assertEqual(detect(packets), [])

    def test_port_scan_is_detected(self):
        packets = [packet(dst_port=str(port)) for port in range(20, 30)]
        kinds = [kind for kind, _, _ in detect(packets)]
        self.assertIn("Port scan", kinds)

    def test_syn_flood_is_detected(self):
        packets = [packet(flags="SYN") for _ in range(16)]
        kinds = [kind for kind, _, _ in detect(packets)]
        self.assertIn("SYN flood", kinds)

    def test_lowercase_syn_flags_are_counted(self):
        packets = [packet(flags="syn") for _ in range(16)]
        kinds = [kind for kind, _, _ in detect(packets)]
        self.assertIn("SYN flood", kinds)

    def test_arp_spoofing_is_detected(self):
        packets = [
            packet(src_mac="aa:bb:cc:dd:ee:01"),
            packet(src_mac="aa:bb:cc:dd:ee:02"),
        ]
        kinds = [kind for kind, _, _ in detect(packets)]
        self.assertIn("ARP spoofing", kinds)

    def test_dns_tunnelling_is_detected_once(self):
        query = "x7f9k2p8q4z1m5v3n6b8c2d4.example.net"
        packets = [packet(dns_query=query), packet(dns_query=query)]
        alerts = detect(packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][0], "DNS tunneling")


if __name__ == "__main__":
    unittest.main()
