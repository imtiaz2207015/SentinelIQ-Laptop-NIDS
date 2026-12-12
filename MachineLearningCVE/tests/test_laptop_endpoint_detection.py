import os
import sys
import unittest
from unittest.mock import patch

from scapy.all import ARP, DNS, DNSQR, Ether, IP, UDP

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import live_feature_extractor as lfe


class TestLaptopEndpointDetection(unittest.TestCase):
    def setUp(self):
        lfe.arp_table.clear()
        lfe.last_alert.clear()
        lfe.dns_sub_tracker.clear()
        lfe.dns_already_flagged.clear()

    def test_arp_spoofing_triggers_when_mac_changes(self):
        captured = []

        def fake_log(attack_type, src, dst, dport, detail="", **kwargs):
            captured.append((attack_type, src, dst, dport, detail, kwargs))

        with patch.object(lfe, "log_alert", side_effect=fake_log):
            # First legitimate ARP reply from router 192.168.1.1 -> learns MAC
            pkt1 = Ether() / ARP(op=2, psrc="192.168.1.1", pdst="192.168.1.42", hwsrc="aa:bb:cc:dd:ee:01")
            self.assertFalse(lfe.check_arp_spoof(pkt1))
            self.assertEqual(len(captured), 0)

            # Same MAC again -> benign
            pkt2 = Ether() / ARP(op=2, psrc="192.168.1.1", pdst="192.168.1.42", hwsrc="aa:bb:cc:dd:ee:01")
            self.assertFalse(lfe.check_arp_spoof(pkt2))
            self.assertEqual(len(captured), 0)

            # Attacker sends spoofed ARP reply claiming 192.168.1.1 with a different MAC!
            pkt3 = Ether() / ARP(op=2, psrc="192.168.1.1", pdst="192.168.1.42", hwsrc="66:77:88:99:aa:bb")
            self.assertTrue(lfe.check_arp_spoof(pkt3))
            self.assertEqual(len(captured), 1)
            atype, src, dst, dport, detail, kw = captured[0]
            self.assertEqual(atype, "ARP-Spoofing")
            self.assertEqual(src, "192.168.1.1")
            self.assertEqual(dport, 0)
            self.assertIn("aa:bb:cc:dd:ee:01", detail)
            self.assertIn("66:77:88:99:aa:bb", detail)
            self.assertEqual(kw["source"], "rule")

    def test_arp_request_and_zero_ip_ignored(self):
        with patch.object(lfe, "log_alert") as mock_log:
            req = Ether() / ARP(op=1, psrc="192.168.1.1", pdst="192.168.1.42", hwsrc="aa:bb:cc:dd:ee:01")
            zero = Ether() / ARP(op=2, psrc="0.0.0.0", pdst="192.168.1.42", hwsrc="aa:bb:cc:dd:ee:01")
            self.assertFalse(lfe.check_arp_spoof(req))
            self.assertFalse(lfe.check_arp_spoof(zero))
            mock_log.assert_not_called()

    def test_resolve_local_process_maps_matching_socket(self):
        fake_entries = [
            ("192.168.1.42", 54321, "203.0.113.99", 4444, 4321),
            ("0.0.0.0", 22, "", 0, 999),
        ]
        with patch.object(lfe, "_refresh_proc_cache"), \
             patch.object(lfe, "_proc_cache_entries", fake_entries), \
             patch.object(lfe, "_get_proc_name", side_effect=lambda pid, now: "evil_client.exe" if pid == 4321 else "sshd.exe"):
            # Outbound match
            res = lfe.resolve_local_process("192.168.1.42", "203.0.113.99", 4444)
            self.assertEqual(res, {"name": "evil_client.exe", "pid": 4321})

            # Inbound listening service match
            res2 = lfe.resolve_local_process("198.51.100.7", "192.168.1.42", 22)
            self.assertEqual(res2, {"name": "sshd.exe", "pid": 999})

            # Unmatched port
            res3 = lfe.resolve_local_process("198.51.100.7", "192.168.1.42", 9999)
            self.assertIsNone(res3)

    def test_dns_tunneling_detects_high_entropy_and_ignores_normal_domains(self):
        captured = []

        def fake_log(attack_type, src, dst, dport, detail="", **kwargs):
            captured.append((attack_type, src, dst, dport, detail))

        with patch.object(lfe, "log_alert", side_effect=fake_log):
            # Normal query -> benign
            normal = IP(src="192.168.1.42", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="www.github.com"))
            self.assertFalse(lfe.check_dns_tunneling(normal))
            self.assertEqual(len(captured), 0)

            # High-entropy encoded exfiltration subdomain -> flagged
            tunnel_q = "a9f3k2m8x4q7w1z6b5n0v8c3j2h9p4r7t6y1u5.exfil-c2.example"
            tunnel_pkt = IP(src="192.168.1.42", dst="8.8.8.8") / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=tunnel_q))
            self.assertTrue(lfe.check_dns_tunneling(tunnel_pkt))
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0][0], "DNS-Tunneling")
            self.assertEqual(captured[0][3], 53)


if __name__ == "__main__":
    unittest.main()
