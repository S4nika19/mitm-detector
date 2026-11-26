"""Tests with sample 'arp -a' outputs. Run: python -m unittest test_mitm_detector.py"""
import unittest
from mitm_detector import parse_arp, check

WINDOWS_NORMAL = """
Interface: 192.168.0.23 --- 0x7
  Internet Address      Physical Address      Type
  192.168.0.1           a4-2b-b0-11-22-33     dynamic
  192.168.0.45          5c-e9-1e-aa-bb-cc     dynamic
  192.168.0.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
WINDOWS_ATTACK = WINDOWS_NORMAL.replace("a4-2b-b0-11-22-33", "5c-e9-1e-aa-bb-cc")
MAC_NORMAL = "? (192.168.0.1) at a4:2b:b0:11:22:33 on en0 ifscope [ethernet]\n? (192.168.0.45) at 5c:e9:1e:aa:bb:cc on en0 ifscope [ethernet]\n"


class TestDetector(unittest.TestCase):
    def test_parse_windows(self):
        t = parse_arp(WINDOWS_NORMAL)
        self.assertEqual(t, {"192.168.0.1": "a4:2b:b0:11:22:33", "192.168.0.45": "5c:e9:1e:aa:bb:cc"})

    def test_parse_mac(self):
        self.assertEqual(parse_arp(MAC_NORMAL)["192.168.0.1"], "a4:2b:b0:11:22:33")

    def test_normal_network_no_alert(self):
        self.assertEqual(check(parse_arp(WINDOWS_NORMAL), "192.168.0.1", "a4:2b:b0:11:22:33"), [])

    def test_spoofing_detected(self):
        alerts = check(parse_arp(WINDOWS_ATTACK), "192.168.0.1", "a4:2b:b0:11:22:33")
        self.assertEqual(len(alerts), 2)  # router MAC changed + one MAC with two IPs


if __name__ == "__main__":
    unittest.main()
