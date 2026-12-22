
import unittest

from packet_analyzer.capture_windows import extract_ipv4_packet


def make_ipv4_packet():
    return bytes([
        0x45, 0x00,
        0x00, 0x14,
        0x00, 0x01,
        0x00, 0x00,
        0x40, 0x06,
        0x00, 0x00,
        192, 168, 1, 10,
        192, 168, 1, 20
    ])


def make_ethernet_frame(ip_packet):
    ethernet_header = bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0x08, 0x00
    ])

    return ethernet_header + ip_packet


class TestIPv4Extraction(unittest.TestCase):

    def test_normal_ethernet_frame(self):
        ip_packet = make_ipv4_packet()
        frame = make_ethernet_frame(ip_packet)

        result = extract_ipv4_packet(frame, 1)

        self.assertEqual(result, ip_packet)

    def test_vlan_frame(self):
        ip_packet = make_ipv4_packet()

        ethernet_header = bytes([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
            0x81, 0x00
        ])

        vlan_header = bytes([
            0x00, 0x01,
            0x08, 0x00
        ])

        frame = ethernet_header + vlan_header + ip_packet

        result = extract_ipv4_packet(frame, 1)

        self.assertEqual(result, ip_packet)

    def test_non_ipv4_frame(self):
        frame = bytes(12) + bytes([0x08, 0x06]) + bytes(20)

        result = extract_ipv4_packet(frame, 1)

        self.assertIsNone(result)

    def test_short_frame(self):
        result = extract_ipv4_packet(bytes(10), 1)

        self.assertIsNone(result)

    def test_invalid_ipv4_version(self):
        ip_packet = bytearray(make_ipv4_packet())
        ip_packet[0] = 0x65

        frame = make_ethernet_frame(bytes(ip_packet))

        result = extract_ipv4_packet(frame, 1)

        self.assertIsNone(result)

    def test_unsupported_datalink(self):
        with self.assertRaises(ValueError):
            extract_ipv4_packet(make_ipv4_packet(), 999)


if __name__ == "__main__":
    unittest.main()
