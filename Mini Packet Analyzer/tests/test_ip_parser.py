
import unittest
import struct

from packet_analyzer.ip_parser import parse_ipv4


class TestIPParser(unittest.TestCase):

    def create_ipv4_packet(self, ihl=5, protocol=6, flags_fragment=0, total_length=None):

        header_length = ihl * 4

        first_byte = (4 << 4) | ihl

        if total_length is None:
            total_length = header_length + 10

        header = struct.pack(
            "!BBHHHBBH4s4s",
            first_byte,
            0,
            total_length,
            1234,
            flags_fragment,
            64,
            protocol,
            0xABCD,
            bytes([192, 168, 1, 10]),
            bytes([192, 168, 1, 20])
        )

        options = bytes(header_length - 20)

        payload = bytes(10)

        return header + options + payload

    def test_basic_ipv4_packet(self):

        packet = self.create_ipv4_packet()

        result = parse_ipv4(packet)

        self.assertEqual(result["version"], 4)
        self.assertEqual(result["header_length"], 20)
        self.assertEqual(result["total_length"], 30)
        self.assertEqual(result["ttl"], 64)
        self.assertEqual(result["protocol"], 6)
        self.assertEqual(result["protocol_name"], "TCP")

        self.assertEqual(result["source_ip"], "192.168.1.10")
        self.assertEqual(result["destination_ip"], "192.168.1.20")

    def test_udp_packet(self):

        packet = self.create_ipv4_packet(protocol=17)

        result = parse_ipv4(packet)

        self.assertEqual(result["protocol_name"], "UDP")

    def test_header_with_options(self):

        packet = self.create_ipv4_packet(ihl=6)

        result = parse_ipv4(packet)

        self.assertEqual(result["header_length"], 24)

    def test_fragmented_packet(self):

        packet = self.create_ipv4_packet(flags_fragment=0x2000)

        result = parse_ipv4(packet)

        self.assertTrue(result["is_fragmented"])
        self.assertIn("MF", result["flags"])

    def test_truncated_packet(self):

        packet = self.create_ipv4_packet()

        packet = packet[:-5]

        result = parse_ipv4(packet)

        self.assertTrue(result["is_truncated"])

    def test_invalid_version(self):

        packet = bytearray(self.create_ipv4_packet())

        packet[0] = 0x65

        with self.assertRaises(ValueError):
            parse_ipv4(packet)

    def test_packet_too_small(self):

        packet = bytes(10)

        with self.assertRaises(ValueError):
            parse_ipv4(packet)

    def test_invalid_total_length(self):

        packet = self.create_ipv4_packet(total_length=10)

        with self.assertRaises(ValueError):
            parse_ipv4(packet)


if __name__ == "__main__":
    unittest.main()