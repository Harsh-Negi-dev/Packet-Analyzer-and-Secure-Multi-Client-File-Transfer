
import unittest
import struct

from packet_analyzer.udp_parser import parse_udp


class TestUDPParser(unittest.TestCase):

    def create_udp_segment(self, payload=b"HELLO SERVER"):

        udp_length = 8 + len(payload)

        header = struct.pack(
            "!HHHH",
            49152,       
            8080,        # Destination port
            udp_length,  # UDP length
            0x2E81       # Checksum
        )

        return header + payload

    def test_basic_udp_packet(self):

        packet = self.create_udp_segment()

        result = parse_udp(packet)

        self.assertEqual(result["source_port"], 49152)
        self.assertEqual(result["destination_port"], 8080)
        self.assertEqual(result["length"], 20)
        self.assertEqual(result["checksum"], 0x2E81)
        self.assertEqual(result["payload"], b"HELLO SERVER")
        self.assertEqual(result["payload_length"], 12)
        self.assertEqual(result["captured_payload_length"], 12)
        self.assertFalse(result["is_truncated"])

    def test_empty_payload(self):

        packet = self.create_udp_segment(payload=b"")

        result = parse_udp(packet)

        self.assertEqual(result["payload_length"], 0)
        self.assertEqual(result["captured_payload_length"], 0)

    def test_truncated_payload(self):

        packet = self.create_udp_segment()

        original_length = len(packet)

        packet = packet[:-5]

        result = parse_udp(
            packet,
            payload_length=original_length
        )

        self.assertTrue(result["is_truncated"])
        self.assertEqual(
            result["captured_payload_length"],
            result["payload_length"] - 5
        )

    def test_packet_too_small(self):

        packet = bytes(5)

        with self.assertRaises(ValueError):
            parse_udp(packet)

    def test_invalid_udp_length(self):

        packet = bytearray(self.create_udp_segment())

        packet[4:6] = struct.pack("!H", 5)

        with self.assertRaises(ValueError):
            parse_udp(packet)

    def test_udp_length_exceeds_ip_payload(self):

        packet = self.create_udp_segment()

        with self.assertRaises(ValueError):
            parse_udp(packet, payload_length=10)


if __name__ == "__main__":
    unittest.main()
