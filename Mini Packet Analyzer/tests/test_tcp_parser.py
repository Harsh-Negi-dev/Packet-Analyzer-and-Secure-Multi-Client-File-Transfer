
import unittest
import struct

from packet_analyzer.tcp_parser import parse_tcp


class TestTCPParser(unittest.TestCase):

    def create_tcp_segment(self, data_offset=5, flags=0x18, ns=0, payload=b"HELLO SERVER"):

        offset_reserved_ns = (data_offset << 4) | ns

        header = struct.pack(
            "!HHIIBBHHH",
            49152,             
            8080,           
            105482,         
            208713,        
            offset_reserved_ns,
            flags,
            65535,             
            0x2E81,            
            0                  
        )

        options = bytes((data_offset * 4) - 20)

        return header + options + payload

    def test_basic_tcp_packet(self):

        packet = self.create_tcp_segment()

        result = parse_tcp(packet)

        self.assertEqual(result["source_port"], 49152)
        self.assertEqual(result["destination_port"], 8080)

        self.assertEqual(result["sequence_number"], 105482)
        self.assertEqual(result["acknowledgment_number"], 208713)

        self.assertEqual(result["header_length"], 20)

        self.assertEqual(result["window_size"], 65535)
        self.assertEqual(result["checksum"], 0x2E81)

        self.assertIn("PSH", result["flags"])
        self.assertIn("ACK", result["flags"])

        self.assertEqual(result["payload"], b"HELLO SERVER")

    def test_tcp_header_with_options(self):

        packet = self.create_tcp_segment(data_offset=6)

        result = parse_tcp(packet)

        self.assertEqual(result["header_length"], 24)
        self.assertEqual(len(result["options"]), 4)

    def test_all_tcp_flags(self):

        packet = self.create_tcp_segment(flags=0xFF, ns=1)

        result = parse_tcp(packet)

        expected_flags = [
            "NS", "CWR", "ECE", "URG",
            "ACK", "PSH", "RST", "SYN", "FIN"
        ]

        self.assertEqual(result["flags"], expected_flags)

    def test_empty_payload(self):

        packet = self.create_tcp_segment(payload=b"")

        result = parse_tcp(packet)

        self.assertEqual(result["payload_length"], 0)
        self.assertEqual(result["captured_payload_length"], 0)

    def test_truncated_payload(self):

        packet = self.create_tcp_segment()

        original_length = len(packet)

        packet = packet[:-5]

        result = parse_tcp(
            packet,
            ip_payload_length=original_length
        )

        self.assertTrue(result["is_truncated"])
        self.assertEqual(
            result["captured_payload_length"],
            result["payload_length"] - 5
        )

    def test_packet_too_small(self):

        packet = bytes(10)

        with self.assertRaises(ValueError):
            parse_tcp(packet)

    def test_invalid_header_length(self):

        packet = bytearray(self.create_tcp_segment())

        packet[12] = 0x40

        with self.assertRaises(ValueError):
            parse_tcp(packet)

    def test_incomplete_tcp_options(self):

        packet = bytearray(self.create_tcp_segment())

        packet[12] = 0x60

        packet = packet[:20]

        with self.assertRaises(ValueError):
            parse_tcp(packet)

    def test_invalid_ip_payload_length(self):

        packet = self.create_tcp_segment()

        with self.assertRaises(ValueError):
            parse_tcp(packet, ip_payload_length=10)


if __name__ == "__main__":
    unittest.main()
