
import unittest
import struct

from packet_analyzer.parser import parse_packet


class TestPacketParser(unittest.TestCase):

    def create_ipv4_packet(self, transport_segment, protocol, flags_fragment=0):

        header_length = 20
        total_length = header_length + len(transport_segment)

        header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,           # IPv4 version and header length
            0,              # Type of service
            total_length,   # Total length
            1234,           # Identification
            flags_fragment, # Flags and fragment offset
            64,             # TTL
            protocol,       # Protocol number
            0,              # Header checksum
            bytes([192, 168, 1, 10]),  # Source IP
            bytes([192, 168, 1, 20])   # Destination IP
        )

        return header + transport_segment

    def create_tcp_segment(self, payload=b"HELLO"):

        header = struct.pack(
            "!HHIIBBHHH",
            5000, 8080,
            100, 200,
            0x50, 0x18,
            65535, 0, 0
        )

        return header + payload

    def create_udp_segment(self, payload=b"HELLO"):

        udp_length = 8 + len(payload)

        header = struct.pack(
            "!HHHH",
            5000, 8080, udp_length, 0
        )

        return header + payload

    def test_tcp_packet(self):

        tcp_segment = self.create_tcp_segment()

        packet = self.create_ipv4_packet(tcp_segment, 6)

        result = parse_packet(packet)

        self.assertEqual(result["ip"]["protocol_name"], "TCP")
        self.assertEqual(result["transport"]["protocol"], "TCP")
        self.assertEqual(result["transport"]["source_port"], 5000)
        self.assertEqual(result["transport"]["destination_port"], 8080)
        self.assertEqual(result["transport"]["payload"], b"HELLO")

    def test_udp_packet(self):

        udp_segment = self.create_udp_segment()

        packet = self.create_ipv4_packet(udp_segment, 17)

        result = parse_packet(packet)

        self.assertEqual(result["ip"]["protocol_name"], "UDP")
        self.assertEqual(result["transport"]["protocol"], "UDP")
        self.assertEqual(result["transport"]["src_port"], 5000)
        self.assertEqual(result["transport"]["dest_port"], 8080)
        self.assertEqual(result["transport"]["payload"], b"HELLO")

    def test_icmp_packet(self):

        icmp_data = bytes([8, 0, 0, 0, 1, 2, 3, 4])

        packet = self.create_ipv4_packet(icmp_data, 1)

        result = parse_packet(packet)

        self.assertEqual(result["ip"]["protocol_name"], "ICMP")
        self.assertEqual(result["transport"]["protocol"], "ICMP")
        self.assertEqual(result["transport"]["payload"], icmp_data)

    def test_non_initial_fragment(self):

        fragment_data = bytes(16)

        # Fragment offset = 1
        packet = self.create_ipv4_packet(
            fragment_data,
            17,
            flags_fragment=1
        )

        result = parse_packet(packet)

        self.assertEqual(result["transport"]["protocol"], "FRAGMENT")
        self.assertEqual(result["transport"]["payload"], fragment_data)


if __name__ == "__main__":
    unittest.main()
