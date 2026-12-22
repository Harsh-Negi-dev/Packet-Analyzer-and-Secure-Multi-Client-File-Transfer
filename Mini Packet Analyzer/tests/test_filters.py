
import unittest

from packet_analyzer.models import Packet
from packet_analyzer.filters import filter_packets


class TestPacketFilters(unittest.TestCase):

    def setUp(self):

        self.packets = [

            Packet(
                number=1,
                timestamp=1000.0,
                raw_data=bytes(92),
                ip_header={
                    "protocol_name": "TCP",
                    "source_ip": "192.168.1.10",
                    "destination_ip": "192.168.1.20"
                },
                transport_header={
                    "source_port": 49152,
                    "destination_port": 8080
                },
                payload=b"HELLO SERVER"
            ),

            Packet(
                number=2,
                timestamp=1001.0,
                raw_data=bytes(60),
                ip_header={
                    "protocol_name": "TCP",
                    "source_ip": "192.168.1.20",
                    "destination_ip": "192.168.1.10"
                },
                transport_header={
                    "source_port": 8080,
                    "destination_port": 49152
                },
                payload=b"RESPONSE"
            ),

            Packet(
                number=3,
                timestamp=1002.0,
                raw_data=bytes(72),
                ip_header={
                    "protocol_name": "UDP",
                    "source_ip": "192.168.1.10",
                    "destination_ip": "8.8.8.8"
                },
                transport_header={
                    "source_port": 53000,
                    "destination_port": 53
                },
                payload=b"DNS DATA"
            ),

            Packet(
                number=4,
                timestamp=1003.0,
                raw_data=bytes(64),
                ip_header={
                    "protocol_name": "UDP",
                    "source_ip": "192.168.1.10",
                    "destination_ip": "192.168.1.1"
                },
                transport_header={
                    "source_port": 53001,
                    "destination_port": 53
                },
                payload=b""
            ),

            Packet(
                number=5,
                timestamp=1004.0,
                raw_data=bytes(40),
                ip_header={
                    "protocol_name": "OTHER",
                    "source_ip": "10.0.0.1",
                    "destination_ip": "10.0.0.2"
                }
            )
        ]

    def test_filter_tcp(self):

        result = filter_packets(
            self.packets,
            protocol="TCP"
        )

        self.assertEqual(len(result), 2)

    def test_filter_udp(self):

        result = filter_packets(
            self.packets,
            protocol="UDP"
        )

        self.assertEqual(len(result), 2)

    def test_protocol_case_insensitive(self):

        result = filter_packets(
            self.packets,
            protocol="tcp"
        )

        self.assertEqual(len(result), 2)

    def test_filter_source_ip(self):

        result = filter_packets(
            self.packets,
            source_ip="192.168.1.10"
        )

        self.assertEqual(len(result), 3)

    def test_filter_destination_ip(self):

        result = filter_packets(
            self.packets,
            destination_ip="192.168.1.20"
        )

        self.assertEqual(len(result), 1)

        self.assertEqual(result[0].number, 1)

    def test_filter_source_port(self):

        result = filter_packets(
            self.packets,
            source_port=49152
        )

        self.assertEqual(len(result), 1)

    def test_filter_destination_port(self):

        result = filter_packets(
            self.packets,
            destination_port=53
        )

        self.assertEqual(len(result), 2)

    def test_combined_filters(self):

        result = filter_packets(
            self.packets,
            protocol="TCP",
            source_ip="192.168.1.10",
            destination_ip="192.168.1.20",
            destination_port=8080
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].number, 1)

    def test_no_filters(self):

        result = filter_packets(self.packets)

        self.assertEqual(len(result), 5)

    def test_no_matching_packets(self):

        result = filter_packets(
            self.packets,
            destination_port=9999
        )

        self.assertEqual(len(result), 0)

    def test_invalid_protocol(self):

        with self.assertRaises(ValueError):
            filter_packets(self.packets, protocol="ICMP")

    def test_invalid_ip(self):

        with self.assertRaises(ValueError):
            filter_packets(self.packets, source_ip="999.999.999.999")

    def test_ipv6_not_supported(self):

        with self.assertRaises(ValueError):
            filter_packets(self.packets, source_ip="2001:db8::1")

    def test_invalid_port(self):

        with self.assertRaises(ValueError):
            filter_packets(self.packets, destination_port=70000)

    def test_negative_port(self):

        with self.assertRaises(ValueError):
            filter_packets(self.packets, source_port=-1)


if __name__ == "__main__":
    unittest.main()
