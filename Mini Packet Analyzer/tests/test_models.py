
import unittest

from packet_analyzer.models import Packet


class TestPacketModel(unittest.TestCase):

    def test_tcp_packet(self):

        packet = Packet(
            number=1,
            timestamp=1234567890.5,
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
        )

        self.assertEqual(packet.number, 1)
        self.assertEqual(packet.protocol, "TCP")
        self.assertEqual(packet.captured_length, 92)

        self.assertEqual(packet.source_ip, "192.168.1.10")
        self.assertEqual(packet.destination_ip, "192.168.1.20")

        self.assertEqual(packet.source_port, 49152)
        self.assertEqual(packet.destination_port, 8080)

    def test_packet_without_transport_header(self):

        packet = Packet(
            number=2,
            timestamp=1234567890.5,
            raw_data=bytes(40),

            ip_header={
                "protocol_name": "OTHER",
                "source_ip": "10.0.0.1",
                "destination_ip": "10.0.0.2"
            }
        )

        self.assertIsNone(packet.source_port)
        self.assertIsNone(packet.destination_port)

        self.assertEqual(packet.protocol, "OTHER")

    def test_packet_payload(self):

        packet = Packet(
            number=3,
            timestamp=1234567890.5,
            raw_data=bytes(30),
            ip_header={},
            payload=b"HELLO"
        )

        self.assertEqual(packet.payload, b"HELLO")
        self.assertEqual(packet.captured_length, 30)


if __name__ == "__main__":
    unittest.main()
