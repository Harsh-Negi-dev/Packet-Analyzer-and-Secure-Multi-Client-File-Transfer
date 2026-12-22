
import unittest
from io import StringIO
from contextlib import redirect_stdout

from packet_analyzer.models import Packet

from packet_analyzer.display import (format_timestamp, display_packet_summary, display_packet_details, display_payload)

class TestPacketDisplay(unittest.TestCase):

    def setUp(self):

        self.packet = Packet(
            number=1,
            timestamp=1000.123,
            raw_data=bytes(92),

            ip_header={
                "version": 4,
                "header_length": 20,
                "total_length": 92,
                "ttl": 64,
                "protocol": 6,
                "protocol_name": "TCP",
                "checksum": 0xABCD,
                "source_ip": "192.168.1.10",
                "destination_ip": "192.168.1.20",
                "identification": 1234,
                "flags": [],
                "fragment_offset": 0
            },

            transport_header={
                "source_port": 49152,
                "destination_port": 8080,
                "sequence_number": 105482,
                "acknowledgment_number": 208713,
                "header_length": 20,
                "flags": ["PSH", "ACK"],
                "window_size": 65535,
                "checksum": 0x2E81,
                "urgent_pointer": 0,
                "payload_length": 12
            },

            payload=b"HELLO SERVER"
        )

    def capture_output(self, function, *args):

        output = StringIO()

        with redirect_stdout(output):
            function(*args)

        return output.getvalue()

    def test_timestamp_format(self):

        result = format_timestamp(1000.123)

        self.assertRegex(result, r"^\d{2}:\d{2}:\d{2}\.\d{3}$")

    def test_packet_summary(self):

        output = self.capture_output(
            display_packet_summary,
            [self.packet]
        )

        self.assertIn("PACKET SUMMARY", output)
        self.assertIn("192.168.1.10", output)
        self.assertIn("192.168.1.20", output)
        self.assertIn("TCP", output)
        self.assertIn("8080", output)

    def test_empty_packet_summary(self):

        output = self.capture_output(
            display_packet_summary,
            []
        )

        self.assertIn("No packets available", output)

    def test_packet_details(self):

        output = self.capture_output(display_packet_details, self.packet)

        self.assertIn("PACKET DETAILS", output)
        self.assertIn("IP HEADER", output)
        self.assertIn("TCP HEADER", output)

        self.assertIn("192.168.1.10", output)
        self.assertIn("49152", output)
        self.assertIn("105482", output)

        self.assertIn("HELLO SERVER", output)

    def test_empty_payload(self):

        output = self.capture_output(
            display_payload,
            b""
        )

        self.assertIn("Payload: Empty", output)
        self.assertIn("0 bytes", output)

    def test_hexadecimal_payload(self):

        output = self.capture_output(
            display_payload,
            b"HELLO"
        )

        self.assertIn("48 45 4C 4C 4F", output)
        self.assertIn("HELLO", output)

    def test_binary_payload(self):

        output = self.capture_output(
            display_payload,
            bytes([0, 1, 2, 65, 66])
        )

        self.assertIn("41 42", output)


if __name__ == "__main__":
    unittest.main()
