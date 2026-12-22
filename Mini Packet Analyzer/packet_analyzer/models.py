from dataclasses import dataclass
from typing import Optional

@dataclass
class Packet:
    number: int
    timestamp: float
    raw_data: bytes

    ip_header: dict
    transport_header: Optional[dict] = None
    payload: bytes = b""

    @property
    def captured_length(self):
        return len(self.raw_data)

    @property
    def protocol(self):
        return self.ip_header.get("protocol_name", "OTHER")

    @property
    def source_ip(self):
        return self.ip_header.get("source_ip", "Unknown")

    @property
    def destination_ip(self):
        return self.ip_header.get("destination_ip", "Unknown")

    @property
    def source_port(self):
        if self.transport_header is None:
            return None
        return self.transport_header.get("source_port")

    @property
    def destination_port(self):
        if self.transport_header is None:
            return None
        return self.transport_header.get("destination_port")