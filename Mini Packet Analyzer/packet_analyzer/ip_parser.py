import struct
import ipaddress

def parse_ipv4(packet):

    if len(packet) < 20:
        raise ValueError("Packet is too small to conatin an IPv4 header")

    first_byte = packet[0]

    version = first_byte >> 4
    ihl = first_byte & 0x0F

    header_length = ihl * 4

    if version != 4:
        raise ValueError("Invalid IP version: expected IPv4")

    if header_length < 20:
        raise ValueError("Invalid IPv4 header length")

    if len(packet) < header_length:
        raise ValueError("Incomplete IPv4 header")

    total_length = struct.unpack("!H", packet[2:4])[0]

    if total_length < header_length:
        raise ValueError("IP total length is smaller than header length")

    identification = struct.unpack("!H", packet[4:6])[0]

    flags_fragment = struct.unpack("!H", packet[6:8])[0]

    flags = (flags_fragment >> 13) &0x07
    fragment_offset = flags_fragment & 0x1FFF

    ttl = packet[8]
    protocol = packet[9]

    checksum = struct.unpack("!H", packet[10:12])[0]

    source_ip = str(ipaddress.IPv4Address(packet[12:16]))
    destination_ip = str(ipaddress.IPv4Address(packet[16:20]))

    protocol_names = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }

    protocol_name = protocol_names.get(protocol, "OTHER")

    flag_names = []

    if flags & 0b010:
        flag_names.append("DF")

    if flags & 0b001:
        flag_names.append("MF")

    captured_length = len(packet)

    return {
        "version": version,
        "header_length": header_length,
        "total_length": total_length,
        "identification": identification,
        "ttl": ttl,
        "protocol": protocol,
        "protocol_name": protocol_name,
        "checksum": checksum,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "flags": flag_names,
        "fragment_offset": fragment_offset,
        "is_fragmented": fragment_offset != 0 or bool(flags & 0b001),
        "captured_length": captured_length,
        "is_truncated": captured_length < total_length
    }