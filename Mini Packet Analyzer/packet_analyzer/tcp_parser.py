import struct

def parse_tcp(tcp_segment, ip_payload_length=None):
    if len(tcp_segment) < 20:
        raise ValueError("TCP segment is too small")

    source_port, destination_port = struct.unpack("!HH", tcp_segment[0:4])

    sequence_number, acknowledgment_number = struct.unpack("!II", tcp_segment[4:12])

    offset_reserved_ns = tcp_segment[12]

    data_offset = (offset_reserved_ns >> 4) & 0x0F
    header_length = data_offset * 4

    reserved = (offset_reserved_ns >> 1) & 0x07

    if reserved != 0:
        raise ValueError("TCP bits must be zero")

    ns_flag = offset_reserved_ns & 0x01

    if header_length < 20 or header_length > 60:
        raise ValueError("Invalid TCP header length")

    if len(tcp_segment) < header_length:
        raise ValueError("Incomplete TCP header")

    flag_byte = tcp_segment[13]

    flag_names = {
        0x80: "CWR",
        0x40: "ECE",
        0x20: "URG",
        0x10: "ACK",
        0x08: "PSH",
        0x04: "RST",
        0x02: "SYN",
        0x01: "FIN"
    }

    flags = []

    if ns_flag:
        flags.append("NS")

    for flag_value, flag_name in flag_names.items():
        if flag_byte & flag_value:
            flags.append(flag_name)

    window_size = struct.unpack("!H", tcp_segment[14:16])[0]

    checksum = struct.unpack("!H", tcp_segment[16:18])[0]

    urgent_pointer = struct.unpack("!H", tcp_segment[18:20])[0]

    options = tcp_segment[20:header_length]

    payload = tcp_segment[header_length:]

    captured_payload_length = len(payload)

    if ip_payload_length is None:
        ip_payload_length = len(tcp_segment)

    if ip_payload_length < header_length:
        raise ValueError("IP payload length is smaller than TCP header length")

    declared_payload_length  = ip_payload_length - header_length

    is_truncated = len(tcp_segment) < ip_payload_length

    if captured_payload_length > declared_payload_length:
        raise ValueError("Captured TCP data exceeds declared IP payload length")

    return {
        "source_port": source_port,
        "destination_port": destination_port,
        "sequence_number": sequence_number,
        "acknowledgment_number": acknowledgment_number,
        "header_length": header_length,
        "reserved": reserved,
        "flags": flags,
        "window_size": window_size,
        "checksum": checksum,
        "urgent_pointer": urgent_pointer,
        "options": options,
        "payload": payload,
        "payload_length": declared_payload_length,
        "captured_payload_length": captured_payload_length,
        "is_truncated": is_truncated
    }