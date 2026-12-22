
from datetime import datetime


def format_timestamp(timestamp):

    return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3]


def display_packet_summary(packets):

    print("PACKET SUMMARY")

    if not packets:
        print("No packets available.")
        return

    print(
        f"{'No.':<6}"
        f"{'Source IP':<19}"
        f"{'Destination IP':<19}"
        f"{'Protocol':<11}"
        f"{'Source Port':<14}"
        f"{'Dest Port':<12}"
        f"{'Length':<10}"
    )

    for packet in packets:

        source_port = packet.source_port
        destination_port = packet.destination_port

        if source_port is None:
            source_port = "-"

        if destination_port is None:
            destination_port = "-"

        print(
            f"{packet.number:<6}"
            f"{packet.source_ip:<19}"
            f"{packet.destination_ip:<19}"
            f"{packet.protocol:<11}"
            f"{str(source_port):<14}"
            f"{str(destination_port):<12}"
            f"{packet.captured_length:<10}"
        )

def display_ip_header(ip_header):

    print("\nIP HEADER")

    fields = [
        ("Version", "version"),
        ("Header Length", "header_length"),
        ("Total Length", "total_length"),
        ("TTL", "ttl"),
        ("Protocol", "protocol_name"),
        ("Header Checksum", "checksum"),
        ("Identification", "identification"),
        ("Flags", "flags"),
        ("Fragment Offset", "fragment_offset"),
        ("Source IP", "source_ip"),
        ("Destination IP", "destination_ip")
    ]

    for label, key in fields:

        value = ip_header.get(key, "N/A")

        if key == "header_length" and value != "N/A":
            value = str(value) + " bytes"

        elif key == "checksum" and value != "N/A":
            value = f"0x{value:04X}"

        print(f"{label:<22}: {value}")


def display_transport_header(protocol, transport_header):

    if transport_header is None:
        print("\nTRANSPORT HEADER")
        print("No TCP/UDP header available.")
        return

    print(f"\n{protocol} HEADER")

    if protocol == "TCP":

        fields = [
            ("Source Port", "source_port"),
            ("Destination Port", "destination_port"),
            ("Sequence Number", "sequence_number"),
            ("Acknowledgment", "acknowledgment_number"),
            ("Header Length", "header_length"),
            ("Flags", "flags"),
            ("Window Size", "window_size"),
            ("Checksum", "checksum"),
            ("Urgent Pointer", "urgent_pointer"),
            ("Payload Length", "payload_length")
        ]

    elif protocol == "UDP":

        fields = [
            ("Source Port", "source_port"),
            ("Destination Port", "destination_port"),
            ("UDP Length", "length"),
            ("Checksum", "checksum"),
            ("Payload Length", "payload_length")
        ]

    else:
        print("Unsupported transport protocol.")
        return

    for label, key in fields:

        value = transport_header.get(key, "N/A")

        if key == "header_length" and value != "N/A":
            value = str(value) + " bytes"

        elif key == "checksum" and value != "N/A":
            value = f"0x{value:04X}"

        elif key == "flags" and isinstance(value, list):
            value = ", ".join(value) if value else "None"

        print(f"{label:<22}: {value}")


def display_payload(payload):

    print("\nPAYLOAD")

    if not payload:
        print("Payload: Empty")
        print("Payload Length: 0 bytes")
        return

    print(f"Payload Length: {len(payload)} bytes")

    print("\nHex:")

    for i in range(0, len(payload), 16):

        chunk = payload[i:i + 16]

        hex_values = " ".join(f"{byte:02X}" for byte in chunk)

        print(hex_values)

    print("\nText:")

    decoded_text = payload.decode("utf-8", errors="replace")

    readable_text = ""

    for character in decoded_text:

        if character.isprintable():
            readable_text += character

        else:
            readable_text += "."

    print(readable_text)

def display_packet_details(packet):

    print("PACKET DETAILS")

    print(f"\nPacket Number: {packet.number}")
    print(f"Timestamp: {format_timestamp(packet.timestamp)}")
    print(f"Packet Length: {packet.captured_length} bytes")

    display_ip_header(packet.ip_header)

    display_transport_header(packet.protocol, packet.transport_header)

    display_payload(packet.payload)