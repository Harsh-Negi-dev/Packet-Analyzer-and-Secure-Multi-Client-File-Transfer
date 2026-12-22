import ipaddress

def validate_ip(ip):
    try:
        address = ipaddress.ip_address(ip)
        if address.version != 4:
            raise ValueError("Only IPv4 addresses are supported")
    except ValueError:
        raise ValueError("Invalid IPv4  address: " + str(ip))
    return str(address)

def validate_port(port):
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Port must be an integer")
    if port < 0 or port > 65535:
        raise ValueError("Port must be between 0 and 65535")
    return port

def filter_packets(packets, protocol=None, source_ip=None, destination_ip=None, source_port=None, destination_port=None):
    if protocol is not None:
        protocol = protocol.upper()
        if protocol not in ("TCP", "UDP"):
            raise ValueError("Protocol must be TCP or UDP")

    if source_ip is not None:
        source_ip = validate_ip(source_ip)

    if destination_ip is not None:
        destination_ip = validate_ip(destination_ip)

    if source_port is not None:
        source_port = validate_port(source_port)

    if destination_port is not None:
        destination_port = validate_port(destination_port)

    filtered_packets = []

    for packet in packets:
        if protocol is not None:
            if packet.protocol != protocol:
                continue

        if source_ip is not None:
            if packet.source_ip != source_ip:
                continue

        if destination_ip is not None:
            if packet.destination_ip != destination_ip:
                continue

        if source_port is not None:
            if packet.source_port != source_port:
                continue

        if destination_port is not None:
            if packet.destination_port != destination_port:
                continue

        filtered_packets.append(packet)

    return filtered_packets