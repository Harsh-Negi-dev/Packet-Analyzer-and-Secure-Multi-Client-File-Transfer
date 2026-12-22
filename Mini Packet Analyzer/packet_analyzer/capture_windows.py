
import ctypes as ct
import libpcap


libpcap.config(LIBPCAP="npcap")


SNAPLEN = 65535
TIMEOUT_MS = 1000

ETHERNET = libpcap.DLT_EN10MB

IPV4 = 0x0800
VLAN_TYPES = (0x8100, 0x88A8, 0x9100)


def get_interfaces():
    devices = ct.POINTER(libpcap.pcap_if_t)()
    errbuf = ct.create_string_buffer(libpcap.PCAP_ERRBUF_SIZE)

    result = libpcap.findalldevs(
        ct.byref(devices),
        errbuf
    )

    if result != 0:
        error = errbuf.value.decode(errors="replace")
        raise RuntimeError("Could not list interfaces: " + error)

    interfaces = []

    try:
        current = devices

        while current:
            device = current.contents

            name = device.name.decode(errors="replace")

            description = (
                device.description.decode(errors="replace")
                if device.description
                else "No description"
            )

            interfaces.append({
                "name": name,
                "description": description
            })

            current = device.next

    finally:
        if devices:
            libpcap.freealldevs(devices)

    return interfaces

def select_interface():
    interfaces = get_interfaces()

    if not interfaces:
        raise RuntimeError("No network interfaces found.")

    print("\nAvailable Network Interfaces:")

    for index, device in enumerate(interfaces, start=1):
        print(f"{index}. {device['description']}")
        print(f"Name: {device['name']}")

    while True:
        try:
            choice = int(input("\nSelect interface number: "))

            if 1 <= choice <= len(interfaces):
                selected = interfaces[choice - 1]
                return selected["name"]

            print("Invalid selection. Choose an available number.")

        except ValueError:
            print("Please enter a valid number.")

def extract_ipv4_packet(frame, datalink):

    if datalink != ETHERNET:
        raise ValueError(
            "Unsupported datalink type: " + str(datalink)
        )

    if len(frame) < 14:
        return None

    offset = 14

    ether_type = int.from_bytes(
        frame[12:14],
        byteorder="big"
    )

    while ether_type in VLAN_TYPES:

        if len(frame) < offset + 4:
            return None

        ether_type = int.from_bytes(
            frame[offset + 2:offset + 4],
            byteorder="big"
        )

        offset += 4

    if ether_type != IPV4:
        return None

    ip_packet = frame[offset:]

    if len(ip_packet) < 20:
        return None

    version = ip_packet[0] >> 4
    header_length = (ip_packet[0] & 0x0F) * 4

    if version != 4 or header_length < 20:
        return None

    if len(ip_packet) < header_length:
        return None

    total_length = int.from_bytes(
        ip_packet[2:4],
        byteorder="big"
    )

    if total_length < header_length:
        return None

    if len(ip_packet) >= total_length:
        ip_packet = ip_packet[:total_length]

    return ip_packet


def capture_packets(packet_count=10, interface=None, timeout_ms=TIMEOUT_MS):

    if packet_count < 1:
        raise ValueError("packet_count must be at least 1")

    if interface is None:
        interface = select_interface()

    interface_bytes = interface.encode("utf-8")

    errbuf = ct.create_string_buffer(libpcap.PCAP_ERRBUF_SIZE)

    capture = libpcap.open_live(
        interface_bytes,
        SNAPLEN,
        0,          
        timeout_ms,
        errbuf
    )

    if not capture:
        error = errbuf.value.decode(errors="replace")
        raise RuntimeError("Could not open interface: " + error)

    packets = []

    try:
        datalink = libpcap.datalink(capture)

        if datalink != ETHERNET:
            raise RuntimeError(
                "Unsupported datalink type: " + str(datalink)
            )

        consecutive_timeouts = 0
        max_timeouts = 10

        print("Capturing packets...")
        print("Interface:", interface)

        while len(packets) < packet_count:

            header = ct.POINTER(libpcap.pkthdr)()
            packet_data = ct.POINTER(ct.c_ubyte)()

            result = libpcap.next_ex(
                capture,
                ct.byref(header),
                ct.byref(packet_data)
            )

            if result == 0:
                consecutive_timeouts += 1

                if consecutive_timeouts >= max_timeouts:
                    print("Capture stopped: no packets received.")
                    break

                continue

            if result == -2:
                break

            if result == -1:
                error = libpcap.geterr(capture)
                if error:
                    error = error.decode(errors="replace")
                raise RuntimeError("Capture error: " + str(error))

            if result != 1:
                continue

            consecutive_timeouts = 0

            packet_header = header.contents

            captured_frame_length = packet_header.caplen
            original_frame_length = packet_header.len

            frame = ct.string_at(
                packet_data,
                captured_frame_length
            )

            ipv4_packet = extract_ipv4_packet(frame, datalink)

            if ipv4_packet is None:
                continue

            timestamp = (
                packet_header.ts.tv_sec
                + packet_header.ts.tv_usec / 1_000_000
            )

            ip_header_length = len(frame) - len(ipv4_packet)

            packets.append({
                "timestamp": timestamp,
                "data": ipv4_packet,
                "length": len(ipv4_packet),
                "captured_length": len(ipv4_packet),
                "wire_length": max(
                    0,
                    original_frame_length - ip_header_length
                )
            })

            print(f"Captured IPv4 packet {len(packets)}: " f"{len(ipv4_packet)} bytes")
    finally:
        libpcap.close(capture)

    print(f"\nTotal IPv4 packets captured: {len(packets)}")

    return packets
