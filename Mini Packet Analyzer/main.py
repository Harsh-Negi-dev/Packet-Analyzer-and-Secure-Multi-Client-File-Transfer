from packet_analyzer.capture import start_capture
from packet_analyzer.parser import parse_packet
from packet_analyzer.models import Packet
from packet_analyzer.filters import filter_packets
from packet_analyzer.display import (display_packet_summary, display_packet_details)


def build_packets(packet_count):

    captured_packets = start_capture(packet_count)
    packets = []

    for number, captured in enumerate(captured_packets, start=1):

        raw_data = captured["data"]
        timestamp = captured["timestamp"]

        try:
            parsed = parse_packet(raw_data)

            ip_header = parsed["ip"]
            transport = parsed["transport"]

            transport_header = None
            payload = b""

            if transport is not None:
                protocol = transport.get("protocol")

                if protocol in ("TCP", "UDP"):
                    transport_header = {
                        key: value
                        for key, value in transport.items()
                        if key not in ("protocol", "payload")
                    }

                payload = transport.get("payload", b"")

            packet = Packet(
                number=number,
                timestamp=timestamp,
                raw_data=raw_data,
                ip_header=ip_header,
                transport_header=transport_header,
                payload=payload
            )

            packets.append(packet)

        except (ValueError, KeyError, TypeError) as error:
            print(
                f"Skipping malformed packet #{number}: {error}"
            )

    return packets


def show_packet_details(packets):

    if not packets:
        print("No packets available.")
        return

    try:
        number = int(input("Enter packet number: "))
    except ValueError:
        print("Please enter a valid number.")
        return

    for packet in packets:
        if packet.number == number:
            display_packet_details(packet)
            return

    print("Packet number not found.")


def apply_filters(packets):

    print("\nLeave a field empty to skip that filter.")

    protocol = input("Protocol (TCP/UDP): ").strip().upper()
    source_ip = input("Source IP: ").strip()
    destination_ip = input("Destination IP: ").strip()
    source_port = input("Source port: ").strip()
    destination_port = input("Destination port: ").strip()

    try:
        filtered = filter_packets(
            packets,
            protocol=protocol or None,
            source_ip=source_ip or None,
            destination_ip=destination_ip or None,
            source_port=int(source_port) if source_port else None,
            destination_port=int(destination_port)
            if destination_port else None
        )

    except ValueError as error:
        print("Invalid filter:", error)
        return

    print(f"\nMatching packets: {len(filtered)}")
    display_packet_summary(filtered)

    return filtered


def main():
    print("MINI PACKET ANALYZER")

    try:
        packet_count = int(input("Number of packets to capture: "))

        if packet_count < 1:
            print("Enter a number greater than zero.")
            return

        packets = build_packets(packet_count)

    except (ValueError, OSError, RuntimeError) as error:
        print("Capture error:", error)
        return

    print("\nCapture completed.")
    display_packet_summary(packets)

    while True:

        print("\nMENU")
        print("1. Display packet summary")
        print("2. Inspect a packet")
        print("3. Filter packets")
        print("4. Inspect a filtered packet")
        print("5. Exit")

        choice = input("Enter your choice: ").strip()

        if choice == "1":
            display_packet_summary(packets)

        elif choice == "2":
            show_packet_details(packets)

        elif choice == "3":
            filtered_packets = apply_filters(packets)

            if filtered_packets is not None:
                last_filtered = filtered_packets

        elif choice == "4":
            if "last_filtered" not in locals():
                print("Apply filters first.")
            else:
                show_packet_details(last_filtered)

        elif choice == "5":
            print("Exiting Mini Packet Analyzer.")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()
