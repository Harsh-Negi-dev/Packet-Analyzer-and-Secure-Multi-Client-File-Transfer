from packet_analyzer.capture_windows import capture_packets

packets = capture_packets(packet_count=10)

for packet in packets:
    print(
        "Timestamp:", packet["timestamp"],
        "Length:", packet["length"]
    )