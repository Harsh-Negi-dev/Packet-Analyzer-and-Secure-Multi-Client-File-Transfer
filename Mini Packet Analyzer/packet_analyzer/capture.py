import platform

def get_capture():
    os=platform.system()
    if os=="Darwin":
        from packet_analyzer.capture_macos import capture_packets
        return capture_packets
    elif os=="Windows":
        from packet_analyzer.capture_windows import capture_packets
        return capture_packets
    else:
        raise OSError("Unsupported os: "+os)

def start_capture(packet_count=10):
    capture_packets=get_capture()
    return capture_packets(packet_count)