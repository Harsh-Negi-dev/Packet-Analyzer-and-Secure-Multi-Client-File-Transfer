import ctypes as ct
import libpcap

libpcap.config(LIBPCAP="npcap")

devices = ct.POINTER(libpcap.pcap_if_t)()
errbuf = ct.create_string_buffer(libpcap.PCAP_ERRBUF_SIZE)

result = libpcap.findalldevs(ct.byref(devices), errbuf)

if result != 0:
    print("Error:", errbuf.value.decode(errors="replace"))
else:
    print("Available network interfaces:\n")

    current = devices
    number = 1

    while current:
        device = current.contents

        name = device.name.decode(errors="replace")
        description = (
            device.description.decode(errors="replace")
            if device.description else "No description"
        )

        print(f"{number}. {description}")
        print(f"   Name: {name}\n")

        current = device.next
        number += 1

    libpcap.freealldevs(devices)