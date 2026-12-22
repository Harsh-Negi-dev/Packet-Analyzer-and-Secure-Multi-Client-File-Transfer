import ctypes
import ctypes.util

libpcap_path = ctypes.util.find_library('pcap')
if not libpcap_path:
    raise OSError("libpcap library not found.")
pcap=ctypes.CDLL(libpcap_path)

class Timeval(ctypes.Structure):
    _fields_= [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_int)]

class PcapPkthdr(ctypes.Structure):
    _fields_ = [("ts", Timeval), ("caplen", ctypes.c_uint), ("len", ctypes.c_uint)]

pcap.pcap_open_live.restype = ctypes.c_void_p
pcap.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
pcap.pcap_next_ex.restype = ctypes.c_int
pcap.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(PcapPkthdr)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
pcap.pcap_geterr.restype = ctypes.c_char_p
pcap.pcap_geterr.argtypes = [ctypes.c_void_p]
pcap.pcap_close.restype = None
pcap.pcap_close.argtypes = [ctypes.c_void_p]
pcap.pcap_datalink.restype = ctypes.c_int
pcap.pcap_datalink.argtypes =[ctypes.c_void_p]

def extract_ipv4(ethernet_frame):
    if(len(ethernet_frame)<14):
        return None
    ethtype=int.from_bytes(ethernet_frame[12:14],"big")
    if(ethtype!=0x0800):
        return None
    return ethernet_frame[14:]

def capture_packets(packet_count=10, interface="en0"):
    if packet_count <= 0:
        raise ValueError("packet_count must be positive")
    packets=[]
    err_buffer=ctypes.create_string_buffer(256)
    handle=pcap.pcap_open_live(interface.encode("utf-8"), 65535,0, 1000, err_buffer)
    if not handle:
        raise OSError("Error opening device: " + err_buffer.value.decode("utf-8"))


    try:
        link=pcap.pcap_datalink(handle)
        if(link==-1):
            raise OSError("Error getting link type: " + pcap.pcap_geterr(handle).decode("utf-8"))
        if(link!=1):
            raise ValueError("Unsupported link type: " + str(link))
        print("Link Type: ",link)
        header = ctypes.POINTER(PcapPkthdr)()
        packet_data = ctypes.POINTER(ctypes.c_ubyte)()
        while len(packets) < packet_count:
            result=pcap.pcap_next_ex(handle, ctypes.byref(header), ctypes.byref(packet_data))
            if result==0:
                continue
            elif result==-1:
                raise OSError("Error capturing packet: " + pcap.pcap_geterr(handle).decode("utf-8"))
            elif result==1:
                packet_header=header.contents
                raw_data=ctypes.string_at(packet_data, packet_header.caplen)
                ipv4_packet=extract_ipv4(raw_data)
                if ipv4_packet is None:
                    continue
                timestamp=packet_header.ts.tv_sec + packet_header.ts.tv_usec /1000000
                packets.append({"timestamp":timestamp,"data":ipv4_packet})
            elif result==-2:
                break

    finally:
        pcap.pcap_close(handle)

    return packets
