from packet_analyzer.ip_parser import parse_ipv4
from packet_analyzer.tcp_parser import parse_tcp
from packet_analyzer.udp_parser import parse_udp

def parse_packet(packet):

    ipv4_info = parse_ipv4(packet)
    header_length =ipv4_info["header_length"]
    total_length =ipv4_info["total_length"]
    ip_payload=packet[header_length:min(len(packet),total_length)]
    ip_payload_length=total_length-header_length

    result={
        "ip":ipv4_info,
        "transport":None
    }

    if(ipv4_info["fragment_offset"]!=0):
        result["transport"]={"protocol":"FRAGMENT","payload":ip_payload}
        return result

    if ipv4_info["protocol"] == 6:
        transport_info = parse_tcp(ip_payload,ip_payload_length=ip_payload_length)
        result["transport"]={"protocol":"TCP"}
        for key ,value in transport_info.items():
            result["transport"][key]=value

    elif ipv4_info["protocol"] == 17:
        transport_info = parse_udp(ip_payload,payload_length=ip_payload_length,frag=ipv4_info["is_fragmented"])
        result["transport"]={"protocol":"UDP"}
        for key ,value in transport_info.items():
            result["transport"][key]=value
    else:
        result["transport"]={"protocol":ipv4_info["protocol_name"],"payload":ip_payload}
    return result


