import datetime
import binascii

def bytes_to_hex(data):
    return binascii.hexlify(data).decode("utf-8")

def format_payload(payload):
    if not payload:
        return "No payload"
    result=""
    for byte in payload:
        result+=f"{byte:02x} "
    return result.strip()

def get_protocol_name(protocol_number):
    if protocol_number == 6:
        return "TCP"
    elif protocol_number == 17:
        return "UDP"
    else:
        return "OTHER"
def get_timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")