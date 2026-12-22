
import socket
import ssl
import hashlib
import os
import getpass
import secrets

HOST = "127.0.0.1"
PORT = 6767
CHUNK_SIZE = 64 * 1024

def calculate_digest(data):
    return hashlib.sha256(data).hexdigest()

def receive_line(conn, buffer=b""):
    while b"\n" not in buffer:
        data = conn.recv(1024)
        if not data:
            raise ConnectionError("Server disconnected.")
        buffer += data
    line, buffer = buffer.split(b"\n", 1)
    return line.decode().strip(), buffer

username = input("Username: ").strip()
password = getpass.getpass("Password: ")

tls_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH,cafile="certs/server.crt")
tls_context.minimum_version = ssl.TLSVersion.TLSv1_2

original_data = b"This file will be modified before transmission.\n"
original_digest = calculate_digest(original_data)

tampered_data = bytearray(original_data)
tampered_data[0] ^= 1
tampered_data = bytes(tampered_data)

filename = "integrity_test_" + secrets.token_hex(4) + ".bin"

with socket.create_connection((HOST, PORT)) as raw_socket:
    with tls_context.wrap_socket(raw_socket, server_hostname="localhost") as conn:
        conn.sendall(f"LOGIN {username} {password}\n".encode())
        response, buffer = receive_line(conn)
        print("Login response:", response)
        if response != "LOGIN OK":
            print("Test stopped because authentication failed.")
            raise SystemExit(1)
        header = (f"UPLOAD {filename} {len(tampered_data)} " f"{original_digest}\n")
        conn.sendall(header.encode())
        response, buffer = receive_line(conn)
        print("Upload preparation response:", response)
        if response != "UPLOAD READY":
            print("Test could not start the upload.")
            raise SystemExit(1)
        conn.sendall(tampered_data)
        response, buffer = receive_line(conn)
        print("Server integrity response:", response)
        if response == "ERROR DIGEST MISMATCH":
            print("PASS: Server rejected the modified file.")
        else:
            print("FAIL: Server did not return the expected integrity error.")
        conn.sendall(b"LOGOUT\n")