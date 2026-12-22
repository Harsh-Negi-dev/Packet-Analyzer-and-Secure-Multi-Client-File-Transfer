import socket
import threading
import queue
import os
import ssl
import hashlib
import hmac
import getpass

HOST = "127.0.0.1"
PORT = 6767
CHUNK_SIZE = 64 * 1024
CLIENT_STORAGE = "client_downloads"

os.makedirs(CLIENT_STORAGE, exist_ok=True)

def calculate_digest(file_path):
    digest = hashlib.sha256()
    with open(file_path, "rb") as file:
        while True:
            data = file.read(CHUNK_SIZE)
            if not data:
                break
            digest.update(data)
    return digest.hexdigest()

def recv_line(conn, buffer):
    while b"\n" not in buffer:
        data = conn.recv(1024)
        if not data:
            return None, buffer
        buffer += data
    line, buffer = buffer.split(b"\n", 1)
    return line.decode().strip(), buffer

def receive_file(conn, buffer, file_size, destination):
    bytes_remaining = file_size
    try:
        with open(destination, "wb") as file:
            if buffer:
                chunk = buffer[:bytes_remaining]
                file.write(chunk)
                bytes_remaining -= len(chunk)
                buffer = buffer[len(chunk):]
            while bytes_remaining > 0:
                data = conn.recv(min(CHUNK_SIZE, bytes_remaining))
                if not data:
                    return None, False
                file.write(data)
                bytes_remaining -= len(data)
        return buffer, True
    except OSError:
        return buffer, False

tls_context = ssl.create_default_context(
    ssl.Purpose.SERVER_AUTH,
    cafile= "certs/server.crt"
)
tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
raw_socket = socket.create_connection((HOST, PORT))
client_socket = tls_context.wrap_socket(
    raw_socket, server_hostname= "localhost"
)

print("Connected to Server")
buffer = b""
response_queue = queue.Queue()

def receive_messages():
    global buffer
    while True:
        message, buffer = recv_line(client_socket, buffer)
        if message is None:
            print("\nServer disconnected")
            response_queue.put(None)
            break
        if message.startswith("MESSAGE "):
            print(f"\n{message}")
        elif message == "BROADCAST OK":
            response_queue.put(message)
        elif message.startswith("BROADCAST "):
            print(f"\n{message}")
        elif message.startswith("DOWNLOAD READY "):
            parts = message.split(maxsplit=4)
            if len(parts) != 5:
                print("\nInvalid download response.")
                continue
            filename = parts[2]
            try:
                file_size = int(parts[3])
            except ValueError:
                print("\nInvalid download size.")
                continue
            expected_digest = parts[4]
            if (len(expected_digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected_digest)):
                print("\nInvalid download digest.")
                continue
            safe_filename = os.path.basename(filename)
            destination = os.path.join(CLIENT_STORAGE, safe_filename)
            print(f"\nDownloading {filename} " f"({file_size} bytes...)")
            buffer, success = receive_file(client_socket, buffer, file_size, destination)
            if not success:
                print("\nDownload failed.")
                response_queue.put(None)
                break
            actual_digest = calculate_digest(destination)
            if not hmac.compare_digest(actual_digest, expected_digest.lower()):
                os.remove(destination)
                print("Download failed: SHA-256 digest mismatch")
                continue
            print(f"Downloaded {file_size} bytes " f"to {destination}")
            print("SHA-256 integrity verification successful")
        elif message.startswith("FILE INCOMING "):
            parts = message.split(maxsplit=4)
            if len(parts) != 5:
                print("\nInvalid incoming file message.")
                continue
            sender = parts[2]
            file_info = parts[3]
            remaining_info = parts[4].split(maxsplit=1)
            filename = file_info
            if len(remaining_info) != 2:
                print("\nInvalid incoming file metadata.")
                continue
            try:
                file_size = int(remaining_info[0])
            except ValueError:
                print("\nInvalid incoming file size.")
                continue
            expected_digest = remaining_info[1]
            if (len(expected_digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected_digest)):
                print("\nInvalid incoming file digest.")
                continue
            safe_filename = os.path.basename(filename)
            destination = os.path.join(CLIENT_STORAGE, safe_filename)
            print(f"\nIncoming file from {sender}: " f"{filename} ({file_size} bytes)")
            buffer, success = receive_file(client_socket, buffer, file_size, destination)
            if not success:
                print("\nIncoming file transfer failed.")
                response_queue.put(None)
                break
            actual_digest = calculate_digest(destination)
            if not hmac.compare_digest(actual_digest, expected_digest.lower()):
                os.remove(destination)
                client_socket.sendall(b"FILE VERIFY FAIL\n")
                print("\nIncoming file failed SHA-256 verification.")
                continue
            client_socket.sendall(b"FILE VERIFY OK\n")
            print(f"Received {file_size} bytes from {sender}")
            print(f"Saved to {destination}")
            print("SHA-256 integrity verification successful.")
        elif message == "FILE RECEIVED":
            print("\nSERVER: FILE RECEIVED")
        else:
            response_queue.put(message)

receiver_thread = threading.Thread(target=receive_messages, daemon=True)
receiver_thread.start()

while True:
    command = input(">> ")
    if not command:
        continue
    parts = command.split(maxsplit = 1)
    command_name = parts[0].upper()
    if command_name == "LOGIN":
        parts = command.split()
        if len(parts) != 2:
            print("Usage: LOGIN <username>")
            print("The password will be prompted separately.")
            continue
        username = parts[1]
        password = getpass.getpass("Password: ")
        client_socket.sendall(f"LOGIN {username} {password}\n".encode())
        response = response_queue.get()
        if response is None:
            print("Server disconnected.")
            break
        print(f"SERVER: {response}")
    elif command_name == "DOWNLOAD":
        parts = command.split(maxsplit=1)
        if len(parts) != 2:
            print("Usage: DOWNLOAD <filename>")
            continue
        filename = parts[1]
        client_socket.sendall(f"DOWNLOAD {filename}\n".encode())
        response = response_queue.get()
        if response is None:
            print("Server disconnected.")
            break
        print(f"SERVER: {response}")
    elif command_name == "UPLOAD":
        if len(parts) != 2:
            print("Usage: UPLOAD <file_path>")
            continue
        file_path = parts[1]
        if not os.path.isfile(file_path):
            print("File not found.")
            continue
        filename = os.path.basename(file_path)
        file_size = os.path.getsize(file_path)
        file_digest = calculate_digest(file_path)
        upload_command = (f"UPLOAD {filename} {file_size} {file_digest}\n")
        client_socket.sendall(upload_command.encode())
        response = response_queue.get()
        if response is None:
            print("Server disconnected")
            break
        if response != "UPLOAD READY":
            print(f"SERVER: {response}")
            continue
        print(f"Uploading {filename} " f"({file_size} bytes)...")
        bytes_sent = 0
        with open(file_path, "rb") as file:
            while True:
                data = file.read(CHUNK_SIZE)
                if not data:
                    break
                client_socket.sendall(data)
                bytes_sent += len(data)
        print(f"Sent {bytes_sent} bytes")
        response = response_queue.get()
        if response is None:
            print("Server disconnected.")
            break
        print(f"SERVER: {response}")
    elif command_name == "SEND":
        parts = command.split(maxsplit=2)
        if len(parts) != 3:
            print("Usage: SEND <username> <filename>")
            continue
        recipient = parts[1]
        filename = parts[2]
        send_command = f"SEND {recipient} {filename}\n"
        client_socket.sendall(send_command.encode())
        response = response_queue.get()
        if response is None:
            print("Server disconnected.")
            break
        if response != "SEND READY":
            print(f"SERVER: {response}")
            continue
        print(f"Sending {filename} to {recipient}...")
        response = response_queue.get()
        if response is None:
            print("Server disconnected.")
            break
        print(f"SERVER: {response}")
    else:
        client_socket.sendall((command + "\n").encode())
        response = response_queue.get()
        if response is None:
            print("Server disconnected.")
            break
        print(f"SERVER: {response}")
        if command_name == "LOGOUT":
            if response == "LOGOUT OK":
                break
    
client_socket.close()