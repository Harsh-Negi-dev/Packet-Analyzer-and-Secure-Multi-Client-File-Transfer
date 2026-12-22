import socket
import threading
import os
import hashlib
import hmac
import json
import ssl

HOST = "127.0.0.1"
PORT = 6767

SERVER_STORAGE = "server_files"
CHUNK_SIZE = 64 * 1024

with open("users.json", "r") as file:
    USERS = json.load(file)

def password_matches(password, stored):
    salt_text, expected_hash = stored.split("$", 1)
    salt = bytes.fromhex(salt_text)
    actual_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        200000
    ).hex()
    return hmac.compare_digest(actual_hash, expected_hash)

active_users = {}
send_locks = {}
pending_verifications = {}
lock = threading.Lock()

os.makedirs(SERVER_STORAGE, exist_ok=True)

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

def send_response(conn, message):
    data = (message + "\n").encode()
    with lock:
        send_lock = send_locks.get(conn)
    if send_lock is not None:
        with send_lock:
            conn.sendall(data)
    else:
        conn.sendall(data)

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

def send_file(conn, filename):
    send_lock = None
    with lock:
        send_lock = send_locks.get(conn)
    if send_lock is None:
        send_lock = threading.Lock()
    with send_lock:
        with open(filename, "rb") as file:
            while True:
                data = file.read(CHUNK_SIZE)
                if not data:
                    break
                conn.sendall(data)

def register_socket(conn):
    with lock:
        send_locks[conn] = threading.RLock()

def unregister_socket(conn):
    with lock:
        send_locks.pop(conn, None)

def relay_file(sender_socket, sender_buffer, recipient_socket, file_size):
    bytes_remaining = file_size
    if sender_buffer:
        chunk = sender_buffer[:bytes_remaining]
        if chunk:
            recipient_socket.sendall(chunk)
            bytes_remaining -= len(chunk)
            sender_buffer = sender_buffer[len(chunk):]
    while bytes_remaining > 0:
        data = sender_socket.recv(min(CHUNK_SIZE, bytes_remaining))
        if not data:
            return None, False
        recipient_socket.sendall(data)
        bytes_remaining -= len(data)
    return sender_buffer, True

def handle_client(conn, address):
    print(f"Connected by {address}")
    username = None
    buffer = b""
    try:
        while True:
            message, buffer = recv_line(conn, buffer)
            if message is None:
                break
            if not message:
                continue
            command = message.split()[0].upper()
            if message in ("FILE VERIFY OK", "FILE VERIFY FAIL"):
                with lock:
                    transfer = pending_verifications.get(username)
                if transfer is not None:
                    transfer["result"] = (message == "FILE VERIFY OK")
                    transfer["event"].set()
                continue
            if command == "LOGIN":
                parts = message.split(maxsplit=2)
                if username is not None:
                    send_response(conn, "ALREADY LOGGED IN")
                    continue
                if len(parts) != 3:
                    send_response(conn, "ERROR INVALID LOGIN FORMAT")
                    continue
                requested_username = parts[1]
                password = parts[2]
                if requested_username not in USERS:
                    send_response(conn, "LOGIN FAILED")
                    continue
                if not password_matches(password, USERS[requested_username]):
                    send_response(conn, "LOGIN FAILED")
                    continue
                with lock:
                    username_taken = (requested_username in active_users)
                    if not username_taken:
                        active_users[requested_username] = conn
                if username_taken:
                    send_response(conn,"USERNAME TAKEN")
                    continue
                username = requested_username
                send_response(conn, "LOGIN OK")
                print(f"{username} logged in from {address}")
            elif command == "LIST":
                if username is None:
                    send_response(conn, "NOT AUTHENTICATED")
                    continue
                with lock:
                    users = list(active_users.keys())
                if users:
                    response = "USERS " + " ".join(users)
                else:
                    response = "USERS"
                send_response(conn, response)
            elif command == "MSG":
                if username is None:
                    send_response(conn, "NOT AUTHENTICATED")
                    continue
                parts = message.split(maxsplit=2)
                if len(parts) != 3:
                    send_response(conn, "ERROR INVALID MSG FORMAT")
                    continue
                recipient = parts[1]
                text = parts[2]
                with lock:
                    recipient_socket = active_users.get(recipient)
                if recipient_socket is None:
                    send_response(conn, "USER NOT FOUND")
                    continue
                message_to_send = f"MESSAGE {username} {text}"
                try:
                    send_response(recipient_socket, message_to_send)
                    send_response(conn, "MSG OK")
                except (BrokenPipeError, ConnectionResetError):
                    send_response(conn, "ERROR DELIVERY FAILED")
            elif command == "BROADCAST":
                if username is None:
                    send_response(conn, "NOT AUTHENTICATED")
                    continue
                parts = message.split(maxsplit=1)
                if len(parts) != 2:
                    send_response(conn, "ERROR INVALID BROADCAST FORMAT")
                    continue
                text = parts[1]
                with lock:
                    recipients = list(active_users.items())
                message_to_send = f"BROADCAST {username} {text}"
                failed_users = []
                for recipient_name, recipient_socket in recipients:
                    try:
                        send_response(recipient_socket, message_to_send)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                send_response(conn, "BROADCAST OK")
            elif command == "UPLOAD":
                if username is None:
                    send_response(conn, "NOT AUTHENTICATED")
                    continue
                parts = message.split(maxsplit=3)
                if len(parts) != 4:
                    send_response(conn, "ERROR INVALID UPLOAD FORMAT")
                    continue
                filename = parts[1]
                size_text = parts[2]
                expected_digest = parts[3]
                try:
                    file_size = int(size_text)
                except ValueError:
                    send_response(conn, "ERROR INVALID FILE SIZE")
                    continue
                if file_size < 0:
                    send_response(conn, "ERROR INVALID FILE SIZE")
                    continue
                if (len(expected_digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected_digest)):
                    send_response(conn, "ERROR INVALID DIGEST")
                    continue
                safe_filename = os.path.basename(filename)
                if not safe_filename or safe_filename in (".", ".."):
                    send_response(conn, "ERROR INVALID FILENAME")
                    continue
                destination = os.path.join(SERVER_STORAGE, safe_filename)
                if os.path.exists(destination):
                    send_response(conn, "FILE EXISTS")
                    continue
                send_response(conn, "UPLOAD READY")
                buffer, success = receive_file(conn, buffer, file_size, destination)
                if not success:
                    if os.path.exists(destination):
                        os.remove(destination)
                    send_response(conn, "ERROR FILE TRANSFER FAILED")
                    break
                actual_digest = calculate_digest(destination)
                if not hmac.compare_digest(actual_digest, expected_digest.lower()):
                    os.remove(destination)
                    send_response(conn, "ERROR DIGEST MISMATCH")
                    continue
                print(f"Received {safe_filename} ({file_size} bytes) " f"from {username}")
                send_response(conn, "UPLOAD OK INTEGRITY VERIFIED")
            elif command == "DOWNLOAD":
                if username is None:
                    send_response(conn, "NOT_AUTHENTICATED")
                    continue
                parts = message.split(maxsplit = 1)
                if len(parts) != 2:
                    send_response(conn, "ERROR INVALID DOWNLOAD FORMAT")
                    continue
                filename = parts[1]
                safe_filename = os.path.basename(filename)
                if (not safe_filename or safe_filename in (".", "..")):
                    send_response(conn, "ERROR INVALID FILENAME")
                    continue
                source = os.path.join(SERVER_STORAGE, safe_filename)
                if not os.path.isfile(source):
                    send_response(conn, "FILE NOT FOUND")
                    continue
                file_size = os.path.getsize(source)
                file_digest = calculate_digest(source)
                with send_locks[conn]:
                    send_response(conn, f"DOWNLOAD READY {filename} {file_size} {file_digest}")
                    send_file(conn, source)
                    send_response(conn, "DOWNLOAD OK")
            elif command == "SEND":
                if username is None:
                    send_response(conn, "NOT AUTHENTICATED")
                    continue
                parts = message.split(maxsplit=2)
                if len(parts) != 3:
                    send_response(conn, "ERROR INVALID SEND FORMAT")
                    continue
                recipient = parts[1]
                filename = parts[2]
                safe_filename = os.path.basename(filename)
                if not safe_filename or safe_filename in (".", ".."):
                    send_response(conn, "ERROR INVALID FILENAME")
                    continue
                with lock:
                    recipient_socket = active_users.get(recipient)
                if recipient_socket is None:
                    send_response(conn, "USER NOT FOUND")
                    continue
                source = os.path.join(SERVER_STORAGE, safe_filename)
                if not os.path.isfile(source):
                    send_response(conn, "FILE NOT FOUND")
                    continue
                file_size = os.path.getsize(source)
                file_digest = calculate_digest(source)
                with lock:
                    transfer_lock = send_locks.get(recipient_socket)
                if transfer_lock is None:
                    send_response(conn, "ERROR RECIPIENT DISCONNECTED")
                    continue
                transfer = {"event": threading.Event(),"result": None}
                with lock:
                    recipient_busy = recipient in pending_verifications
                    if not recipient_busy:
                        pending_verifications[recipient] = transfer
                if recipient_busy:
                    send_response(conn, "ERROR RECIPIENT BUSY")
                    continue
                try:
                    send_response(conn, "SEND READY")
                    with transfer_lock:
                        send_response(recipient_socket, f"FILE INCOMING {username} {safe_filename} " f"{file_size} {file_digest}")
                        send_file(recipient_socket, source)
                    if not transfer["event"].wait(timeout=120):
                        send_response(conn, "ERROR VERIFICATION TIMEOUT")
                    elif transfer["result"]:
                        send_response(conn, "SEND OK INTEGRITY VERIFIED")
                    else:
                        send_response(conn, "ERROR FILE INTEGRITY FAILED")
                except (BrokenPipeError, ConnectionResetError, OSError):
                    send_response(conn, "ERROR FILE TRANSFER FAILED")
                finally:
                    with lock:
                        if pending_verifications.get(recipient) is transfer:
                            del pending_verifications[recipient]
            elif command == "LOGOUT":
                if username is None:
                    send_response(conn, "NOT AUTHENTICATED")
                    continue
                with lock:
                    if username in active_users:
                        del active_users[username]
                send_response(conn, "LOGOUT OK")
                print(f"{username} logged out")
                username = None
                break
            else:
                send_response(conn, "UNKNOWN COMMAND")
    except ConnectionResetError:
        print(f"Connection reset by {address}")
    finally:
        if username is not None:
            with lock:
                if username in active_users:
                    del active_users[username]
            print(f"{username} removed from active users")
        unregister_socket(conn)
        conn.close()
        print(f"Connection closed: {address}")

tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
tls_context.load_cert_chain(certfile= "certs/server.crt", keyfile= "certs/server.key")

def handle_connection(raw_conn, address):
    try:
        conn = tls_context.wrap_socket(raw_conn, server_side=True)
    except (ssl.SSLError, OSError) as error:
        print("TLS handshake failed:", error)
        raw_conn.close()
        return
    register_socket(conn)
    handle_client(conn, address)

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server_socket.bind((HOST, PORT))
server_socket.listen(20)

print(f"Server listening on {HOST}:{PORT}")
while True:
    raw_conn, address = server_socket.accept()
    connection_thread = threading.Thread(target=handle_connection, args=(raw_conn, address), daemon=True)
    connection_thread.start()
