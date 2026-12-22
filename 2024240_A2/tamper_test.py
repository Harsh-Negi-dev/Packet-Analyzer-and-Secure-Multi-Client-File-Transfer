import hashlib
import os
import hmac

def calculate_digest(file_path):
    digest = hashlib.sha256()
    with open(file_path, "rb") as file:
        while True:
            data = file.read(64 * 1024)
            if not data:
                break
            digest.update(data)
    return digest.hexdigest()

file_path = input("Enter the path of a test file: ")
if not os.path.isfile(file_path):
    print("File not found.")
    raise SystemExit
original_digest = calculate_digest(file_path)

with open(file_path, "rb") as file:
    data = bytearray(file.read())

if not data:
    print("The file is empty; create a non-empty test file.")
    raise SystemExit

data[0] ^= 1
tampered_path = file_path + ".tampered"

with open(tampered_path, "wb") as file:
    file.write(data)
tampered_digest = calculate_digest(tampered_path)

print("Original SHA-256:", original_digest)
print("Tampered SHA-256:", tampered_digest)

if hmac.compare_digest(original_digest, tampered_digest):
    print("ERROR: Modification was not detected.")
else:
    print("SUCCESS: File modification detected.")
    print("Tampered test file saved to:", tampered_path)