import hashlib
import secrets
import getpass
import json

def make_hash(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        200000
    )
    return salt.hex() + "$" + digest.hex()

users = {}

names = [
    "harsh", "dhruv", "arnav", "lakshay", "arjun",
    "user1", "user2", "user3", "user4", "user5"
]

for name in names:
    password = getpass.getpass("Password for " + name + ": ")
    users[name] = make_hash(password)

with open("users.json", "w") as file:
    json.dump(users, file, indent= 2)

print("Credentials Saved!")