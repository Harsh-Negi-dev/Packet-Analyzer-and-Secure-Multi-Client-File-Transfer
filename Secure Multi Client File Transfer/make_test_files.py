import os

sizes = {
    "test100kb.bin": 100 * 1024,
    "test1mb.bin": 1024 * 1024,
    "test10mb.bin": 10 * 1024 * 1024
}

os.makedirs("test_files", exist_ok=True)
for filename, size in sizes.items():
    path = os.path.join("test_files", filename)
    with open(path, "wb") as file:
        remaining = size
        chunk = b"A" * (64 * 1024)
        while remaining > 0:
            data = chunk[:min(len(chunk), remaining)]
            file.write(data)
            remaining -= len(data)
    print(f"Created {path}: {os.path.getsize(path)} bytes")