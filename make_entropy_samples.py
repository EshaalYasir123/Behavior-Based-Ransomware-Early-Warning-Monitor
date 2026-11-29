import os
import zipfile

# 1. Plain text file
with open("sample.txt", "w") as f:
    f.write("The quick brown fox jumps over the lazy dog. " * 50)

# 2. Zip file made from the text file
with zipfile.ZipFile("sample.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.write("sample.txt")

# 3. Random bytes (simulates encrypted data)
with open("random.bin", "wb") as f:
    f.write(os.urandom(100000))

print("Created sample.txt, sample.zip, random.bin")