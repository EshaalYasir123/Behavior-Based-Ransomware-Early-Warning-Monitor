import math
from collections import Counter

def calculate_entropy(file_path):
    # 1. Read the file as raw bytes (first 1 MB is enough)
    with open(file_path, "rb") as f:
        data = f.read(1024 * 1024)

    # 2. An empty file has no randomness
    if len(data) == 0:
        return 0.0

    # 3. Count how many times each byte value appears
    counts = Counter(data)
    total = len(data)

    # 4. Apply the formula: H = -sum(p * log2(p))
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)

    return entropy


if __name__ == "__main__":
    import sys
    path = sys.argv[1]
    print(f"Entropy of {path}: {calculate_entropy(path):.2f} bits/byte")