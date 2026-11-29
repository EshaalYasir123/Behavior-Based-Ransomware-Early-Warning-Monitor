import os
import sys
import time
import base64
from cryptography.fernet import Fernet

SAFE_FOLDER_NAME = "test_folder"
KEY_FILE = "simulator.key"


def safety_check(folder):
    """Refuse to run on anything except a folder named test_folder."""
    if os.path.basename(os.path.abspath(folder)) != SAFE_FOLDER_NAME:
        print(f"REFUSED: simulator only runs on a folder named '{SAFE_FOLDER_NAME}'.")
        sys.exit(1)


def load_or_create_key():
    """Save the key to a file outside test_folder so we can decrypt later."""
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    return key


def encrypt_folder(folder, delay):
    key = load_or_create_key()
    fernet = Fernet(key)
    count = 0

    for name in sorted(os.listdir(folder)):
        if name.endswith(".locked"):
            continue
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue

        with open(path, "rb") as f:
            data = f.read()
        # Convert Fernet's text output into raw random-looking bytes
        raw = base64.urlsafe_b64decode(fernet.encrypt(data))
        with open(path, "wb") as f:
            f.write(raw)
        os.rename(path, path + ".locked")

        count += 1
        print(f"Encrypted: {name}")
        time.sleep(delay)

    print(f"Done. {count} files encrypted.")


def decrypt_folder(folder):
    if not os.path.exists(KEY_FILE):
        print("No key file found. Nothing to decrypt.")
        return
    with open(KEY_FILE, "rb") as f:
        fernet = Fernet(f.read())
    count = 0

    for name in sorted(os.listdir(folder)):
        if not name.endswith(".locked"):
            continue
        path = os.path.join(folder, name)

        with open(path, "rb") as f:
            data = f.read()
        restored = fernet.decrypt(base64.urlsafe_b64encode(data))
        with open(path, "wb") as f:
            f.write(restored)
        os.rename(path, path[: -len(".locked")])

        count += 1
        print(f"Decrypted: {name}")

    print(f"Done. {count} files restored.")


if __name__ == "__main__":
    # Usage: python simulator.py encrypt|decrypt [delay_seconds]
    if len(sys.argv) < 2 or sys.argv[1] not in ("encrypt", "decrypt"):
        print("Usage: python simulator.py encrypt|decrypt [delay_seconds]")
        sys.exit(1)

    mode = sys.argv[1]
    delay = float(sys.argv[2]) if len(sys.argv) > 2 else 0.1

    safety_check(SAFE_FOLDER_NAME)
    if mode == "encrypt":
        encrypt_folder(SAFE_FOLDER_NAME, delay)
    else:
        decrypt_folder(SAFE_FOLDER_NAME)