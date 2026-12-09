import hashlib
import secrets
import hmac
import json
import os
import getpass

# CONFIGURATION
ITERATIONS = 600000
CHUNK_SIZE = 4096

PASSWORD_FILE = "passwords.json"
MANIFEST_FILE = "file_manifest.json"

# JSON FUNCTIONS

def load_json(filename, default):
    try:
        with open(filename, "r", encoding="utf-8") as file:
            return json.load(file)

    except FileNotFoundError:
        return default

    except (json.JSONDecodeError, OSError):
        print("Error: Cannot read JSON file.")
        return default


def save_json(filename, data):
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

# PASSWORD HASH FUNCTION

def derive_password_hash(password, salt, iterations):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )

# OPTION 1: REGISTER PASSWORD

def register_password():

    password = getpass.getpass("Enter a password: ")
    confirm = getpass.getpass("Confirm password: ")

    if not password:
        print("Password cannot be empty!")
        return

    if password != confirm:
        print("Passwords do not match!")
        return

    # Generate a random salt
    salt = secrets.token_bytes(16)

    # Derive password hash
    password_hash = derive_password_hash(
        password,
        salt,
        ITERATIONS
    )

    # Save only salt, hash and iteration count
    record = {
        "salt": salt.hex(),
        "hash": password_hash.hex(),
        "iterations": ITERATIONS
    }

    save_json(PASSWORD_FILE, record)

    print("Password registered successfully!")



def verify_password():

    record = load_json(PASSWORD_FILE, None)

    if not isinstance(record, dict):
        print("No password record found. Register first.")
        return

    password = getpass.getpass("Enter your password: ")

    try:
        salt = bytes.fromhex(record["salt"])
        stored_hash = bytes.fromhex(record["hash"])
        iterations = record["iterations"]

        if not isinstance(iterations, int) or not 1 <= iterations <= 5000000:
            raise ValueError("Invalid iteration count")

        calculated_hash = derive_password_hash(
            password,
            salt,
            iterations
        )

        # Secure comparison
        if hmac.compare_digest(
            calculated_hash,
            stored_hash
        ):
            print("Password verified successfully!")

        else:
            print("Incorrect password!")

    except (KeyError, ValueError, TypeError):
        print("Invalid password record!")

# FILE HASH FUNCTION

def calculate_file_hash(filepath):

    sha256 = hashlib.sha256()

    # Read file in chunks
    with open(filepath, "rb") as file:

        while True:

            chunk = file.read(CHUNK_SIZE)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()

# OPTION 3: CALCULATE FILE HASH

def calculate_and_save_file_hash():

    filepath = input("Enter file path: ").strip()

    if not os.path.isfile(filepath):
        print("File not found!")
        return

    try:
        digest = calculate_file_hash(filepath)

        absolute_path = os.path.abspath(filepath)

        manifest = load_json(
            MANIFEST_FILE,
            {"files": {}}
        )

        if not isinstance(manifest, dict):
            print("Invalid manifest file!")
            return

        files = manifest.setdefault("files", {})
        if not isinstance(files, dict):
            print("Invalid manifest structure!")
            return

        files[absolute_path] = {
            "filename": os.path.basename(filepath),
            "sha256": digest
        }

        save_json(MANIFEST_FILE, manifest)

        print("File hash calculated successfully!")
        print("SHA-256:", digest)

    except (OSError, ValueError) as error:
        print("File error:", error)

# OPTION 4: VERIFY FILE INTEGRITY

def verify_file_integrity():

    filepath = input("Enter file path: ").strip()

    if not os.path.isfile(filepath):
        print("File not found!")
        return

    absolute_path = os.path.abspath(filepath)

    manifest = load_json(
        MANIFEST_FILE,
        {"files": {}}
    )

    if not isinstance(manifest, dict):
        print("Invalid manifest file!")
        return

    files = manifest.get("files", {})

    if not isinstance(files, dict):
        print("Invalid manifest structure!")
        return

    reference = files.get(absolute_path)

    if not isinstance(reference, dict):
        print("No reference hash found for this file!")
        return

    try:
        current_hash = calculate_file_hash(filepath)

        saved_hash = reference["sha256"]

        if not isinstance(saved_hash, str):
            print("Invalid reference hash!")
            return

        # Compare current hash with saved hash
        if hmac.compare_digest(
            current_hash,
            saved_hash
        ):
            print("File is UNCHANGED. Integrity verified!")

        else:
            print("WARNING: File has been MODIFIED!")

    except (OSError, KeyError, TypeError, ValueError) as error:
        print("Verification error:", error)

# OPTION 5: AVALANCHE EFFECT

def demonstrate_avalanche_effect():

    message1 = "Hello World"
    message2 = "hello World"

    hash1 = hashlib.sha256(
        message1.encode("utf-8")
    ).digest()

    hash2 = hashlib.sha256(
        message2.encode("utf-8")
    ).digest()

    # Count different bits
    different_bits = sum(
        bin(a ^ b).count("1")
        for a, b in zip(hash1, hash2)
    )

    print("\nMessage 1:", message1)
    print("Message 2:", message2)

    print("\nSHA-256 Hash 1:", hash1.hex())
    print("SHA-256 Hash 2:", hash2.hex())

    print("\nNumber of different bits:", different_bits)
    print("Total bits: 256")

# MAIN MENU
def main():

    while True:

        print("\n======================================")
        print(" SECURE PASSWORD AND FILE")
        print(" INTEGRITY MANAGER")
        print("======================================")

        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate avalanche effect")
        print("0. Exit")

        choice = input("\nChoose an option: ").strip()

        if choice == "1":
            register_password()

        elif choice == "2":
            verify_password()

        elif choice == "3":
            calculate_and_save_file_hash()

        elif choice == "4":
            verify_file_integrity()

        elif choice == "5":
            demonstrate_avalanche_effect()

        elif choice == "0":
            print("Goodbye!")
            break

        else:
            print("Invalid choice! Please try again.")

# PROGRAM START

if __name__ == "__main__":
    main()