# bank.py - Bob's side: salted password storage, login, and account actions

import json
import os
import secrets

from sha256 import sha256

USERS_FILE = "users.json"
MAX_FAILED = 3      # Maz of 3 login attemps for a user account even if there is no password

# Bob's user table: username -> {"salt": bytes, "hash": bytes, "balance": int, "failed": int}
users = {}


def constant_time_equal(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y          # any differing byte leaves some bits set
    return result == 0


def register(username: str, password: str, balance: int = 100) -> bool:
    if username in users:
        print("Registration failed: username taken")
        return False

    salt = secrets.token_bytes(16)
    password_hash = sha256(salt + password.encode())

    # Only the salt and hash are stored, never the password itself
    users[username] = {"salt": salt, "hash": password_hash, "balance": balance, "failed": 0}
    save()
    print(f"Registered {username}")
    return True


# Used when the username doesn't exist, so an unknown user still costs one
# hash computation and takes about as long as a real login attempt
DUMMY_SALT = secrets.token_bytes(16)
DUMMY_HASH = sha256(DUMMY_SALT + b"dummy")


def login(username: str, password: str) -> bool:
    user = users.get(username)

    if user is None:
        salt, stored_hash = DUMMY_SALT, DUMMY_HASH
    else:
        salt, stored_hash = user["salt"], user["hash"]

    # Always hash, even for unknown or locked accounts, so timing stays the same
    attempt = sha256(salt + password.encode())
    ok = constant_time_equal(attempt, stored_hash) and user is not None

    if user is not None:
        # Lockout is stored per username (and saved to the file), so an attacker
        # can't reset it by reconnecting or restarting the program.
        if user.get("failed", 0) >= MAX_FAILED:
            print("Login failed")        # locked: even the right password fails
            return False
        user["failed"] = 0 if ok else user.get("failed", 0) + 1
        save()

    # Same message either way, so an attacker can't tell which usernames exist
    # or which accounts are locked
    print("Login successful" if ok else "Login failed")
    return ok


def unlock(username: str):
    # Bob (the bank) can reset a locked account, from a button in his GUI pane
    users[username]["failed"] = 0
    save()


def get_balance(username: str) -> int:
    return users[username]["balance"]


def deposit(username: str, amount: int) -> int:
    if amount <= 0:
        raise ValueError("amount must be positive")
    users[username]["balance"] += amount
    save()
    return users[username]["balance"]


def withdraw(username: str, amount: int) -> int:
    if amount <= 0:
        raise ValueError("amount must be positive")
    if amount > users[username]["balance"]:
        raise ValueError("insufficient funds")
    users[username]["balance"] -= amount
    save()
    return users[username]["balance"]


def save():
    # bytes can't go in JSON directly, so the salt and hash are stored as hex
    data = {}
    for name, info in users.items():
        data[name] = {
            "salt": info["salt"].hex(),
            "hash": info["hash"].hex(),
            "balance": info["balance"],
            "failed": info.get("failed", 0),
        }
    with open(USERS_FILE, "w") as f:
        json.dump(data, f, indent=2)


def load():
    users.clear()
    if not os.path.exists(USERS_FILE):
        return
    with open(USERS_FILE) as f:
        data = json.load(f)
    for name, info in data.items():
        users[name] = {
            "salt": bytes.fromhex(info["salt"]),
            "hash": bytes.fromhex(info["hash"]),
            "balance": info["balance"],
            "failed": info.get("failed", 0),
        }
