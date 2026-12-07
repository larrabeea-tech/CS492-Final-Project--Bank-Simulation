# protocol.py - secure channel: A5/1 for secrecy + HMAC for integrity and replay protection

import os
import secrets

import a51
import bank
from integrity import hmac_sha256, seal, Receiver, COUNTER_SIZE

A2B, B2A = b"A2B", b"B2A"

MASTER_KEY_FILE = "shared_key.bin"


def load_or_create_master_key(path=MASTER_KEY_FILE) -> bytes:
    # Pre-shared 32-byte master key. Pretend Alice got it when she opened her account.
    if os.path.exists(path):
        with open(path, "rb") as f:
            return f.read()
    master = secrets.token_bytes(32)
    with open(path, "wb") as f:
        f.write(master)
    return master


def new_nonce() -> bytes:
    # Bob sends this at the start of each session. It is random but not secret.
    return secrets.token_bytes(16)


def derive_keys(master: bytes, nonce: bytes) -> dict:
    # Fresh keys every session, and separate keys for each direction,
    keys = {}
    for d in (A2B, B2A):
        enc = hmac_sha256(master, b"enc" + d + nonce)
        mac = hmac_sha256(master, b"mac" + d + nonce)
        keys[d] = (enc, mac)
    return keys


def message_key(enc_key: bytes, counter: int) -> int:
    # A different 64-bit A5/1 key for every message, so the keystream is never reused
    counter_bytes = counter.to_bytes(COUNTER_SIZE, "big")
    return int.from_bytes(hmac_sha256(enc_key, counter_bytes)[:8], "big")


class Endpoint:
    def __init__(self, keys: dict, send_dir: bytes, recv_dir: bytes):
        self.send_enc, self.send_mac = keys[send_dir]
        self.recv_enc, self.recv_mac = keys[recv_dir]
        self.counter = 0
        self.receiver = Receiver()

    def send(self, plaintext: bytes) -> bytes:
        self.counter += 1
        ciphertext = a51.encrypt(message_key(self.send_enc, self.counter), plaintext)
        return seal(self.send_mac, self.counter, ciphertext)

    def receive(self, packet: bytes) -> bytes:
        ciphertext = self.receiver.open(self.recv_mac, packet)   # raises if tampered or replayed
        counter = int.from_bytes(packet[:COUNTER_SIZE], "big")
        return a51.decrypt(message_key(self.recv_enc, counter), ciphertext)


MAX_AMOUNT = 1_000_000   # per-transaction limit


def parse_amount(word: str) -> int:
    # Only plain ASCII digits: rejects "-5", "+5", " 5", "1_000", "1.5" and non-English digits
    if not (word.isascii() and word.isdigit()):
        raise ValueError("amount must be a whole number")
    amount = int(word)
    if amount <= 0 or amount > MAX_AMOUNT:   # 0 is pointless, huge amounts are capped
        raise ValueError("amount out of range")
    return amount


class BobServer:
    def __init__(self, master: bytes):
        self.master = master
        self.endpoint = None
        self.user = None            # who is logged in this session
        self.last_error = None      # why the last packet was dropped

    def start_session(self) -> bytes:
        nonce = new_nonce()
        self.endpoint = Endpoint(derive_keys(self.master, nonce), B2A, A2B)
        self.user = None
        return nonce                # sent to Alice in the clear

    def handle_packet(self, packet: bytes):
        if self.endpoint is None:
            self.last_error = "no session"
            return None
        try:
            text = self.endpoint.receive(packet).decode()
        except ValueError as e:     # bad MAC, replay, or bad UTF-8: drop the packet
            self.last_error = str(e)
            return None
        self.last_error = None
        reply = self.handle_request(text)
        return self.endpoint.send(reply.encode())

    def handle_request(self, text: str) -> str:
        parts = text.split(maxsplit=2)   # password may contain spaces
        if not parts:
            return "ERROR empty request"
        command = parts[0].upper()

        if command == "LOGIN":
            self.user = None             # any login attempt ends the current login first
            if len(parts) != 3:
                return "ERROR usage: LOGIN <username> <password>"
            # Lockout after too many failures is handled per username in bank.login
            if bank.login(parts[1], parts[2]):
                self.user = parts[1]
                return f"OK welcome {self.user}"
            return "ERROR login failed"

        # Every other command needs a logged-in user
        if self.user is None:
            return "ERROR not logged in"

        # The account always comes from self.user
        if command == "BALANCE":
            if len(parts) != 1:
                return "ERROR usage: BALANCE"
            return f"OK balance {bank.get_balance(self.user)}"

        if command in ("DEPOSIT", "WITHDRAW"):
            if len(parts) != 2:
                return f"ERROR usage: {command} <amount>"
            try:
                amount = parse_amount(parts[1])
            except ValueError:
                return "ERROR invalid amount"
            try:
                if command == "DEPOSIT":
                    balance = bank.deposit(self.user, amount)
                else:
                    balance = bank.withdraw(self.user, amount)
            except ValueError as e:
                return f"ERROR {e}"
            return f"OK balance {balance}"

        if command == "LOGOUT":
            self.user = None
            return "OK bye"

        return "ERROR unknown command"


class AliceClient:
    def __init__(self, master: bytes):
        self.master = master
        self.endpoint = None

    def connect(self, nonce: bytes):
        self.endpoint = Endpoint(derive_keys(self.master, nonce), A2B, B2A)

    def request(self, text: str) -> bytes:
        return self.endpoint.send(text.encode())       # encrypt + seal

    def read_reply(self, packet: bytes) -> str:
        return self.endpoint.receive(packet).decode()  # raises ValueError if tampered/replayed
