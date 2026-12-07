# integrity.py - HMAC-SHA256 (RFC 2104) and replay protection with a counter

from sha256 import sha256
from bank import constant_time_equal

BLOCK_SIZE = 64   # SHA-256 works on 64-byte blocks
TAG_SIZE = 32     # SHA-256 output size
COUNTER_SIZE = 8



# Part A: HMAC
def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    # 1. Keys longer than one block are hashed first
    if len(key) > BLOCK_SIZE:
        key = sha256(key)

    # 2. Pad the key with zero bytes up to 64
    key = key + b'\x00' * (BLOCK_SIZE - len(key))

    # 3. Inner and outer padded keys
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5c for b in key)

    # 4. Two nested hashes. A plain sha256(key + msg) would allow a length
    #    extension attack, because the output is SHA-256's internal state.
    return sha256(opad + sha256(ipad + msg))


# Part B: sealing a message with a counter
#   packet = [ counter: 8 bytes ][ ciphertext ][ tag: 32 bytes ]
#   tag    = hmac_sha256(mac_key, counter_bytes + ciphertext)
def seal(mac_key: bytes, counter: int, ciphertext: bytes) -> bytes:
    counter_bytes = counter.to_bytes(COUNTER_SIZE, "big")
    tag = hmac_sha256(mac_key, counter_bytes + ciphertext)   # tag covers the counter too
    return counter_bytes + ciphertext + tag


class Receiver:
    def __init__(self):
        self.last_counter = -1

    def open(self, mac_key: bytes, packet: bytes) -> bytes:
        if len(packet) < COUNTER_SIZE + TAG_SIZE:
            raise ValueError("bad MAC: message was tampered with")

        # 1. Split the packet into its three parts
        counter_bytes = packet[:COUNTER_SIZE]
        ciphertext = packet[COUNTER_SIZE:-TAG_SIZE]
        tag = packet[-TAG_SIZE:]

        # 2. Check the MAC first, so a forged packet can't push the counter forward
        expected = hmac_sha256(mac_key, counter_bytes + ciphertext)
        if not constant_time_equal(tag, expected):
            raise ValueError("bad MAC: message was tampered with")

        # 3. Reject anything we've already seen (or older)
        counter = int.from_bytes(counter_bytes, "big")
        if counter <= self.last_counter:
            raise ValueError("replay: old counter")

        # 4. Accept
        self.last_counter = counter
        return ciphertext