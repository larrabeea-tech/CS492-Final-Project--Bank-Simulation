# A5/1 stream cipher
#
# Three shift registers, 19 + 22 + 23 = 64 bits = the 64-bit key.
#
#   Register  Size  Feedback taps     Clocking bit
#   X         19    13, 16, 17, 18    8
#   Y         22    20, 21            10
#   Z         23    7, 20, 21, 22     10

X_SIZE, Y_SIZE, Z_SIZE = 19, 22, 23

X_TAPS = [13, 16, 17, 18]
Y_TAPS = [20, 21]
Z_TAPS = [7, 20, 21, 22]

X_CLOCK, Y_CLOCK, Z_CLOCK = 8, 10, 10


def majority(a, b, c):
    # 1 if at least two of the three bits are 1
    if a + b + c >= 2:
        return 1
    return 0


def step(register, taps):
    # Feedback bit t = XOR of the tap positions
    t = 0
    for i in taps:
        t ^= register[i]
    # Shift everything right one place and put t in position 0
    return [t] + register[:-1]


def load_key(key):
    if key < 0 or key >= 2**64:
        raise ValueError("key must be a 64-bit number")

    # Turn the key into 64 bits, most significant bit first
    bits = []
    for i in range(63, -1, -1):
        bits.append((key >> i) & 1)

    # First 19 bits -> X, next 22 -> Y, last 23 -> Z
    return bits[0:19], bits[19:41], bits[41:64]


class A51:
    def __init__(self, key: int):
        self.X, self.Y, self.Z = load_key(key)

        # Run 100 steps and throw the output away
        for _ in range(100):
            self.next_bit()      # discard: lets every key bit spread through the registers

    def next_bit(self) -> int:
        m = majority(self.X[X_CLOCK], self.Y[Y_CLOCK], self.Z[Z_CLOCK])
        # Only the registers whose clocking bit matches the majority step.
        # This irregular clocking is what makes A5/1 harder to attack than a single LFSR.
        if self.X[X_CLOCK] == m:
            self.X = step(self.X, X_TAPS)
        if self.Y[Y_CLOCK] == m:
            self.Y = step(self.Y, Y_TAPS)
        if self.Z[Z_CLOCK] == m:
            self.Z = step(self.Z, Z_TAPS)

        # Output bit = XOR of the last bit of each register
        return self.X[18] ^ self.Y[21] ^ self.Z[22]

    def keystream_bytes(self, n: int) -> bytes:
        out = []
        for _ in range(n):
            byte = 0
            for _ in range(8):
                byte = (byte << 1) | self.next_bit()  # first bit ends up in the high position
            out.append(byte)
        return bytes(out)


def encrypt(key: int, data: bytes) -> bytes:
    # A fresh cipher each call, so the same key always gives the same keystream
    keystream = A51(key).keystream_bytes(len(data))
    result = []
    for d, k in zip(data, keystream):
        result.append(d ^ k)
    return bytes(result)


# XOR undoes itself, so decrypting is the same operation
decrypt = encrypt