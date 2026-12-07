from decimal import Decimal, getcontext

MASK = 0xFFFFFFFF

H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

getcontext().prec = 50  # extra precision so the 32 fractional bits come out exact

def first_primes(n):
    primes, x = [], 2
    while len(primes) < n:
        if all(x % p for p in primes):
            primes.append(x)
        x += 1
    return primes

def frac32(x):
    return int((x - int(x)) * 2**32)   # first 32 bits of the fractional part

def pad(message: bytes) -> bytes:
    bit_length = len(message) * 8          # original length in bits

    padded = message + b'\x80'             # append the 1 bit (as byte 0x80)

    while len(padded) % 64 != 56:          # zero bytes until 8 bytes short of a block
        padded += b'\x00'

    padded += bit_length.to_bytes(8, 'big')  # 8-byte big-endian length

    return padded

def rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK

def process_block(chunk, H):
    W = []
    for i in range(16):
        W.append(int.from_bytes(chunk[i*4 : i*4 + 4], 'big'))

    for t in range(16, 64):
        s0 = rotr(W[t-15], 7) ^ rotr(W[t-15], 18) ^ (W[t-15] >> 3)
        s1 = rotr(W[t-2], 17) ^ rotr(W[t-2], 19) ^ (W[t-2] >> 10)
        W.append((s1 + W[t-7] + s0 + W[t-16]) & MASK)

    # --- Working variables ---
    a, b, c, d, e, f, g, h = H

    # --- 64 rounds ---
    for t in range(64):
        S1  = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
        ch  = (e & f) ^ ((~e & MASK) & g)
        T1  = (h + S1 + ch + K[t] + W[t]) & MASK
        S0  = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        T2  = (S0 + maj) & MASK

        h = g
        g = f
        f = e
        e = (d + T1) & MASK
        d = c
        c = b
        b = a
        a = (T1 + T2) & MASK

    # --- Add back into H ---
    return [
        (H[0] + a) & MASK, (H[1] + b) & MASK, (H[2] + c) & MASK, (H[3] + d) & MASK,
        (H[4] + e) & MASK, (H[5] + f) & MASK, (H[6] + g) & MASK, (H[7] + h) & MASK,
    ]

def sha256(message: bytes) -> bytes:
    state = list(H)
    padded = pad(message)
    for i in range(0, len(padded), 64):
        state = process_block(padded[i : i + 64], state)
    return b''.join(x.to_bytes(4, 'big') for x in state)


def sha256_hex(message: bytes) -> str:
    return sha256(message).hex()