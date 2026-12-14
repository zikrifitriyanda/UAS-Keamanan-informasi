
import os

W = 32                     
R = 20                      
MASK = 0xFFFFFFFF           
P32 = 0xB7E15163            
Q32 = 0x9E3779B9         


def rotl(x, n):
    n %= W
    return ((x << n) | (x >> (W - n))) & MASK


def rotr(x, n):
    n %= W
    return ((x >> n) | (x << (W - n))) & MASK


# ---------------------------------------------------------------- KEY SCHEDULE
def key_schedule(key: bytes):
    b = len(key)
    c = max(1, (b + 3) // 4)
    L = [0] * c
    for i in range(b - 1, -1, -1):              # little-endian
        L[i // 4] = ((L[i // 4] << 8) + key[i]) & MASK

    t = 2 * R + 4                               # 44 round keys
    S = [0] * t
    S[0] = P32
    for i in range(1, t):
        S[i] = (S[i - 1] + Q32) & MASK

    A = B = i = j = 0
    for _ in range(3 * max(c, t)):
        A = S[i] = rotl((S[i] + A + B) & MASK, 3)
        B = L[j] = rotl((L[j] + A + B) & MASK, (A + B) & MASK)
        i = (i + 1) % t
        j = (j + 1) % c
    return S


# ------------------------------------------------------------- BLOCK ENCRYPT
def encrypt_block(block: bytes, S):
    A, B, C, D = [int.from_bytes(block[i:i + 4], "little") for i in range(0, 16, 4)]
    B = (B + S[0]) & MASK
    D = (D + S[1]) & MASK
    for i in range(1, R + 1):
        t = rotl((B * (2 * B + 1)) & MASK, 5)   # f(B)
        u = rotl((D * (2 * D + 1)) & MASK, 5)   # f(D)
        A = (rotl(A ^ t, u) + S[2 * i]) & MASK
        C = (rotl(C ^ u, t) + S[2 * i + 1]) & MASK
        A, B, C, D = B, C, D, A                 # rotasi register
    A = (A + S[2 * R + 2]) & MASK
    C = (C + S[2 * R + 3]) & MASK
    return b"".join(x.to_bytes(4, "little") for x in (A, B, C, D))


def decrypt_block(block: bytes, S):
    A, B, C, D = [int.from_bytes(block[i:i + 4], "little") for i in range(0, 16, 4)]
    C = (C - S[2 * R + 3]) & MASK
    A = (A - S[2 * R + 2]) & MASK
    for i in range(R, 0, -1):
        A, B, C, D = D, A, B, C
        u = rotl((D * (2 * D + 1)) & MASK, 5)
        t = rotl((B * (2 * B + 1)) & MASK, 5)
        C = rotr((C - S[2 * i + 1]) & MASK, t) ^ u
        A = rotr((A - S[2 * i]) & MASK, u) ^ t
    D = (D - S[1]) & MASK
    B = (B - S[0]) & MASK
    return b"".join(x.to_bytes(4, "little") for x in (A, B, C, D))


# ------------------------------------------------------- MODE CBC + PADDING
def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def unpad(data):
    return data[:-data[-1]]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def encrypt_cbc(plaintext: bytes, key: bytes):
    S = key_schedule(key)
    iv = os.urandom(16)
    data, prev, out = pad(plaintext), iv, b""
    for i in range(0, len(data), 16):
        prev = encrypt_block(xor(data[i:i + 16], prev), S)
        out += prev
    return iv + out


def decrypt_cbc(blob: bytes, key: bytes):
    S = key_schedule(key)
    iv, data = blob[:16], blob[16:]
    prev, out = iv, b""
    for i in range(0, len(data), 16):
        c = data[i:i + 16]
        out += xor(decrypt_block(c, S), prev)
        prev = c
    return unpad(out)


# ------------------------------------------------------------------- DEMO
if __name__ == "__main__":
    print("=== 1. VERIFIKASI TEST VECTOR RESMI (RC6-32/20/16) ===")
    vectors = [
        ("00" * 16, "00" * 16, "8fc3a53656b1f778c129df4e9848a41e"),
        ("0123456789abcdef0112233445566778",
         "02132435465768798a9bacbdcedfe0f1",
         "524e192f4715c6231f51f6367ea43f18"),
    ]
    for k, p, expected in vectors:
        S = key_schedule(bytes.fromhex(k))
        ct = encrypt_block(bytes.fromhex(p), S).hex()
        pt = decrypt_block(bytes.fromhex(ct), S).hex()
        print(f"Key        : {k}")
        print(f"Plaintext  : {p}")
        print(f"Ciphertext : {ct}")
        print(f"Cocok vektor resmi? {ct == expected} | Dekripsi benar? {pt == p}\n")

    print("=== 2. DEMO ENKRIPSI TEKS (mode CBC) ===")
    key = b"kunci-rahasia-16"           # 16 byte = 128 bit
    pesan = input("Masukkan pesan: ")
    blob = encrypt_cbc(pesan.encode(), key)
    print("Plaintext  :", pesan)
    print("Ciphertext :", blob.hex())
    print("Hasil dekripsi:", decrypt_cbc(blob, key).decode())
