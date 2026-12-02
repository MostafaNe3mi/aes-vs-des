"""
DES vs AES, step by step in plain text.

The same message goes through both ciphers in CBC mode. Each step says what it
did, then shows the DES value on the left and the AES value on the right.

Requires: pip install pycryptodome
"""

import os

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad

MESSAGE = b"Hello, this is our DES vs AES project"

LABEL_W = 8
COL_W = 34
LINE_W = 2 + LABEL_W + 1 + COL_W + 1 + COL_W


# ----------------------------------------------------------------- printing
def rule(char="-"):
    print(char * LINE_W)


def step(number, title, *explanation):
    print()
    rule("=")
    print(f"STEP {number}  {title}")
    rule("=")
    for sentence in explanation:
        print(f"  {sentence}")
    print()


def row(label, left, right):
    print(f"  {label:<{LABEL_W}} {left:<{COL_W}} {right}")


def hex_rows(label, left_hex, right_hex, per_line=32):
    """Same as row(), but wraps long hex strings inside each column."""
    def chunk(s):
        return [s[i:i + per_line] for i in range(0, len(s), per_line)] or [""]

    left, right = chunk(left_hex), chunk(right_hex)
    for i in range(max(len(left), len(right))):
        row(
            label if i == 0 else "",
            left[i] if i < len(left) else "",
            right[i] if i < len(right) else "",
        )


def headers():
    row("", "DES", "AES-128")
    row("", "-" * 24, "-" * 32)


# -------------------------------------------------------------------- setup
des_key = os.urandom(8)    # 64 bits, 56 of them actual key material
aes_key = os.urandom(16)   # 128 bits, all used
des_iv = os.urandom(8)     # one block
aes_iv = os.urandom(16)    # one block

des_padded = pad(MESSAGE, DES.block_size)
aes_padded = pad(MESSAGE, AES.block_size)

des_ct = DES.new(des_key, DES.MODE_CBC, des_iv).encrypt(des_padded)
aes_ct = AES.new(aes_key, AES.MODE_CBC, aes_iv).encrypt(aes_padded)

des_back = unpad(DES.new(des_key, DES.MODE_CBC, des_iv).decrypt(des_ct), DES.block_size)
aes_back = unpad(AES.new(aes_key, AES.MODE_CBC, aes_iv).decrypt(aes_ct), AES.block_size)

des_pad_len = len(des_padded) - len(MESSAGE)
aes_pad_len = len(aes_padded) - len(MESSAGE)


# ------------------------------------------------------------------- output
print()
rule("=")
print("DES vs AES  -  one message, both ciphers, CBC mode")
rule("=")

step(1, "The message",
     "We start both ciphers off with the exact same plaintext.")
row("text", f'"{MESSAGE.decode()}"', "")
row("length", f"{len(MESSAGE)} bytes", "")

step(2, "The key",
     "We generated a random key for each cipher. This is the one secret;",
     "everything else below can be public.")
headers()
hex_rows("key", des_key.hex().upper(), aes_key.hex().upper())
row("size", "64 bits, only 56 used", "128 bits, all 128 used")
row("", "(8 bits are parity)", "")

step(3, "The IV",
     "CBC mode XORs each block with the ciphertext before it. The first block",
     "has nothing before it, so a random IV fills that slot. One block long.")
headers()
hex_rows("iv", des_iv.hex().upper(), aes_iv.hex().upper())
row("size", f"{len(des_iv)} bytes", f"{len(aes_iv)} bytes")

step(4, "The padding",
     "Block ciphers only take whole blocks, so PKCS#7 pads the message up to",
     "a multiple of the block size. Each pad byte holds the number of pad bytes,",
     "which is how the decryptor knows how many to strip off later.")
headers()
row("block", f"{DES.block_size} bytes (64 bits)", f"{AES.block_size} bytes (128 bits)")
row("message", f"{len(MESSAGE)} bytes", f"{len(MESSAGE)} bytes")
row("padding", f"+{des_pad_len} bytes of 0x{des_pad_len:02X}", f"+{aes_pad_len} bytes of 0x{aes_pad_len:02X}")
row("total", f"{len(des_padded)} bytes", f"{len(aes_padded)} bytes")
row("blocks", f"{len(des_padded) // DES.block_size} blocks of {DES.block_size}",
    f"{len(aes_padded) // AES.block_size} blocks of {AES.block_size}")

step(5, "Encrypt",
     "Each padded block is XORed with the block before it, then run through the",
     "cipher. AES's ciphertext is longer only because its blocks are bigger.")
headers()
hex_rows("cipher", des_ct.hex().upper(), aes_ct.hex().upper())
row("length", f"{len(des_ct)} bytes", f"{len(aes_ct)} bytes")

step(6, "Decrypt",
     "Same key, same IV, run backwards. The padding is checked and stripped,",
     "and we compare against what we started with.")
# The recovered text is wider than one column, so these go on their own lines.
for name, recovered in (("DES", des_back), ("AES-128", aes_back)):
    ok = "yes" if recovered == MESSAGE else "NO"
    print(f'  {name:<8} "{recovered.decode()}"')
    print(f"  {'':<8} back to the original: {ok}")

print()
rule("=")
print("THE DIFFERENCE THAT MATTERS")
rule("=")
headers()
row("keyspace", "2^56 keys", "2^128 keys")
row("status", "withdrawn in 2005", "current standard")
row("", "brute-forceable", "not brute-forceable")
print()
print("  AES has about 2^72 times more keys than DES. That is the whole story:")
print("  both ciphers work, but DES's key is small enough to search.")
print()
