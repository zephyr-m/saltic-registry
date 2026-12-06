# Эталоны для hkdf: HKDF по RFC 5869 с SHA-256 и SHA-384 на Python hmac и
# hashlib (своего hkdf в стандартной библиотеке нет — восемь строк ниже),
# сверенный с векторами RFC 5869 A.1–A.3, RFC 8448 (TLS 1.3: early secret и
# Derive-Secret «derived»), SHA-384 — с openssl kdf 3.6 (HKDF и TLS13-KDF:
# early secret, «derived», «traffic upd»; с hkdf 4). Пишет cases.saltic — группу CASES
# (ширина — байт хеша: 32 — SHA-256, 48 — SHA-384):
#   [«extract», ширина, hex соли, hex материала, hex PRK]
#   [«expand», ширина, hex PRK, hex info, длина, hex ответа]
#   [«label», ширина, hex секрета, метка, hex контекста, длина, hex ответа] — HKDF-Expand-Label TLS 1.3
#   python3 -I workbench/references/hkdf.py
import hashlib, hmac, random, os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "seal", "hkdf", "checks")
rng = random.Random(2026_12_04)
HASHES = {32: hashlib.sha256, 48: hashlib.sha384}

def extract(salt, ikm, width=32):
    return hmac.new(salt or bytes(width), ikm, HASHES[width]).digest()

def expand(prk, info, length, width=32):
    made, block, n = b"", b"", 1
    while len(made) < length:
        block = hmac.new(prk, block + info + bytes([n]), HASHES[width]).digest()
        made, n = made + block, n + 1
    return made[:length]

def expand_label(secret, label, context, length, width=32):
    name = b"tls13 " + label.encode()
    info = length.to_bytes(2, "big") + bytes([len(name)]) + name + bytes([len(context)]) + context
    return expand(secret, info, length, width)

# RFC 5869 A.1–A.3
assert extract(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22).hex() == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
assert expand(bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42).hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
assert extract(b"", b"\x0b" * 22).hex() == "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
# RFC 8448, простое рукопожатие 1-RTT
early = extract(b"", bytes(32))
assert early.hex() == "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
assert expand_label(early, "derived", hashlib.sha256(b"").digest(), 32).hex() == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
# SHA-384 — ответы openssl kdf 3.6 (HKDF EXTRACT_ONLY, TLS13-KDF EXPAND_ONLY, 05.12.2026)
early384 = extract(b"", bytes(48), 48)
assert early384.hex() == "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5"
assert expand_label(early384, "derived", hashlib.sha384(b"").digest(), 48, 48).hex() == "1591dac5cbbf0330a4a84de9c753330e92d01f0a88214b4464972fd668049e93e52f2b16fad922fdc0584478428f282b"
assert expand_label(early384, "traffic upd", b"", 48, 48).hex() == "f88095e8c8849b1399d4ade5457f8e021bcdb98b4c7b7c21ccd50830e09eea0edfea41fda81ae6fa9efafeb91f42ac23"
assert expand_label(early384, "key", b"", 32, 48).hex() == "ebcdc973d6a2f2183366ca8b2fd863591bf528b2524b5cd7c66cf7a70467b6cf"

rows = []
def row_extract(salt, ikm, width=32):
    rows.append(["extract", str(width), salt.hex(), ikm.hex(), extract(salt, ikm, width).hex()])
def row_expand(prk, info, length, width=32):
    rows.append(["expand", str(width), prk.hex(), info.hex(), str(length), expand(prk, info, length, width).hex()])
def row_label(secret, label, context, length, width=32):
    rows.append(["label", str(width), secret.hex(), label, context.hex(), str(length), expand_label(secret, label, context, length, width).hex()])
def noise(low, high):
    return bytes(rng.randrange(256) for _ in range(rng.randint(low, high)))

row_extract(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22)
row_extract(bytes(range(0x60, 0xb0)), bytes(range(0x00, 0x50)))
row_extract(b"", b"\x0b" * 22)
row_extract(b"", bytes(32))
row_expand(bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
row_expand(extract(bytes(range(0x60, 0xb0)), bytes(range(0x00, 0x50))), bytes(range(0xb0, 0x100)), 82)
row_expand(bytes.fromhex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"), b"", 42)
for length in [0, 1, 31, 32, 33, 64, 65, 255 * 32]:
    row_expand(noise(32, 32), noise(0, 40), length)
for _ in range(12):
    row_extract(noise(0, 80), noise(0, 120))
    row_expand(noise(32, 32), noise(0, 60), rng.randint(1, 200))
row_label(early, "derived", hashlib.sha256(b"").digest(), 32)
for label, length in [("c hs traffic", 32), ("s hs traffic", 32), ("finished", 32), ("key", 16), ("iv", 12), ("c ap traffic", 32), ("exp master", 32), ("res master", 32)]:
    row_label(noise(32, 32), label, noise(32, 32), length)
row_label(noise(32, 32), "key", b"", 16)
row_label(noise(32, 32), "iv", b"", 12)
# SHA-384 (с hkdf 4)
row_extract(b"", bytes(48), 48)
row_label(early384, "derived", hashlib.sha384(b"").digest(), 48, 48)
row_label(early384, "traffic upd", b"", 48, 48)
for length in [0, 1, 47, 48, 49, 96, 97, 255 * 48]:
    row_expand(noise(48, 48), noise(0, 40), length, 48)
for _ in range(6):
    row_extract(noise(0, 80), noise(0, 120), 48)
for label, length in [("c hs traffic", 48), ("finished", 48), ("key", 32), ("iv", 12), ("traffic upd", 48)]:
    row_label(noise(48, 48), label, noise(48, 48), length, 48)

lines = ["-- cases — эталоны для hkdf (делает workbench/references/hkdf.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("hkdf: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
