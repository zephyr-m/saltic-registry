# Эталоны для sha3: Python hashlib (sha3_256, sha3_512, shake_128, shake_256).
# Сообщения: пустое, «abc», 200 байт 0xA3 (пример NIST к FIPS 202), длины вокруг
# rate (135/136/137 — SHA3-256 и SHAKE256, 71/72/73 — SHA3-512, 167/168/169 —
# SHAKE128), случайные 0…400 байт и длинное 3000 байт; SHAKE — вывод 0, 1, 32,
# 168, 500 байт. MILLION — SHA3-256 от миллиона «a» (длинный ввод и замер).
# Пишет cases.saltic — группы SHA256 и SHA512 [hex сообщения, ответ],
# SHAKE128 и SHAKE256 [hex сообщения, длина, ответ], MILLION.
#   python3 -I workbench/references/sha3.py
import hashlib, random, os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "seal", "sha3", "checks")
rng = random.Random(2026_12_06)

def noise(n):
    return bytes(rng.randrange(256) for _ in range(n))

base = [b"", b"abc", bytes([0xA3] * 200)]
around = {136: [135, 136, 137], 72: [71, 72, 73], 168: [167, 168, 169]}
tail = [noise(rng.randint(0, 400)) for _ in range(8)] + [noise(3000)]

def messages(rates):
    out = list(base)
    for rate in rates:
        out += [noise(n) for n in around[rate]]
    return out + tail

# FIPS 202 / NIST: «abc» и миллион «a»
assert hashlib.sha3_256(b"abc").hexdigest() == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
assert hashlib.sha3_512(b"abc").hexdigest() == "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
assert hashlib.shake_128(b"").hexdigest(32) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
million = hashlib.sha3_256(b"a" * 1000000).hexdigest()
assert million == "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1"
print("FIPS 202 (abc, миллион a, SHAKE128 пустой): сошлись")

def rows(name, table):
    out = [name + " = ["]
    for i, row in enumerate(table):
        comma = "," if i < len(table) - 1 else ""
        cells = [str(cell) if isinstance(cell, int) else '"' + cell + '"' for cell in row]
        out.append("    [" + ", ".join(cells) + "]" + comma)
    return out + ["]"]

def shaken(hasher, pool):
    return [(m.hex(), n, hasher(m).hexdigest(n)) for m in pool for n in [0, 1, 32, 168, 500]]

short = messages([136])
long = messages([72])
lines = ["-- cases — эталоны для sha3 (делает workbench/references/sha3.py, руками не править).", ""]
lines += rows("SHA256", [(m.hex(), hashlib.sha3_256(m).hexdigest()) for m in short]) + [""]
lines += rows("SHA512", [(m.hex(), hashlib.sha3_512(m).hexdigest()) for m in long]) + [""]
lines += rows("SHAKE128", shaken(hashlib.shake_128, messages([168])[:9])) + [""]
lines += rows("SHAKE256", shaken(hashlib.shake_256, messages([136])[:9])) + [""]
lines += ['MILLION = "' + million + '"']
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines) + "\n")
print(len(short), "SHA3-256,", len(long), "SHA3-512, по 45 SHAKE128 и SHAKE256")
