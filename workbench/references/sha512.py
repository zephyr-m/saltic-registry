# Эталоны для sha512: Python hashlib и hmac. Векторы FIPS 180-4 и сообщения у
# границ блока (111/112/128 байт) и случайные 0…400 байт — для SHA-512 и
# SHA-384 (с sha512 7); HMAC-SHA-512 и HMAC-SHA-384 — RFC 4231 (случаи 1, 2, 6:
# короткий ключ, «Jefe», ключ длиннее блока) и случайные ключи 0…200 байт.
# Пишет cases.saltic — группы CASES и CASES384 [hex сообщения, ответ] и
# HMACS [hex ключа, hex сообщения, HMAC-SHA-512, HMAC-SHA-384].
#   python3 -I workbench/references/sha512.py
import hashlib, hmac, random, os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "seal", "sha512", "checks")
rng = random.Random(2026_11_22)
messages = [b"", b"abc", b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"]
for n in [111, 112, 127, 128, 129, 239, 240, 256]:
    messages.append(bytes(rng.randrange(256) for _ in range(n)))
for _ in range(25):
    messages.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 400))))

# FIPS 180-4 / NIST — SHA-384 «abc» и двухблочное сообщение
assert hashlib.sha384(b"abc").hexdigest() == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
assert hashlib.sha384(messages[2]).hexdigest() == "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
# RFC 4231: случаи 1, 2, 6
RFC = [(bytes([11] * 20), b"Hi There",
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"),
       (b"Jefe", b"what do ya want for nothing?",
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"),
       (bytes([170] * 131), b"Test Using Larger Than Block-Size Key - Hash Key First",
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952")]
macs = []
for key, message, long, short in RFC:
    assert hmac.new(key, message, hashlib.sha512).hexdigest() == long
    assert hmac.new(key, message, hashlib.sha384).hexdigest() == short
    macs.append((key, message))
print("FIPS 180-4 (SHA-384) и RFC 4231: сошлись")
for _ in range(12):
    key = bytes(rng.randrange(256) for _ in range(rng.randint(0, 200)))
    macs.append((key, bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))))

def rows(name, pairs):
    out = [name + " = ["]
    for i, row in enumerate(pairs):
        tail = "," if i < len(pairs) - 1 else ""
        out.append("    [" + ", ".join('"' + cell + '"' for cell in row) + "]" + tail)
    return out + ["]"]

lines = ["-- cases — эталоны для sha512 (делает workbench/references/sha512.py, руками не править).", ""]
lines += rows("CASES", [(m.hex(), hashlib.sha512(m).hexdigest()) for m in messages]) + [""]
lines += rows("CASES384", [(m.hex(), hashlib.sha384(m).hexdigest()) for m in messages]) + [""]
lines += rows("HMACS", [(k.hex(), m.hex(), hmac.new(k, m, hashlib.sha512).hexdigest(), hmac.new(k, m, hashlib.sha384).hexdigest()) for k, m in macs])
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines) + "\n")
print(len(messages), "сообщений,", len(macs), "HMAC")
