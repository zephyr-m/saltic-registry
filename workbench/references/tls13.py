# Эталоны для tls13: ключевое расписание TLS 1.3 (RFC 8446 §7.1, SHA-256) на
# Python hmac и hashlib — своя независимая запись; сверено с RFC 8448 (early
# secret, derived). ClientHello собран по RFC 8446 §4.1.2 на struct, ServerHello
# — разобранные эталонные ответы (обычный, HelloRetryRequest, не 1.3, чужой шифр
# и группа). Пишет cases.saltic — группу CASES:
#   [«schedule», hex общего секрета, hex H(CH..SH), hex H(CH..sFin),
#    c hs, s hs, c ap, s ap, ключ и iv клиента hs, ключ и iv сервера hs,
#    ключ и iv клиента ap, ключ и iv сервера ap, finished клиента от H(CH..sFin)]
#   [«client», hex random, hex session, hex открытого ключа, имя хоста, hex ClientHello]
#   [«server», hex ServerHello, hex открытого ключа сервера или «», ошибка или «»]
#   [«nonce», hex iv, номер записи, hex nonce]
#   python3 -I workbench/references/tls13.py
import hashlib, hmac, os, random, struct

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "tls13", "checks")
rng = random.Random(2026_12_04)
EMPTY = hashlib.sha256(b"").digest()
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

def extract(salt, ikm):
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()

def expand(prk, info, length):
    made, block, n = b"", b"", 1
    while len(made) < length:
        block = hmac.new(prk, block + info + bytes([n]), hashlib.sha256).digest()
        made, n = made + block, n + 1
    return made[:length]

def label(secret, name, context, length):
    full = b"tls13 " + name.encode()
    return expand(secret, struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context, length)

early = extract(b"", bytes(32))
assert early.hex() == "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
assert label(early, "derived", EMPTY, 32).hex() == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"

def schedule(shared, hello_hash, finish_hash):
    hs = extract(label(early, "derived", EMPTY, 32), shared)
    c_hs, s_hs = label(hs, "c hs traffic", hello_hash, 32), label(hs, "s hs traffic", hello_hash, 32)
    master = extract(label(hs, "derived", EMPTY, 32), bytes(32))
    c_ap, s_ap = label(master, "c ap traffic", finish_hash, 32), label(master, "s ap traffic", finish_hash, 32)
    keys = []
    for secret in [c_hs, s_hs, c_ap, s_ap]:
        keys += [label(secret, "key", b"", 16), label(secret, "iv", b"", 12)]
    finished = hmac.new(label(c_hs, "finished", b"", 32), finish_hash, hashlib.sha256).digest()
    return [c_hs, s_hs, c_ap, s_ap] + keys + [finished]

def noise(n):
    return bytes(rng.randrange(256) for _ in range(n))

def ext(kind, data):
    return struct.pack(">HH", kind, len(data)) + data

def client(rand, session, public, host):
    name = host.encode()
    exts = ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
    exts += ext(10, struct.pack(">HH", 2, 0x001d))
    exts += ext(13, struct.pack(">HHHH", 6, 0x0403, 0x0804, 0x0401))
    exts += ext(43, bytes([2]) + struct.pack(">H", 0x0304))
    exts += ext(51, struct.pack(">HHH", 36, 0x001d, 32) + public)
    body = struct.pack(">H", 0x0303) + rand + bytes([len(session)]) + session + struct.pack(">HH", 2, 0x1301) + bytes([1, 0]) + struct.pack(">H", len(exts)) + exts
    return bytes([1]) + len(body).to_bytes(3, "big") + body

def server(rand, session, suite, version, group, public):
    exts = ext(43, struct.pack(">H", version)) + ext(51, struct.pack(">HH", group, len(public)) + public)
    body = struct.pack(">H", 0x0303) + rand + bytes([len(session)]) + session + struct.pack(">H", suite) + bytes([0]) + struct.pack(">H", len(exts)) + exts
    return bytes([2]) + len(body).to_bytes(3, "big") + body

rows = []
for _ in range(6):
    shared, h1, h2 = noise(32), noise(32), noise(32)
    rows.append(["schedule", shared.hex(), h1.hex(), h2.hex()] + [v.hex() for v in schedule(shared, h1, h2)])
for host in ["example.com", "api.binance.com", "localhost"]:
    r, s, p = noise(32), noise(32), noise(32)
    rows.append(["client", r.hex(), s.hex(), p.hex(), host, client(r, s, p, host).hex()])
key = noise(32)
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0304, 0x001d, key).hex(), key.hex(), ""])
rows.append(["server", server(RETRY, noise(32), 0x1301, 0x0304, 0x001d, noise(32)).hex(), "", "Retry"])
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0303, 0x001d, noise(32)).hex(), "", "NotTls13"])
rows.append(["server", server(noise(32), noise(32), 0x1302, 0x0304, 0x001d, noise(32)).hex(), "", "UnsupportedSuite"])
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0304, 0x0017, noise(65)).hex(), "", "UnsupportedGroup"])
for seq in [0, 1, 255, 256, 65537, 2 ** 40 + 7]:
    iv = noise(12)
    padded = bytes(4) + seq.to_bytes(8, "big")
    rows.append(["nonce", iv.hex(), str(seq), bytes(a ^ b for a, b in zip(iv, padded)).hex()])

lines = ["-- cases — эталоны для tls13 (делает workbench/references/tls13.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("tls13: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
