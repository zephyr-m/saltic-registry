# Эталоны для tls13: ключевое расписание TLS 1.3 (RFC 8446 §7.1) на Python hmac
# и hashlib — своя независимая запись; наборы 0x1301 (SHA-256, ключ 16) и
# 0x1302 (SHA-384, ключ 32; с tls13 12); сверено с RFC 8448 (early secret,
# derived), SHA-384 — с openssl kdf 3.6 (early secret, derived, «traffic upd»,
# «key»). KeyUpdate (§7.2) — секрет N+1 = Expand-Label(N, «traffic upd», «», Hash.length).
# ClientHello собран по RFC 8446 §4.1.2 на struct (наборы 0x1301 и 0x1302,
# группы X25519, secp256r1 и secp384r1 (с tls13 16), доля одной группы, cookie, подписи 8 схем,
# status_request — OCSP stapling, RFC 6066 §8, с tls13 23), ServerHello и
# HelloRetryRequest — разобранные эталонные ответы (обычные, не 1.3, чужой шифр
# и группа); пример RFC 8448 §5 «HelloRetryRequest» (X25519 → P-256 с cookie)
# — байты из RFC, сверены здесь: длины, ECDH P-256 на целых Python по SEC 1
# (секрет и открытый ключ клиента, общий секрет), хеш переписки с
# message_hash (§4.4.1) и секреты c/s hs traffic. С tls13 14: набор 0x1303
# (ChaCha20-Poly1305, SHA-256, ключ 32) в ClientHello и расписании, ALPN (RFC
# 7301, расширение 16) в ClientHello и EncryptedExtensions. С tls13 18: HelloRetryRequest
# без key_share (только cookie; группа «0») и пустой — BadHello. Пишет cases.saltic — группу CASES:
#   [«schedule», набор, hex общего секрета, hex H(CH..SH), hex H(CH..sFin),
#    c hs, s hs, c ap, s ap, ключ и iv клиента hs, ключ и iv сервера hs,
#    ключ и iv клиента ap, ключ и iv сервера ap, finished клиента от H(CH..sFin)]
#   [«renew», набор, hex секрета, hex следующего, hex его ключа, hex его iv]
#   [«client», hex random, hex session, группа, hex открытого ключа, имя хоста,
#    hex cookie или «», протоколы ALPN через запятую или «», hex ClientHello]
#   [«alpn», hex EncryptedExtensions, предложенные через запятую или «»,
#    выбранный или «», ошибка или «»]
#   [«server», hex ServerHello, группа или «», hex открытого ключа сервера или «», набор или «», ошибка или «»]
#   [«retry», hex HelloRetryRequest, группа или «», hex cookie или «», набор или «», ошибка или «»]
#   [«rehash», набор, hex ClientHello, hex message_hash]
#   [«rfc8448», секрет P-256 клиента, ключ сервера, CH1, HRR, CH2, SH2, общий
#    секрет, хеш переписки, c hs traffic, s hs traffic] — всё hex
#   [«nonce», hex iv, номер записи, hex nonce]
#   [«update», набор, секрет отправки, секрет приёма, hex сообщений после
#    Finished, ошибка или «», номер записи приёма после, секрет приёма после, его
#    ключ и iv, секрет отправки после, его ключ, hex ответного KeyUpdate или «»]
#   [«rekey», набор, секрет отправки, request_update, следующий секрет, его ключ
#    и iv, hex своего KeyUpdate] — с tls13 20, exchange/rekeying
#   (с tls13 21 — группа RESUMED, с 22 — EARLY: 0-RTT; описаны ниже)
#   python3 -I workbench/references/tls13.py
import hashlib, hmac, os, random, struct, subprocess, tempfile

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "contact", "talk", "tls13", "checks")
rng = random.Random(2026_12_04)
EMPTY = hashlib.sha256(b"").digest()
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

# набор → [хеш, байт хеша, байт ключа записи]
SUITES = {0x1301: [hashlib.sha256, 32, 16], 0x1302: [hashlib.sha384, 48, 32], 0x1303: [hashlib.sha256, 32, 32]}
HTTP = ["http/1.1"]
HYBRID = 0x11EC

def extract(salt, ikm, suite=0x1301):
    algo, width, _ = SUITES[suite]
    return hmac.new(salt or bytes(width), ikm, algo).digest()

def expand(prk, info, length, suite=0x1301):
    made, block, n = b"", b"", 1
    while len(made) < length:
        block = hmac.new(prk, block + info + bytes([n]), SUITES[suite][0]).digest()
        made, n = made + block, n + 1
    return made[:length]

def label(secret, name, context, length, suite=0x1301):
    full = b"tls13 " + name.encode()
    return expand(secret, struct.pack(">H", length) + bytes([len(full)]) + full + bytes([len(context)]) + context, length, suite)

early = extract(b"", bytes(32))
assert early.hex() == "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
assert label(early, "derived", EMPTY, 32).hex() == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
# SHA-384 — ответы openssl kdf 3.6 (HKDF EXTRACT_ONLY, TLS13-KDF EXPAND_ONLY, 05.12.2026)
early384 = extract(b"", bytes(48), 0x1302)
assert early384.hex() == "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5"
assert label(early384, "derived", hashlib.sha384(b"").digest(), 48, 0x1302).hex() == "1591dac5cbbf0330a4a84de9c753330e92d01f0a88214b4464972fd668049e93e52f2b16fad922fdc0584478428f282b"
assert label(early384, "traffic upd", b"", 48, 0x1302).hex() == "f88095e8c8849b1399d4ade5457f8e021bcdb98b4c7b7c21ccd50830e09eea0edfea41fda81ae6fa9efafeb91f42ac23"
assert label(early384, "key", b"", 32, 0x1302).hex() == "ebcdc973d6a2f2183366ca8b2fd863591bf528b2524b5cd7c66cf7a70467b6cf"

def schedule(shared, hello_hash, finish_hash, suite=0x1301):
    algo, width, size = SUITES[suite]
    empty = algo(b"").digest()
    start = extract(b"", bytes(width), suite)
    hs = extract(label(start, "derived", empty, width, suite), shared, suite)
    c_hs, s_hs = label(hs, "c hs traffic", hello_hash, width, suite), label(hs, "s hs traffic", hello_hash, width, suite)
    master = extract(label(hs, "derived", empty, width, suite), bytes(width), suite)
    c_ap, s_ap = label(master, "c ap traffic", finish_hash, width, suite), label(master, "s ap traffic", finish_hash, width, suite)
    keys = []
    for secret in [c_hs, s_hs, c_ap, s_ap]:
        keys += [label(secret, "key", b"", size, suite), label(secret, "iv", b"", 12, suite)]
    finished = hmac.new(label(c_hs, "finished", b"", width, suite), finish_hash, algo).digest()
    return [c_hs, s_hs, c_ap, s_ap] + keys + [finished]

def renew(secret, suite):
    algo, width, size = SUITES[suite]
    following = label(secret, "traffic upd", b"", width, suite)
    return [following, label(following, "key", b"", size, suite), label(following, "iv", b"", 12, suite)]

def noise(n):
    return bytes(rng.randrange(256) for _ in range(n))

def ext(kind, data):
    return struct.pack(">HH", kind, len(data)) + data

def names(protocols):
    return b"".join(bytes([len(p.encode())]) + p.encode() for p in protocols)

def client(rand, session, group, public, host, cookie, protocols=HTTP):
    name = host.encode()
    exts = ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
    if group == HYBRID:
        exts += ext(10, struct.pack(">HHHHH", 8, HYBRID, 0x001d, 0x0017, 0x0018))
    else:
        exts += ext(10, struct.pack(">HHHH", 6, 0x001d, 0x0017, 0x0018))
    exts += ext(13, struct.pack(">9H", 16, 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601))
    exts += ext(5, bytes([1, 0, 0, 0, 0]))
    exts += ext(43, bytes([2]) + struct.pack(">H", 0x0304))
    entries = struct.pack(">HH", group, len(public)) + public
    if group == HYBRID:
        entries += struct.pack(">HH", 0x001d, 32) + public[-32:]
    exts += ext(51, struct.pack(">H", len(entries)) + entries)
    if cookie:
        exts += ext(44, cookie)
    if protocols:
        exts += ext(16, struct.pack(">H", len(names(protocols))) + names(protocols))
    body = struct.pack(">H", 0x0303) + rand + bytes([len(session)]) + session + struct.pack(">HHHH", 6, 0x1301, 0x1302, 0x1303) + bytes([1, 0]) + struct.pack(">H", len(exts)) + exts
    return bytes([1]) + len(body).to_bytes(3, "big") + body

def encrypted(exts):
    body = struct.pack(">H", len(exts)) + exts
    return bytes([8]) + len(body).to_bytes(3, "big") + body

def alpn(protocols):
    return ext(16, struct.pack(">H", len(names(protocols))) + names(protocols))

def hello(rand, session, suite, exts):
    body = struct.pack(">H", 0x0303) + rand + bytes([len(session)]) + session + struct.pack(">H", suite) + bytes([0]) + struct.pack(">H", len(exts)) + exts
    return bytes([2]) + len(body).to_bytes(3, "big") + body

def server(rand, session, suite, version, group, public):
    return hello(rand, session, suite, ext(43, struct.pack(">H", version)) + ext(51, struct.pack(">HH", group, len(public)) + public))

def hrr(suite, version, group, cookie):
    exts = ext(43, struct.pack(">H", version))
    if group:
        exts += ext(51, struct.pack(">H", group))
    if cookie:
        exts += ext(44, cookie)
    return hello(RETRY, noise(32), suite, exts)

def message_hash(first, suite=0x1301):
    algo, width, _ = SUITES[suite]
    return bytes([254, 0, 0, width]) + algo(first).digest()

# P-256 (SEC 2, FIPS 186-4): точки в аффинных координатах, умножение — удвоение и сложение
P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
A = P - 3
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)

def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return (x, (slope * (p[0] - x) - p[1]) % P)

def times(k, point):
    made = None
    for bit in bin(k)[2:]:
        made = add(made, made)
        if bit == "1":
            made = add(made, point)
    return made

def point(data):
    return (int.from_bytes(data[1:33], "big"), int.from_bytes(data[33:65], "big"))

def encoded(p):
    return b"\x04" + p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")

# RFC 8448 §5 «HelloRetryRequest» — байты из текста RFC
CH1 = bytes.fromhex("010000b00303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee9258a346677b6f000006130113031302010000810000000b0009000006736572766572ff01000100000a00080006001d00170018003300260024001d0020e8e8e3f3b93a25ed97a14a7dcacb8a272c6288e585c6484d05262fcad062ad1f002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001")
HRR = bytes.fromhex("020000ac0303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c001301000084003300020017002c0074007271dcd04bb88bc3189119398a00000000eefafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934b0002b00020304")
CH2 = bytes.fromhex("010001fc0303b0b1c5a5aa37c5919f2ed1d5c6fff7fcb7849716945a2b8cee9258a346677b6f000006130113031302010001cd0000000b0009000006736572766572ff01000100000a00080006001d001700180033004700450017004104a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f0151812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002c0074007271dcd04bb88bc3189119398a00000000eefafc76c146b823b096f8aacad365dd0030953f4edf625636e5f21bb2e23fcc654b1b5b40318d10d137abcbb87574e36e8a1f025f7dfa5d6e50781b5eda4aa15b0c8be778257d16aa3030e9e7841dd9e4c0342267e8ca0caf571fb2b7cff0f934b0002d00020101001c00024001001500af" + "00" * 175)
SH2 = bytes.fromhex("020000770303bb341d847fd789c47c387172dc0c9bf147fccacb5043d86ca4c598d3ff571b9800130100004f003300450017004104583e054b7a66672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8de6776f5b04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad7d002b00020304")
CLIENT = bytes.fromhex("ab5473467e19346ceb0a0414e41da21d4d2445bc3025afe97c4e8dc8d513da39")
CLIENT_PUBLIC = bytes.fromhex("04a6da7392ec591e17abfd535964b99894d13befb221b3def2ebe3830eac8f0151812677c4d6d2237e85cf01d6910cfb83954e76ba7352830534159897e8065780")
SERVER = bytes.fromhex("8c510601f9765bfb8ed693449a48989859b5cfa879cb9f5443c41c5ff10634ed")
SERVER_PUBLIC = bytes.fromhex("04583e054b7a66672ae020ad9d2686fcc85b5ad41a134a0f03ee72b893052bd85b4c8de6776f5b04ac07d83540eab3e3d9c547bc6528c4317d294686093a6cad7d")
IKM = bytes.fromhex("c142ce13ca11b5c2233652e63ad3d97844f1621fbfb9de69d547dc8fedeabeb4")
HELLO_HASH = bytes.fromhex("8aa8e828ec2f8a884fec95a3139de01c15a3daa7ff5bfc3f4bfcc21b438d7bf8")
C_HS = bytes.fromhex("158aa7ab8855073582b41d674b4055cabcc534728f659314861b4e08e2011566")
S_HS = bytes.fromhex("3403e781e2af7b6508da28574f6e95a1abf162de83a97927c37672a4a0cef8a1")
COOKIE = HRR[54:170]

assert [len(CH1), len(HRR), len(CH2), len(SH2)] == [180, 176, 512, 123]
assert COOKIE[:2] == bytes.fromhex("0072") and len(COOKIE) == 116 and HRR[50:54] == bytes.fromhex("002c0074")
assert encoded(times(int.from_bytes(CLIENT, "big"), G)) == CLIENT_PUBLIC
assert encoded(times(int.from_bytes(SERVER, "big"), G)) == SERVER_PUBLIC
assert times(int.from_bytes(CLIENT, "big"), point(SERVER_PUBLIC))[0].to_bytes(32, "big") == IKM
assert hashlib.sha256(message_hash(CH1) + HRR + CH2 + SH2).digest() == HELLO_HASH
assert schedule(IKM, HELLO_HASH, HELLO_HASH)[:2] == [C_HS, S_HS]

rows = []
for _ in range(6):
    shared, h1, h2 = noise(32), noise(32), noise(32)
    rows.append(["schedule", "4865", shared.hex(), h1.hex(), h2.hex()] + [v.hex() for v in schedule(shared, h1, h2)])
for host in ["example.com", "api.binance.com", "localhost"]:
    r, s, p = noise(32), noise(32), noise(32)
    rows.append(["client", r.hex(), s.hex(), "29", p.hex(), host, "", ",".join(HTTP), client(r, s, 0x001d, p, host, b"").hex()])
for host, cookie in [("microsoft.com", COOKIE), ("server", b"")]:
    r, s = noise(32), noise(32)
    p = encoded(times(rng.randrange(1, 2 ** 255), G))
    rows.append(["client", r.hex(), s.hex(), "23", p.hex(), host, cookie.hex(), ",".join(HTTP), client(r, s, 0x0017, p, host, cookie).hex()])
key = noise(32)
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0304, 0x001d, key).hex(), "29", key.hex(), "4865", ""])
rows.append(["server", SH2.hex(), "23", SERVER_PUBLIC.hex(), "4865", ""])
rows.append(["server", server(RETRY, noise(32), 0x1301, 0x0304, 0x001d, noise(32)).hex(), "", "", "", "Retry"])
rows.append(["server", HRR.hex(), "", "", "", "Retry"])
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0303, 0x001d, noise(32)).hex(), "", "", "", "NotTls13"])
r, s, key = noise(32), noise(32), noise(32)
rows.append(["server", server(r, s, 0x1303, 0x0304, 0x001d, key).hex(), "29", key.hex(), "4867", ""])
r, s, key = noise(32), noise(32), noise(97)
rows.append(["server", server(r, s, 0x1301, 0x0304, 0x0018, key).hex(), "24", key.hex(), "4865", ""])
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0304, 0x0019, noise(133)).hex(), "", "", "", "UnsupportedGroup"])
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0304, 0x0017, noise(32)).hex(), "", "", "", "BadHello"])
rows.append(["retry", HRR.hex(), "23", COOKIE.hex(), "4865", ""])
rows.append(["retry", hrr(0x1301, 0x0304, 0x0017, b"").hex(), "23", "", "4865", ""])
rows.append(["retry", hrr(0x1301, 0x0304, 0x0018, b"").hex(), "24", "", "4865", ""])
rows.append(["retry", hrr(0x1301, 0x0304, 0x0019, b"").hex(), "", "", "", "UnsupportedGroup"])
rows.append(["retry", hrr(0x1301, 0x0303, 0x0017, b"").hex(), "", "", "", "NotTls13"])
rows.append(["retry", hrr(0x1303, 0x0304, 0x0017, b"").hex(), "23", "", "4867", ""])
rows.append(["retry", SH2.hex(), "", "", "", "BadHello"])
for first in [CH1, client(noise(32), noise(32), 0x001d, noise(32), "example.com", b"")]:
    rows.append(["rehash", "4865", first.hex(), message_hash(first).hex()])
rows.append(["rfc8448"] + [v.hex() for v in [CLIENT, SERVER_PUBLIC, CH1, HRR, CH2, SH2, IKM, HELLO_HASH, C_HS, S_HS]])
for seq in [0, 1, 255, 256, 65537, 2 ** 40 + 7]:
    iv = noise(12)
    padded = bytes(4) + seq.to_bytes(8, "big")
    rows.append(["nonce", iv.hex(), str(seq), bytes(a ^ b for a, b in zip(iv, padded)).hex()])
# с tls13 12: набор 0x1302 (SHA-384, AES-256-GCM) и KeyUpdate
for _ in range(3):
    shared, h1, h2 = noise(32), noise(48), noise(48)
    rows.append(["schedule", "4866", shared.hex(), h1.hex(), h2.hex()] + [v.hex() for v in schedule(shared, h1, h2, 0x1302)])
for suite, width in [(0x1301, 32), (0x1301, 32), (0x1302, 48), (0x1302, 48)]:
    secret = noise(width)
    rows.append(["renew", str(suite), secret.hex()] + [v.hex() for v in renew(secret, suite)])
rows.append(["renew", "4866", early384.hex()] + [v.hex() for v in renew(early384, 0x1302)])
key = noise(32)
rows.append(["server", server(noise(32), noise(32), 0x1302, 0x0304, 0x001d, key).hex(), "29", key.hex(), "4866", ""])
key = encoded(times(rng.randrange(1, 2 ** 255), G))
rows.append(["server", server(noise(32), noise(32), 0x1302, 0x0304, 0x0017, key).hex(), "23", key.hex(), "4866", ""])
cookie = noise(40)
rows.append(["retry", hrr(0x1302, 0x0304, 0x0017, cookie).hex(), "23", cookie.hex(), "4866", ""])
rows.append(["server", server(noise(32), noise(32), 0x1304, 0x0304, 0x001d, noise(32)).hex(), "", "", "", "UnsupportedSuite"])
rows.append(["rehash", "4866", CH1.hex(), message_hash(CH1, 0x1302).hex()])
# с tls13 14: набор 0x1303 (ChaCha20-Poly1305) и ALPN; без rng — переписки
# первых двух строк 0x1301 (секреты те же, ключи по 32 байта — сверены с openssl
# kdf 3.6 TLS13-KDF), random, session и доля — счётом байтов
for base in rows[:2]:
    shared, h1, h2 = (bytes.fromhex(v) for v in base[2:5])
    rows.append(["schedule", "4867", base[2], base[3], base[4]] + [v.hex() for v in schedule(shared, h1, h2, 0x1303)])
rows.append(["retry", hello(RETRY, bytes(32), 0x1304, ext(43, struct.pack(">H", 0x0304)) + ext(51, struct.pack(">H", 0x0017))).hex(), "", "", "", "UnsupportedSuite"])
for host, protocols in [("example.com", ["h2", "http/1.1"]), ("api.binance.com", [])]:
    r, s, p = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    rows.append(["client", r.hex(), s.hex(), "29", p.hex(), host, "", ",".join(protocols), client(r, s, 0x001d, p, host, b"", protocols).hex()])
rows.append(["alpn", encrypted(alpn(["h2"])).hex(), "h2,http/1.1", "h2", ""])
rows.append(["alpn", encrypted(ext(0, b"") + ext(10, struct.pack(">HH", 2, 0x001d)) + alpn(HTTP)).hex(), "http/1.1", "http/1.1", ""])
rows.append(["alpn", encrypted(b"").hex(), "http/1.1", "", ""])
rows.append(["alpn", encrypted(ext(0, b"")).hex(), "h2,http/1.1", "", ""])
rows.append(["alpn", encrypted(alpn(["spdy/3.1"])).hex(), "h2,http/1.1", "", "UnofferedProtocol"])
rows.append(["alpn", encrypted(alpn(["h2"])).hex(), "", "", "UnofferedProtocol"])
rows.append(["alpn", encrypted(alpn(["h2", "http/1.1"])).hex(), "h2,http/1.1", "", "BadHello"])
rows.append(["alpn", encrypted(ext(16, struct.pack(">H", 0))).hex(), "h2", "", "BadHello"])
rows.append(["alpn", encrypted(alpn(["h2"]))[:-2].hex(), "h2", "", "BadHello"])
# с tls13 18: HelloRetryRequest без key_share (§4.1.4) — только cookie: группа
# прежняя (0 — «не просил»), второй ClientHello — та же доля X25519 и cookie;
# ни группы, ни cookie — HelloRetryRequest ничего не меняет — BadHello
cookie = noise(48)
rows.append(["retry", hrr(0x1301, 0x0304, None, cookie).hex(), "0", cookie.hex(), "4865", ""])
rows.append(["retry", hrr(0x1302, 0x0304, None, cookie).hex(), "0", cookie.hex(), "4866", ""])
rows.append(["retry", hrr(0x1301, 0x0304, None, b"").hex(), "", "", "", "BadHello"])
r, s, p = noise(32), noise(32), noise(32)
rows.append(["client", r.hex(), s.hex(), "29", p.hex(), "example.com", cookie.hex(), ",".join(HTTP), client(r, s, 0x001d, p, "example.com", cookie).hex()])
r, s = noise(32), noise(32)
p = noise(97)
rows.append(["client", r.hex(), s.hex(), "24", p.hex(), "example.com", cookie.hex(), ",".join(HTTP), client(r, s, 0x0018, p, "example.com", cookie).hex()])
# с tls13 20: KeyUpdate (§4.6.3) целиком — exchange/rekeying. Сообщение
# KeyUpdate = 24, длина 1, request_update. Приём: ключи приёма N+1 и номер 0
# (до — 5), на 1 — свой KeyUpdate(0) прежним ключом отправки (номер 1) и ключи
# отправки N+1; 2 и 255 — BadKeyUpdate (illegal_parameter), тело 2 байта —
# BadKeyUpdate (decode_error), KeyUpdate не последним — UnexpectedRecord,
# недочитанный — ничего не меняет; NewSessionTicket перед KeyUpdate пропускается.
# Свой KeyUpdate по вызову — запись прежним ключом, потом ключи отправки N+1.
def key_update(wanted):
    return bytes([24, 0, 0, 1, wanted])

def update(suite, inbox, error=""):
    algo, width, size = SUITES[suite]
    up, down = noise(width), noise(width)
    received = renew(down, suite) if error == "" and inbox[-5:-1] == bytes([24, 0, 0, 1]) else [down, label(down, "key", b"", size, suite), label(down, "iv", b"", 12, suite)]
    got = "0" if received[0] != down else "5"
    asked = error == "" and inbox[-5:] == key_update(1)
    sending = renew(up, suite) if asked else [up, label(up, "key", b"", size, suite), label(up, "iv", b"", 12, suite)]
    reply = key_update(0).hex() if asked else ""
    rows.append(["update", str(suite), up.hex(), down.hex(), inbox.hex(), error, got] + [v.hex() for v in received] + [v.hex() for v in sending[:2]] + [reply])

def rekey(suite, wanted):
    algo, width, size = SUITES[suite]
    up = noise(width)
    rows.append(["rekey", str(suite), up.hex(), str(wanted)] + [v.hex() for v in renew(up, suite)] + [key_update(wanted).hex()])

update(0x1301, key_update(0))
update(0x1301, key_update(1))
update(0x1302, key_update(1))
update(0x1303, key_update(0))
update(0x1301, bytes([4, 0, 0, 8]) + noise(8) + key_update(1))
update(0x1301, key_update(2), "BadKeyUpdate")
update(0x1302, key_update(255), "BadKeyUpdate")
update(0x1301, bytes([24, 0, 0, 2, 1, 0]), "BadKeyUpdate")
update(0x1301, key_update(0) + bytes([4, 0, 0, 5]), "UnexpectedRecord")
update(0x1301, key_update(1)[:4])
rekey(0x1301, 1)
rekey(0x1302, 0)
rekey(0x1303, 1)

# с tls13 21: возобновление по PSK (RFC 8446 §4.2.11, §4.6.1, §7.1) —
# exchange/resumption и exchange/ticket. RFC 8448 §3: NewSessionTicket, «res
# master», PSK = Expand-Label(res master, «resumption», nonce); §4 «Resumed 0-RTT
# Handshake» без 0-RTT: early secret из PSK, binder — HMAC ключом «finished» от
# Derive-Secret(early, «res binder», «») над хешем усечённого ClientHello (до
# списка binders), ServerHello с selected_identity 0, секрет рукопожатия и c hs
# traffic. Байты — из текста RFC. Пишет вторую группу RESUMED:
#   [«ticket», hex NewSessionTicket, hex res master, набор, hex identity,
#    lifetime, age_add, hex PSK, ошибка или «»]
#   [«binder», набор, hex PSK, hex хеша усечённого ClientHello, hex binder]
#   [«early», набор, hex PSK, hex early, hex общего секрета, hex секрета
#    рукопожатия, hex хеша CH..SH, hex c hs traffic]
#   [«attach», набор, hex PSK или «» (билета нет — только psk_key_exchange_modes),
#    hex identity, age_add, возраст мс, hex ClientHello,
#    hex переписки до него или «», hex ClientHello с PSK]
#   [«offers», hex identity, хост билета, lifetime, выдан мс, хост, сейчас мс, yes/no]
#   [«granted», набор билета, предложен yes/no, resumed yes/no, набор сервера,
#    hex PSK для расписания или «», ошибка или «»]
#   [«hello», hex своего session, hex HelloRetryRequest или «», hex ServerHello,
#    ошибка или «», resumed yes/no] — legacy_session_id_echo, key_share с группой 0
#    и без key_share, supported_versions HelloRetryRequest и ServerHello
RES_NST = bytes.fromhex("040000c90000001efad6aac502000000b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934ae4d3570008002a000400000400")
RES_FINAL = bytes.fromhex("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")
RES_FINAL_HASH = bytes.fromhex("209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d")
RES_MASTER = bytes.fromhex("7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c")
RES_PSK = bytes.fromhex("4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3")
RES_PREFIX = bytes.fromhex("010001fc03031bc3ceb6bbe39cff938355b5a50adb6db21b7a6af649d7b4bc419d7876487d95000006130113031302010001cd0000000b0009000006736572766572ff01000100000a00140012001d00170018001901000101010201030104003300260024001d0020e4ffb68ac05f8d96c99da26698346c6be16482badddafe051a66b4f18d668f0b002a0000002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c0002400100150057" + "00" * 87 + "002900dd00b800b22c035d829359ee5ff7af4ec900000000262a6494dc486d2c8a34cb33fa90bf1b0070ad3c498883c9367c09a2be785abc55cd226097a3a982117283f82a03a143efd3ff5dd36d64e861be7fd61d2827db279cce145077d454a3664d4e6da4d29ee03725a6a4dafcd0fc67d2aea70529513e3da2677fa5906c5b3f7d8f92f228bda40dda721470f9fbf297b5aea617646fac5c03272e970727c621a79141ef5f7de6505e5bfbc388e93343694093934ae4d357fad6aacb")
RES_PREFIX_HASH = bytes.fromhex("63224b2e4573f2d3454ca84b9d009a04f6be9e05711a8396473aefa01e924a14")
RES_BINDER = bytes.fromhex("3add4fb2d8fdf822a0ca3cf7678ef5e88dae990141c5924d57bb6fa31b9e5f9d")
RES_EARLY = bytes.fromhex("9b2188e9b2fc6d64d71dc329900e20bb41915000f678aa839cbb797cb7d8332c")
RES_SH = bytes.fromhex("0200005c03033ccfd2dec890222763472ae8136777c9d7358777bb66e91ea5122495f559ea2d00130100003400290002000000330024001d0020121761ee42c333e1b9e77b60dd57c2053cd94512ab47f115e86eff50942cea31002b00020304")
RES_IKM = bytes.fromhex("f44194756ff9ec9d25180635d66ea6824c6ab3bf179977be37f723570e7ccb2e")
RES_HS = bytes.fromhex("005cb112fd8eb4ccc623bb88a07c64b3ede1605363fc7d0df8c7ce4ff0fb4ae6")
RES_HELLO_HASH = bytes.fromhex("f736cb34fe25e701551bee6fd24c1cc7102a7daf9405cb15d97aafe16f757d03")
RES_C_HS = bytes.fromhex("2faac08f851d35fea3604fcb4de82dc62c9b164a70974d0462e27f1ab278700f")
RES_IDENTITY = RES_NST[17:17 + 178]

def ticket_of(message, master, suite):
    lifetime, added = struct.unpack(">II", message[4:12])
    at = 13 + message[12]
    nonce = message[13:at]
    size = struct.unpack(">H", message[at:at + 2])[0]
    return message[at + 2:at + 2 + size], min(lifetime, 604800), added, label(master, "resumption", nonce, SUITES[suite][1], suite)

def binder(psk, summary, suite):
    algo, width, _ = SUITES[suite]
    key = label(extract(b"", psk, suite), "res binder", algo(b"").digest(), width, suite)
    return hmac.new(label(key, "finished", b"", width, suite), summary, algo).digest()

def attach(message, prefix, psk, identity, added, age, suite):
    algo, width, _ = SUITES[suite]
    entry = struct.pack(">H", len(identity)) + identity + struct.pack(">I", (age + added) % 2 ** 32)
    grown = bytearray(message + ext(45, bytes([1, 1])) + (ext(41, struct.pack(">H", len(entry)) + entry + bytes(3 + width)) if psk else b""))
    grown[1:4] = (len(grown) - 4).to_bytes(3, "big")
    at = 39 + grown[38]
    at += 2 + struct.unpack(">H", grown[at:at + 2])[0]
    at += 1 + grown[at]
    grown[at:at + 2] = struct.pack(">H", len(grown) - at - 2)
    if not psk:
        return bytes(grown)
    truncated = bytes(grown[:len(grown) - 3 - width])
    return truncated + struct.pack(">HB", width + 1, width) + binder(psk, algo(prefix + truncated).digest(), suite)

assert [len(RES_NST), len(RES_PREFIX), len(RES_SH)] == [205, 477, 96]
assert label(RES_FINAL, "res master", RES_FINAL_HASH, 32) == RES_MASTER
assert ticket_of(RES_NST, RES_MASTER, 0x1301) == (RES_IDENTITY, 30, 0xfad6aac5, RES_PSK) and len(RES_IDENTITY) == 178
assert extract(b"", RES_PSK) == RES_EARLY
assert hashlib.sha256(RES_PREFIX).digest() == RES_PREFIX_HASH and binder(RES_PSK, RES_PREFIX_HASH, 0x1301) == RES_BINDER
assert struct.unpack(">I", RES_PREFIX[-4:])[0] == (6 + 0xfad6aac5) % 2 ** 32
assert extract(label(RES_EARLY, "derived", EMPTY, 32), RES_IKM) == RES_HS and label(RES_HS, "c hs traffic", RES_HELLO_HASH, 32) == RES_C_HS

resumed = []
resumed.append(["ticket", RES_NST.hex(), RES_MASTER.hex(), "4865", RES_IDENTITY.hex(), "30", str(0xfad6aac5), RES_PSK.hex(), ""])
for suite in [0x1302, 0x1303]:
    master, nonce, identity = noise(SUITES[suite][1]), noise(8), noise(40)
    body = struct.pack(">II", 9000000, 77) + bytes([len(nonce)]) + nonce + struct.pack(">H", len(identity)) + identity + struct.pack(">H", 0)
    nst = bytes([4]) + len(body).to_bytes(3, "big") + body
    _, lifetime, added, psk = ticket_of(nst, master, suite)
    resumed.append(["ticket", nst.hex(), master.hex(), str(suite), identity.hex(), str(lifetime), str(added), psk.hex(), ""])
resumed.append(["ticket", RES_NST[:-1].hex(), RES_MASTER.hex(), "4865", "", "", "", "", "BadTicket"])
resumed.append(["ticket", (bytes([4, 0, 0, 13]) + bytes(9) + bytes(2) + bytes(2)).hex(), RES_MASTER.hex(), "4865", "", "", "", "", "BadTicket"])
resumed.append(["binder", "4865", RES_PSK.hex(), RES_PREFIX_HASH.hex(), RES_BINDER.hex()])
psk, summary = noise(48), noise(48)
resumed.append(["binder", "4866", psk.hex(), summary.hex(), binder(psk, summary, 0x1302).hex()])
resumed.append(["early", "4865", RES_PSK.hex(), RES_EARLY.hex(), RES_IKM.hex(), RES_HS.hex(), RES_HELLO_HASH.hex(), RES_C_HS.hex()])
for suite, prefix in [(0x1301, b""), (0x1303, b""), (0x1302, message_hash(CH1, 0x1302) + HRR)]:
    width = SUITES[suite][1]
    psk, identity, added, age = noise(width), noise(rng.randrange(1, 200)), rng.randrange(2 ** 32), rng.randrange(604800000)
    hello_message = client(noise(32), noise(32), 0x001d, noise(32), "example.com", b"")
    resumed.append(["attach", str(suite), psk.hex(), identity.hex(), str(added), str(age), hello_message.hex(), prefix.hex(), attach(hello_message, prefix, psk, identity, added, age, suite).hex()])
hello_message = client(noise(32), noise(32), 0x001d, noise(32), "example.com", b"")
resumed.append(["attach", "4865", "", "", "0", "0", hello_message.hex(), "", attach(hello_message, b"", b"", b"", 0, 0, 0x1301).hex()])
for host, lifetime, now, there, answer in [("example.com", 7200, 5000, "example.com", "yes"), ("example.com", 7200, 7199999, "example.com", "yes"), ("example.com", 7200, 7200000, "example.com", "no"), ("example.com", 7200, 5000, "example.org", "no"), ("example.com", 0, 0, "example.com", "no"), ("example.com", 7200, -1, "example.com", "no")]:
    resumed.append(["offers", "aa", host, str(lifetime), "1000000", there, str(1000000 + now), answer])
resumed.append(["offers", "", "example.com", "7200", "1000000", "example.com", "1005000", "no"])
for suite, offered, chosen, server_suite, error in [(0x1301, "yes", "yes", 0x1301, ""), (0x1301, "yes", "yes", 0x1303, ""), (0x1302, "yes", "yes", 0x1302, ""), (0x1301, "yes", "yes", 0x1302, "IllegalParameter"), (0x1301, "no", "yes", 0x1301, "IllegalParameter"), (0x1301, "yes", "no", 0x1302, ""), (0x1301, "no", "no", 0x1301, "")]:
    psk = noise(SUITES[suite][1])
    made = psk.hex() if chosen == "yes" and error == "" else ""
    resumed.append(["granted", str(suite), psk.hex(), offered, chosen, str(server_suite), made, error])

def answered(session, suite, exts):
    return hello(noise(32), session, suite, exts)

def asked(session, suite, exts):
    return hello(RETRY, session, suite, exts)

V13, V12 = ext(43, struct.pack(">H", 0x0304)), ext(43, struct.pack(">H", 0x0303))
def share(group, public):
    return ext(51, struct.pack(">HH", group, len(public)) + public)

mine, other = noise(32), noise(32)
cookie = noise(24)
resumed.append(["hello", "", "", RES_SH.hex(), "", "yes"])
resumed.append(["hello", mine.hex(), "", RES_SH.hex(), "IllegalParameter", ""])
resumed.append(["hello", mine.hex(), "", answered(mine, 0x1301, V13 + share(0x001d, noise(32))).hex(), "", "no"])
resumed.append(["hello", mine.hex(), "", answered(other, 0x1301, V13 + share(0x001d, noise(32))).hex(), "IllegalParameter", ""])
resumed.append(["hello", mine.hex(), "", answered(mine[:31], 0x1301, V13 + share(0x001d, noise(32))).hex(), "IllegalParameter", ""])
resumed.append(["hello", mine.hex(), "", answered(mine, 0x1301, V13 + share(0x001d, noise(32)) + ext(41, struct.pack(">H", 1))).hex(), "IllegalParameter", ""])
resumed.append(["hello", mine.hex(), "", answered(mine, 0x1301, V13 + share(0x001d, noise(32)) + ext(41, bytes(3))).hex(), "BadHello", ""])
resumed.append(["hello", mine.hex(), "", answered(mine, 0x1301, V13).hex(), "MissingExtension", ""])
resumed.append(["hello", mine.hex(), "", answered(mine, 0x1301, V13 + share(0, noise(32))).hex(), "UnsupportedGroup", ""])
resumed.append(["hello", mine.hex(), "", answered(mine, 0x1301, V12 + share(0x001d, noise(32))).hex(), "NotTls13", ""])
resumed.append(["hello", mine.hex(), asked(mine, 0x1301, V13 + ext(51, struct.pack(">H", 0)) + ext(44, cookie)).hex(), answered(mine, 0x1301, V13 + share(0x001d, noise(32))).hex(), "UnsupportedGroup", ""])
resumed.append(["hello", mine.hex(), asked(other, 0x1301, V13 + ext(51, struct.pack(">H", 0x0017))).hex(), answered(mine, 0x1301, V13 + share(0x0017, noise(65))).hex(), "IllegalParameter", ""])
resumed.append(["hello", mine.hex(), asked(mine, 0x1301, V13 + ext(51, struct.pack(">H", 0x0017))).hex(), answered(mine, 0x1301, V13 + share(0x0017, noise(65))).hex(), "", "no"])
resumed.append(["hello", mine.hex(), asked(mine, 0x1301, V13 + ext(44, cookie)).hex(), answered(mine, 0x1301, V12 + share(0x001d, noise(32))).hex(), "IllegalParameter", ""])
resumed.append(["hello", mine.hex(), asked(mine, 0x1301, V13 + ext(44, cookie)).hex(), answered(mine, 0x1301, share(0x001d, noise(32))).hex(), "IllegalParameter", ""])

# с tls13 22: ранние данные 0-RTT (RFC 8446 §4.2.10, §7.1) — exchange/early. RFC 8448
# §4 «Resumed 0-RTT Handshake»: ClientHello целиком (с binder), client_early_traffic_secret
# («c e traffic» от early из PSK по хешу ClientHello), ключ и iv ранних данных, запись
# «ABCDEF» (номер 0) и EndOfEarlyData (номер 1), EncryptedExtensions с early_data,
# c ap traffic по хешу до Finished сервера и Finished клиента — по хешу с
# EndOfEarlyData. Байты — из текста RFC. Пишет третью группу EARLY:
#   [«allowance», hex NewSessionTicket, hex res master, набор, max_early_data_size
#    или «», ошибка или «»]
#   [«allowed», PSK предложен yes/no, allowance, байт данных, yes/no]
#   [«flagged», набор, eager yes/no, hex PSK, hex identity, age_add, возраст мс,
#    hex ClientHello, hex ClientHello с early_data (если eager) и PSK]
#   [«early», набор, hex PSK, hex ClientHello, hex данных, hex c e traffic, hex
#    ключа, hex iv, hex записей данных или «», hex записи EndOfEarlyData или «»]
#   [«welcomed», hex EncryptedExtensions, eager yes/no, yes/no или «», ошибка или «»]
#   [«finished», hex переписки до Finished сервера, hex EndOfEarlyData, hex секрета
#    рукопожатия, hex c hs traffic, hex c ap traffic, hex Finished клиента]
E_HELLO = RES_PREFIX + bytes.fromhex("002120") + RES_BINDER
E_HELLO_HASH = bytes.fromhex("08ad0fa05d7c7233b1775ba2ff9f4c5b8b59276b7f227f13a976245f5d960913")
E_TRAFFIC = bytes.fromhex("3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62")
E_KEY = bytes.fromhex("920205a5b7bf2115e6fc5c2942834f54")
E_IV = bytes.fromhex("6d475f0993c8e564610db2b9")
E_RECORD = bytes.fromhex("1703030017ab1df420e75c457a7cc5d2844f76d5aee4b4edbf049be0")
E_END = bytes.fromhex("1703030015aca6fc944841298df99593725f9bf9754429b12f09")
E_EE = bytes.fromhex("080000280026000a00140012001d00170018001901000101010201030104001c0002400100000000002a0000")
E_SFIN = bytes.fromhex("1400002048d3e0e1b3d907c6acff145e16090388c77b05c050b634ab1a88bbd0dd1a34b2")
E_AP_HASH = bytes.fromhex("b0aeffc46a2cfe33114e6fd7d51f9f04b1ca3c497dab08934a774a9d9ad7dbf3")
E_C_AP = bytes.fromhex("2abbf2b8e381d23dbebe1dd2a7d16a8bf484cb4950d23fb7fb7fa8547062d9a1")
E_FINISHED = bytes.fromhex("7230a9c952c25cd6138fc5e6628308c41c5335dd81b9f96bcea50fd32bda416d")
E_EOED = bytes([5, 0, 0, 0])

def early_keys(psk, message, suite):
    width, size = SUITES[suite][1], SUITES[suite][2]
    secret = label(extract(b"", psk, suite), "c e traffic", SUITES[suite][0](message).digest(), width, suite)
    return secret, label(secret, "key", b"", size, suite), label(secret, "iv", b"", 12, suite)

def master_of(handshake, suite=0x1301):
    algo, width, _ = SUITES[suite]
    return extract(label(handshake, "derived", algo(b"").digest(), width, suite), bytes(width), suite)

assert [len(E_HELLO), len(E_EE), len(E_RECORD), len(E_END)] == [512, 44, 28, 26]
assert hashlib.sha256(E_HELLO).digest() == E_HELLO_HASH and early_keys(RES_PSK, E_HELLO, 0x1301) == (E_TRAFFIC, E_KEY, E_IV)
upto = E_HELLO + RES_SH + E_EE + E_SFIN
assert hashlib.sha256(upto).digest() == E_AP_HASH and label(master_of(RES_HS), "c ap traffic", E_AP_HASH, 32) == E_C_AP
assert hmac.new(label(RES_C_HS, "finished", b"", 32), hashlib.sha256(upto + E_EOED).digest(), hashlib.sha256).digest() == E_FINISHED
assert ticket_of(RES_NST, RES_MASTER, 0x1301)[0] == RES_IDENTITY and RES_NST[-8:] == bytes.fromhex("002a000400000400")

early_rows = []
early_rows.append(["allowance", RES_NST.hex(), RES_MASTER.hex(), "4865", "1024", ""])
def minted(extensions):
    body = struct.pack(">II", 7200, 5) + bytes([2]) + noise(2) + struct.pack(">H", 16) + noise(16) + struct.pack(">H", len(extensions)) + extensions
    return bytes([4]) + len(body).to_bytes(3, "big") + body
for extensions, allowance, error in [(ext(0xfafa, noise(3)) + ext(42, struct.pack(">I", 16384)), "16384", ""), (b"", "0", ""), (ext(0xfafa, b""), "0", ""), (ext(42, struct.pack(">H", 1024)), "", "BadTicket"), (ext(42, struct.pack(">I", 1024))[:-1], "", "BadTicket"), (ext(42, struct.pack(">I", 1024)) + bytes(3), "", "BadTicket")]:
    early_rows.append(["allowance", minted(extensions).hex(), noise(48).hex(), "4866", allowance, error])
for offered, allowance, size, answer in [("yes", 1024, 6, "yes"), ("yes", 1024, 1024, "yes"), ("yes", 1024, 1025, "no"), ("yes", 0, 6, "no"), ("no", 1024, 6, "no"), ("yes", 1024, 0, "no")]:
    early_rows.append(["allowed", offered, str(allowance), str(size), answer])
for suite, eager in [(0x1301, "yes"), (0x1302, "yes"), (0x1303, "no")]:
    width = SUITES[suite][1]
    psk, identity, added, age = noise(width), noise(rng.randrange(1, 200)), rng.randrange(2 ** 32), rng.randrange(604800000)
    hello_message = client(noise(32), noise(32), 0x001d, noise(32), "example.com", b"")
    flagged = hello_message + ext(42, b"") if eager == "yes" else hello_message
    early_rows.append(["flagged", str(suite), eager, psk.hex(), identity.hex(), str(added), str(age), hello_message.hex(), attach(flagged, b"", psk, identity, added, age, suite).hex()])
early_rows.append(["early", "4865", RES_PSK.hex(), E_HELLO.hex(), b"ABCDEF".hex(), E_TRAFFIC.hex(), E_KEY.hex(), E_IV.hex(), E_RECORD.hex(), E_END.hex()])
for suite in [0x1302, 0x1303]:
    psk, message, data = noise(SUITES[suite][1]), noise(300), noise(40)
    early_rows.append(["early", str(suite), psk.hex(), message.hex(), data.hex()] + [v.hex() for v in early_keys(psk, message, suite)] + ["", ""])
for message, eager, answer, error in [(E_EE, "yes", "yes", ""), (encrypted(alpn(HTTP)), "yes", "no", ""), (encrypted(alpn(HTTP) + ext(42, b"")), "yes", "yes", ""), (E_EE, "no", "", "UnsupportedExtension"), (encrypted(b""), "no", "no", ""), (encrypted(ext(42, b"\x00")), "yes", "", "BadHello"), (encrypted(ext(42, b""))[:-1], "yes", "", "BadHello")]:
    early_rows.append(["welcomed", message.hex(), eager, answer, error])
early_rows.append(["finished", upto.hex(), E_EOED.hex(), RES_HS.hex(), RES_C_HS.hex(), E_C_AP.hex(), E_FINISHED.hex()])

# с tls13 24: гибрид X25519MLKEM768 (кодовая точка 0x11EC, draft-ietf-tls-ecdhe-mlkem).
# Своего ML-KEM здесь нет — эталон собран из проверенных частей:
#   ML-KEM-768: d, z, ek — первый вектор 768 KEYGEN из mlkem/checks/cases.saltic
#   (NIST ACVP); ek ещё раз сверяется с openssl 3.6 (genpkey ML-KEM-768 -pkeyopt
#   hexseed:d‖z). Шифротекст C_MLKEM — однажды выдан openssl pkeyutl -encap к этому
#   ключу (06.12.2026) и записан сюда; K — openssl pkeyutl -decap при каждом прогоне
#   (так же — испорченный шифротекст: неявный отказ K = J(z ‖ c)).
#   X25519: Алиса и Боб из RFC 7748 §6.1 (секреты, открытые ключи, общий секрет).
#   Порядок по черновику: доля клиента ek ‖ X25519, ответ сервера c ‖ X25519, общий
#   секрет K ‖ X25519 — сверен вживую с openssl s_server -groups X25519MLKEM768.
# Строки CASES (новые, в конце):
#   [«client», …, «4588», hex ek ‖ X25519 Алисы, …] — ClientHello с supported_groups
#     0x11EC, x25519, secp256r1, secp384r1 и двумя долями: гибрид и x25519 (как у Chrome)
#   [«offered», группа, hex секрета (d ‖ z ‖ x — 96 байт), hex доли]
#   [«agreed», группа, hex секрета, hex доли сервера, hex общего секрета]
#   [«server» / «retry», …] — ServerHello с долей 0x11EC (1120 байт; 1088 — BadHello),
#     HelloRetryRequest с просьбой 0x11EC
ALICE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
ALICE_PUBLIC = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB_PUBLIC = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
SHARED_25519 = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
C_MLKEM = bytes.fromhex("8217440a3bd048e63469e4dd8684efbeb4e051ff97b4394e9ff8876c857d62ca3a82f57c8069dcc437d8f4c5e2e6d62b81f289a81750c936bd459eafb63c33eec23b40ca2274a32d300a74e230754fc9701a76326e28b74ca22e2a37e2de808695b226def44a0fbdd4ab72c85331e3dcadaef589586ecbf2cfd48e60b03544de120612858c373cd2fc2acadae2f6b30194659df92bee0131168dac544eba9bb5570d6bc38e4e82799207d8bbf52b22bb0304c02c21d4c51a9e5e02d486a0e50ecd677d3274133082fb49fe908575c9371bb8a49b80143101973b95e9443ea45a60b808adb1a44cc8d7143233b38806f6cea35a7277b0f67cf67953aeb7ebdac988fd9a7bce0127ac95aaf1fe7fbf7e614977d50bdb314f6c22ce3f94ee9c66a9cde0bef6704239f6b38c3d58c4b9e40116c256120acc93f3f7440997e9c9d8ba2b0a764d5fad3eb4103df54a74de8e2a050d567830a4bd40dd4909133fc3bb08ce62a419317d8c3ba08b245592d65fb6960cd78037c2958ce100694bc9dc5d94c87d241d574a0100d34433d7cd0bd568f1c0bde8c9dc9018e89aaaaf5fba5c9fecaec5fdd534e2048063d13ea4beef2c0b67945f3c5da429643ed19d19d99ced2e1048798fb24fd0946867abb2188bda2745e90a7017c615717e5a4fef0225e89abd5dc5bf2af02dddc9821f5e86a3fda750258ab612da4345e7dcbcba94933260d5c7f37e63c2a24ff4f9f870919ad87bd6a248763b5002dff854ae937ddc25bcc72061cca9afd666173af0220a45784d346f8cfe8f2b40705a66ff5387b948fb268703004764204269ba29be12f44d75a88fb9ae3503b21282a45c60f2843e2dec6edac9ffb65fe2ba90e5fa18e15a98f9cd511fc442eb9cb2fa1e66c5e1007f9d05ec26b9cf06ab964ef99d11de718d1dac232aa293cec197d6433febf58428d0ba4e76f30bb76fa6787ccf8d856c147b89e132576a1f3ea884e3b0231c06d2c65fccc4e2210ba4cb6ad23872536c109f2888b50c2cdfc0145c22a7f2c1d37b876c5fe32f6051cb379444149613b689adfb261b0411081613f9897dcce740e7bec6a2eef048cd90c561a31d3c6199eb8088e0724ea83a86f86340fba2297fdec7570ebdafde7f1af1f0a5e23a90c0378679751386356b39344c7c94a74b620aecd17150d570da831bd3527b05130d6496096ed45f3a40111eaaf35506b3a8edf59b37e8b75eb84b3c2f50f9d0e878ef996c8e0f29f7d86cf987b18df34fb9311c8195b0fed2b61ba69be3fedcc3a478759986f82fca815640b71a8675a55949e3ba6c3df5ab83fcf306c014f2d4573436e857a722425f2e2f20faafc5ac5d10cf71e43909c15b31e98013e87397825e2a07969298f73521da67b9b8a126a2bb54f4ab2fe0d6f9b320a92a9a73fe5f234d1cb0288b5f25e4234826850f54c00e2716d20865daf05b20da437b2838f40f7af90913af2ce82af608566734f05bbbb8a4c18ce6ca919d0b091bf1adde1b9e0436343c1bc3e85cabf1620996b590")
KEM_CASES = os.path.join(HERE, "..", "..", "..", "..", "security", "agree", "mlkem", "checks", "cases.saltic")
with open(KEM_CASES) as source:
    vector = next(line for line in source if line.startswith("    [768,"))
_, D, Z, EK = [part.strip().strip('"') for part in vector.strip().strip("[],").split(",")][:4]
D, Z, EK = bytes.fromhex(D), bytes.fromhex(Z), bytes.fromhex(EK)
assert [len(D), len(Z), len(EK), len(C_MLKEM)] == [32, 32, 1184, 1088]

def openssl(args):
    return subprocess.run(["openssl"] + args, capture_output=True, check=True).stdout

with tempfile.TemporaryDirectory() as folder:
    key = os.path.join(folder, "kem.pem")
    openssl(["genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + (D + Z).hex(), "-out", key])
    assert openssl(["pkey", "-in", key, "-pubout", "-outform", "DER"])[-1184:] == EK
    def decapsulated(sealed):
        given, secret = os.path.join(folder, "c.bin"), os.path.join(folder, "k.bin")
        open(given, "wb").write(sealed)
        openssl(["pkeyutl", "-decap", "-inkey", key, "-in", given, "-secret", secret])
        return open(secret, "rb").read()
    K = decapsulated(C_MLKEM)
    spoiled = bytes([C_MLKEM[0] ^ 1]) + C_MLKEM[1:]
    K_SPOILED = decapsulated(spoiled)
assert len(K) == 32 and K != K_SPOILED

secret = D + Z + ALICE
public = EK + ALICE_PUBLIC
r, s = noise(32), noise(32)
rows.append(["client", r.hex(), s.hex(), str(HYBRID), public.hex(), "example.com", "", ",".join(HTTP), client(r, s, HYBRID, public, "example.com", b"").hex()])
rows.append(["client", r.hex(), s.hex(), str(HYBRID), public.hex(), "api.binance.com", "", "", client(r, s, HYBRID, public, "api.binance.com", b"", []).hex()])
rows.append(["offered", str(HYBRID), secret.hex(), public.hex()])
rows.append(["offered", "29", secret.hex(), ALICE_PUBLIC.hex()])
rows.append(["agreed", str(HYBRID), secret.hex(), (C_MLKEM + BOB_PUBLIC).hex(), (K + SHARED_25519).hex()])
rows.append(["agreed", str(HYBRID), secret.hex(), (spoiled + BOB_PUBLIC).hex(), (K_SPOILED + SHARED_25519).hex()])
rows.append(["agreed", "29", secret.hex(), BOB_PUBLIC.hex(), SHARED_25519.hex()])
rows.append(["agreed", "29", ALICE.hex(), BOB_PUBLIC.hex(), SHARED_25519.hex()])
answer = C_MLKEM + BOB_PUBLIC
rows.append(["server", server(noise(32), noise(32), 0x1301, 0x0304, HYBRID, answer).hex(), str(HYBRID), answer.hex(), "4865", ""])
rows.append(["server", server(noise(32), noise(32), 0x1302, 0x0304, HYBRID, C_MLKEM).hex(), "", "", "", "BadHello"])
cookie = noise(32)
rows.append(["retry", hrr(0x1301, 0x0304, HYBRID, cookie).hex(), str(HYBRID), cookie.hex(), "4865", ""])

def listed(name, items):
    made = [name + " = ["]
    for i, row in enumerate(items):
        tail = "," if i < len(items) - 1 else ""
        made.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
    return made + ["]", ""]

lines = ["-- cases — эталоны для tls13 (делает workbench/references/tls13.py, руками не править).", ""] + listed("CASES", rows) + listed("RESUMED", resumed) + listed("EARLY", early_rows)
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("tls13: случаев", len(rows), "возобновления", len(resumed), "и 0-RTT", len(early_rows), "→", os.path.join(HERE, "cases.saltic"))
