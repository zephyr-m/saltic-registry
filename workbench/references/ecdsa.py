# Эталоны для ecdsa: ECDSA на P-256, P-384 и P-521 (FIPS 186-5, SEC 1) с
# детерминированным nonce RFC 6979 на HMAC-SHA256 и ECDH (SEC 1, 3.3.1) —
# арифметика кривой на целых Python по стандарту. Своя реализация сначала
# сверяется с RFC 6979 A.2.5, A.2.6 и A.2.7 (точные k, r, s; у P-384 — с SHA-256,
# проверка готового хеша — r, s для SHA-384 и SHA-512 у обеих кривых),
# RFC 5903 (8.1, 8.2: общий секрет ECDH) и всеми векторами Wycheproof, потом
# пишет cases.saltic:
#   SIGNED — P-256: [секрет, открытый ключ 04‖X‖Y, сообщение, k, подпись r‖s] в hex
#   VERIFIED — Wycheproof P-256 + SHA-256: [номер, ключ, сообщение, подпись,
#       «yes»/«no»/«BadSignature»]
#   POINTS — точки, которые не точки: [hex, почему] → BadPoint
#   SECRETS — негодные секреты → BadSecret
#   SIGNED384 — P-384 (с ecdsa 17): как SIGNED, подпись с SHA-256
#   DIGESTS — проверка готового хеша: [байт кривой, ключ, хеш, подпись, «yes»/«no»]
#   VERIFIED384 — Wycheproof P-384 + SHA-384 (каждый CUT-й верный и все
#       неверные — проверка P-384 медленная): как VERIFIED
#   DIGESTS521 — P-521, только проверка (с ecdsa 20): как DIGESTS, RFC 6979 A.2.7
#   SHARED — ECDH: [байт кривой, секрет, чужой ключ, общий секрет или «BadPoint»]
#       — RFC 5903 и Wycheproof ecpoint (каждый CUT-й верный, все неверные)
# Файлы Wycheproof (C2SP/wycheproof, testvectors_v1) — аргументами, по порядку:
#   ecdsa_secp256r1_sha256_p1363_test.json ecdsa_secp384r1_sha384_p1363_test.json
#   ecdh_secp256r1_ecpoint_test.json ecdh_secp384r1_ecpoint_test.json
#   (curl -# -fLO https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/<имя>)
#   python3 -I workbench/references/ecdsa.py <четыре файла>
import hashlib, hmac, json, os, random, sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "sign", "ecdsa", "checks")
rng = random.Random(2026_11_24)
CUT = 6

P256 = dict(size=32,
            P=2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1,
            N=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
            B=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            G=(0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
               0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5))
P384 = dict(size=48,
            P=2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1,
            N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
            B=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
            G=(0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
               0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F))
P521 = dict(size=66,
            P=2 ** 521 - 1,
            N=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
            B=0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
            G=(0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
               0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650))

def on_curve(c, point):
    x, y = point
    return (y * y - (x * x * x - 3 * x + c["B"])) % c["P"] == 0

def add(c, p, q):
    P = c["P"]
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] - 3) * pow(2 * p[1], P - 2, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], P - 2, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return (x, (slope * (p[0] - x) - p[1]) % P)

def times(c, k, point):
    result = None
    for bit in bin(k)[2:]:
        result = add(c, result, result)
        if bit == "1":
            result = add(c, result, point)
    return result

def be(value, size=32):
    return value.to_bytes(size, "big")

def encode(c, point):
    return b"\x04" + be(point[0], c["size"]) + be(point[1], c["size"])

def decode(c, raw):
    size = c["size"]
    if len(raw) != 1 + 2 * size or raw[0] != 4:
        raise ValueError("BadPoint")
    point = (int.from_bytes(raw[1:1 + size], "big"), int.from_bytes(raw[1 + size:], "big"))
    if point[0] >= c["P"] or point[1] >= c["P"] or on_curve(c, point) == False:
        raise ValueError("BadPoint")
    return point

def bits2int(c, digest):
    return int.from_bytes(digest[:c["size"]], "big")

def nonce(c, secret, digest):
    # RFC 6979 3.2 на HMAC-SHA256: qlen — 8·size, bits2octets — bits2int(h) mod q
    N, size = c["N"], c["size"]
    k_key, v = b"\x00" * 32, b"\x01" * 32
    material = be(secret, size) + be(bits2int(c, digest) % N, size)
    k_key = hmac.new(k_key, v + b"\x00" + material, hashlib.sha256).digest()
    v = hmac.new(k_key, v, hashlib.sha256).digest()
    k_key = hmac.new(k_key, v + b"\x01" + material, hashlib.sha256).digest()
    v = hmac.new(k_key, v, hashlib.sha256).digest()
    while True:
        t = b""
        while len(t) < size:
            v = hmac.new(k_key, v, hashlib.sha256).digest()
            t += v
        k = bits2int(c, t)
        if 1 <= k < N:
            yield k
        k_key = hmac.new(k_key, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_key, v, hashlib.sha256).digest()

def sign(c, secret, message):
    N, size = c["N"], c["size"]
    digest = hashlib.sha256(message).digest()
    e = bits2int(c, digest) % N
    for k in nonce(c, secret, digest):
        r = times(c, k, c["G"])[0] % N
        s = pow(k, N - 2, N) * (e + r * secret) % N
        if r > 0 and s > 0:
            return k, be(r, size) + be(s, size)

def parts(c, signature):
    N, size = c["N"], c["size"]
    if len(signature) != 2 * size:
        raise ValueError("BadSignature")
    r, s = int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
    if r == 0 or s == 0 or r >= N or s >= N:
        raise ValueError("BadSignature")
    return r, s

def verify_digest(c, public, digest, signature):
    N = c["N"]
    point = decode(c, public)
    r, s = parts(c, signature)
    e = bits2int(c, digest) % N
    w = pow(s, N - 2, N)
    total = add(c, times(c, e * w % N, c["G"]), times(c, r * w % N, point))
    return total is not None and total[0] % N == r

def verify(c, public, message, signature):
    return verify_digest(c, public, hashlib.sha256(message).digest(), signature)

# RFC 6979 A.2.5 — точные k, r, s (P-256, SHA-256)
SECRET = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
assert times(P256, SECRET, P256["G"]) == (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
                                          0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
RFC = [(b"sample", 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"),
       (b"test", 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
        "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083")]
signed = []
for message, k, signature in RFC:
    assert sign(P256, SECRET, message) == (k, bytes.fromhex(signature)), message
    signed.append((SECRET, message))
print("RFC 6979 A.2.5: k, r, s сошлись")
for size in [0, 1, 3, 32, 64, 100]:
    signed.append((rng.randrange(1, P256["N"]), bytes(rng.randrange(256) for _ in range(size))))
signed.append((1, b"one"))
signed.append((P256["N"] - 1, b"last"))

def wycheproof(c, path, hasher, cut):
    rows = []
    valid = 0
    for group in json.load(open(path))["testGroups"]:
        public = bytes.fromhex(group["publicKey"]["uncompressed"])
        for test in group["tests"]:
            message, signature = bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"])
            try:
                parts(c, signature)
                verdict = "yes" if verify_digest(c, public, hasher(message).digest(), signature) else "no"
            except ValueError as fault:
                verdict = str(fault)
            assert (verdict == "yes") == (test["result"] == "valid"), test["tcId"]
            if verdict == "yes":
                valid += 1
                if valid % cut != 1 and cut > 1:
                    continue
            rows.append([str(test["tcId"]), public.hex(), message.hex(), signature.hex(), verdict])
    return rows

verified = wycheproof(P256, sys.argv[1], hashlib.sha256, 1)
print(f"Wycheproof P-256: {len(verified)} векторов сошлись со своей проверкой")

good = encode(P256, times(P256, SECRET, P256["G"]))
flipped = bytearray(good)
flipped[64] ^= 1
points = [(bytes(flipped).hex(), "y испорчен — не на кривой"),
          ("04" + be(P256["P"]).hex() + good[33:].hex(), "x = p"),
          ("04" + good[1:33].hex() + be(P256["P"]).hex(), "y = p"),
          ("04" + be(0).hex() + be(0).hex(), "бесконечность (0, 0) — не точка"),
          ("02" + good[1:].hex(), "не 04 впереди"),
          (good[:64].hex(), "64 байта, не 65"),
          (good.hex() + "00", "66 байт")]
for raw, why in points:
    try:
        decode(P256, bytes.fromhex(raw))
        raise SystemExit("точка прошла: " + why)
    except ValueError:
        pass
secrets = [be(0).hex(), be(P256["N"]).hex(), be(2 ** 256 - 1).hex(), be(1, 31).hex()]

# P-384 (с ecdsa 17) — свой генератор, чтобы строки P-256 не сдвинулись
more = random.Random(2026_12_05)
SECRET384 = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
PUBLIC384 = times(P384, SECRET384, P384["G"])
assert PUBLIC384 == (0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13,
                     0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720)
assert times(P384, P384["N"], P384["G"]) is None and on_curve(P384, P384["G"])
RFC384 = [(b"sample", 0x180AE9F9AEC5438A44BC159A1FCB277C7BE54FA20E7CF404B490650A8ACC414E375572342863C899F9F2EDF9747A9B60,
           "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd"
           "f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0"),
          (b"test", 0x0CFAC37587532347DC3389FDC98286BBA8C73807285B184C83E62E26C401C0FAA48DD070BA79921A3457ABFF2D630AD7,
           "6d6defac9ab64dabafe36c6bf510352a4cc27001263638e5b16d9bb51d451559f918eedaf2293be5b475cc8f0188636b"
           "2d46f3becbcc523d5f1a1256bf0c9b024d879ba9e838144c8ba6baeb4b53b47d51ab373f9845c0514eefb14024787265")]
signed384 = []
for message, k, signature in RFC384:
    assert sign(P384, SECRET384, message) == (k, bytes.fromhex(signature)), message
    signed384.append((SECRET384, message))
print("RFC 6979 A.2.6 (SHA-256): k, r, s сошлись")
for size in [0, 5, 77]:
    signed384.append((more.randrange(1, P384["N"]), bytes(more.randrange(256) for _ in range(size))))
signed384.append((P384["N"] - 1, b"last"))

# Проверка готового хеша: RFC 6979 — SHA-384 и SHA-512 у P-256 (A.2.5) и P-384 (A.2.6)
DIGESTED = [(P256, SECRET, hashlib.sha384, b"sample",
             "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef77194861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954"),
            (P256, SECRET, hashlib.sha512, b"sample",
             "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe"),
            (P256, SECRET, hashlib.sha384, b"test",
             "83910e8b48bb0c74244ebdf7f07a1c5413d61472bd941ef3920e623fbccebeb68ddbec54cf8cd5874883841d712142a56a8d0f218f5003cb0296b6b509619f2c"),
            (P256, SECRET, hashlib.sha512, b"test",
             "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a0439af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55"),
            (P384, SECRET384, hashlib.sha384, b"sample",
             "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46"
             "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"),
            (P384, SECRET384, hashlib.sha512, b"sample",
             "ed0959d5880ab2d869ae7f6c2915c6d60f96507f9cb3e047c0046861da4a799cfe30f35cc900056d7c99cd7882433709"
             "512c8cceee3890a84058ce1e22dbc2198f42323ce8aca9135329f03c068e5112dc7cc3ef3446defceb01a45c2667fdd5"),
            (P384, SECRET384, hashlib.sha384, b"test",
             "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db"
             "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"),
            (P384, SECRET384, hashlib.sha512, b"test",
             "a0d5d090c9980faf3c2ce57b7ae951d31977dd11c775d314af55f76c676447d06fb6495cd21b4b6e340fc236584fb277"
             "976984e59b4c77b0e8e4460dca3d9f20e07b9bb1f63beefaf576f6b2e8b224634a2092cd3792e0159ad9cee37659c736")]
digests = []
for c, secret, hasher, message, signature in DIGESTED:
    public = encode(c, times(c, secret, c["G"]))
    digest = hasher(message).digest()
    raw = bytes.fromhex(signature)
    assert verify_digest(c, public, digest, raw)
    digests.append([str(c["size"]), public.hex(), digest.hex(), raw.hex(), "yes"])
    bent = bytearray(digest)
    bent[0] ^= 1
    assert verify_digest(c, public, bytes(bent), raw) == False
    digests.append([str(c["size"]), public.hex(), bytes(bent).hex(), raw.hex(), "no"])
print("RFC 6979: r, s готовых хешей SHA-384 и SHA-512 сошлись")

verified384 = wycheproof(P384, sys.argv[2], hashlib.sha384, CUT)
print(f"Wycheproof P-384: {len(verified384)} векторов сошлись со своей проверкой")

# ECDH: RFC 5903 8.1 и 8.2, потом Wycheproof ecpoint
def shared(c, secret, raw):
    return be(times(c, secret, decode(c, raw))[0], c["size"])

RFC5903 = [(P256, 0xC88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433,
            0xD12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63, 0x56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB,
            0xD6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE),
           (P384, 0x099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194,
            0xE558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571,
            0xDCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C,
            0x11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746)]
exchanges = []
for c, secret, x, y, answer in RFC5903:
    raw = encode(c, (x, y))
    assert shared(c, secret, raw) == be(answer, c["size"])
    exchanges.append([str(c["size"]), be(secret, c["size"]).hex(), raw.hex(), be(answer, c["size"]).hex()])
print("RFC 5903: общий секрет сошёлся")
for c, path in [(P256, sys.argv[3]), (P384, sys.argv[4])]:
    valid = 0
    for group in json.load(open(path))["testGroups"]:
        for test in group["tests"]:
            secret = int(test["private"], 16)
            raw = bytes.fromhex(test["public"])
            try:
                answer = shared(c, secret, raw).hex()
            except ValueError as fault:
                answer = str(fault)
            if test["result"] == "valid":
                assert answer == test["shared"], test["tcId"]
                valid += 1
                if valid % CUT != 1:
                    continue
            else:
                assert answer == "BadPoint", test["tcId"]
            exchanges.append([str(c["size"]), be(secret, c["size"]).hex(), raw.hex(), answer])
print(f"ECDH: {len(exchanges)} случаев сошлись (Wycheproof: верные — каждый {CUT}-й, неверные и сжатые — BadPoint)")

# P-521 (с ecdsa 20) — только проверка: RFC 6979 A.2.7, SHA-512 («sample», «test»);
# каждая подпись — верная, испорченная (последний байт s), под чужим ключом
SECRET521 = 0x0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538
assert times(P521, SECRET521, P521["G"]) == (0x1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD371123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4,
                                             0x0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A28A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5)
assert times(P521, P521["N"], P521["G"]) is None and on_curve(P521, P521["G"])
RFC521 = [(b"sample", "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e377fa"
                      "00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e44da4a67a"),
          (b"test", "013e99020abf5cee7525d16b69b229652ab6bdf2affcaef38773b4b7d08725f10cdb93482fdcc54edcee91eca4166b2a7c6265ef0ce2bd7051b7cef945babd47ee6d"
                    "01fbd0013c674aa79cb39849527916ce301c66ea7ce8b80682786ad60f98f7e78a19ca69eff5c57400e3b3a0ad66ce0978214d13baf4e9ac60752f7b155e2de4dce3")]
public521 = encode(P521, times(P521, SECRET521, P521["G"]))
foreign521 = encode(P521, times(P521, SECRET521 + 1, P521["G"]))
digests521 = []
for message, signature in RFC521:
    digest = hashlib.sha512(message).digest()
    raw = bytes.fromhex(signature)
    bent = bytearray(raw)
    bent[-1] ^= 1
    assert verify_digest(P521, public521, digest, raw), message
    assert verify_digest(P521, public521, digest, bytes(bent)) == False
    assert verify_digest(P521, foreign521, digest, raw) == False
    digests521.append(["66", public521.hex(), digest.hex(), raw.hex(), "yes"])
    digests521.append(["66", public521.hex(), digest.hex(), bytes(bent).hex(), "no"])
    digests521.append(["66", foreign521.hex(), digest.hex(), raw.hex(), "no"])
print("RFC 6979 A.2.7 (P-521, SHA-512): ключ и r, s сошлись")

def text(row):
    return "[" + ", ".join(f'"{cell}"' for cell in row) + "]"

def block(name, rows):
    return [name + " = [", ",\n".join("    " + text(row) for row in rows), "]", ""]

def signed_rows(c, pairs):
    rows = []
    for secret, message in pairs:
        k, signature = sign(c, secret, message)
        rows.append([be(secret, c["size"]).hex(), encode(c, times(c, secret, c["G"])).hex(), message.hex(), be(k, c["size"]).hex(), signature.hex()])
    return rows

lines = ["-- cases — эталоны для ecdsa: RFC 6979 A.2.5–A.2.7, RFC 5903, Wycheproof и",
         "-- Python по стандарту (делает workbench/references/ecdsa.py, руками не править).", ""]
lines += block("SIGNED", signed_rows(P256, signed))
lines += block("VERIFIED", verified)
lines += block("POINTS", points)
lines += block("SECRETS", [[row] for row in secrets])
lines += block("SIGNED384", signed_rows(P384, signed384))
lines += block("DIGESTS", digests)
lines += block("VERIFIED384", verified384)
lines += block("SHARED", exchanges)
lines += block("DIGESTS521", digests521)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print(f"записано: {len(signed)} + {len(signed384)} подписей, {len(verified)} + {len(verified384)} проверок, {len(digests)} хешей, {len(exchanges)} ECDH, {len(digests521)} P-521, {len(points)} точек, {len(secrets)} секретов")
