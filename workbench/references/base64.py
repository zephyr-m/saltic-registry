# Эталоны для base64: стандартный base64 из Python (RFC 4648 §4 и §5, векторы §10)
# и PEM из /etc/ssl/certs/ca-certificates.crt (первые 3 сертификата, DER через ssl).
# Пишет cases.saltic — группу CASES:
#   ["encode", hex данных, текст]                 — §4, с «=»
#   ["url", hex данных, текст]                    — §5, без «=»
#   ["decode", текст, hex данных]                 — §4 разбор
#   ["url_decode", текст, hex данных]             — §5 разбор, с «=» и без
#   ["refused", "std" | "url", текст]             — плохой вход: BadBase64
#   ["pem", метка, "lf" | "crlf", [строки], [hex DER каждого блока]]
#   python3 -I workbench/references/base64.py   (из корня реестра)
import base64, binascii, os, random, re, ssl

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "data", "encoding", "base64", "checks")
PEM_FILE = "/etc/ssl/certs/ca-certificates.crt"
rng = random.Random(2026_12_04)
rows = []


def noise(n):
    return bytes(rng.randrange(256) for _ in range(n))


def url_bad(text):
    # правило url_decode: без «=» — длина по модулю 4 не 1; с «=» — полный блок
    body = text.rstrip("=")
    if not re.fullmatch(r"[A-Za-z0-9_-]*", body) or len(body) % 4 == 1:
        return True
    return len(text) - len(body) > 0 and len(text) % 4 != 0


def std_bad(text):
    try:
        base64.b64decode(text, validate=True)
    except binascii.Error:
        return True
    return False


# RFC 4648 §10
for plain, text in [(b"", ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"),
                    (b"foob", "Zm9vYg=="), (b"fooba", "Zm9vYmE="), (b"foobar", "Zm9vYmFy")]:
    assert base64.b64encode(plain).decode() == text
    rows.append(["encode", plain.hex(), text])
    rows.append(["decode", text, plain.hex()])
    rows.append(["url", plain.hex(), base64.urlsafe_b64encode(plain).decode().rstrip("=")])

# случайные данные: длины 0…70 — все остатки mod 3, и разбор url с «=» и без
for n in range(71):
    data = noise(n)
    std = base64.b64encode(data).decode()
    url_pad = base64.urlsafe_b64encode(data).decode()
    url_nopad = url_pad.rstrip("=")
    rows.append(["encode", data.hex(), std])
    rows.append(["decode", std, data.hex()])
    rows.append(["url", data.hex(), url_nopad])
    rows.append(["url_decode", url_pad, data.hex()])
    rows.append(["url_decode", url_nopad, data.hex()])

# плохие строки: знак вне алфавита, длина 5, «=» в середине, лишний «=», без «=» при длине не кратной 4
for text in ["Zm9*", "Zm9vY", "Zm9v=", "Zm=9", "Zg", "Zg=", "Z==="]:
    assert std_bad(text), text
    rows.append(["refused", "std", text])
for text in ["Zm9+", "Zm9/", "Z", "Zm9vY", "Zg=", "Zm=9", "Zm9*"]:
    assert url_bad(text), text
    rows.append(["refused", "url", text])

# PEM: первые 3 сертификата из системного пакета
pem_text = open(PEM_FILE, encoding="utf-8").read()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem_text, re.S)[:3]
assert len(blocks) == 3
lines_all, ders = [], []
for block in blocks:
    block_lines = block.replace("\r", "").split("\n")
    body = "".join(block_lines[1:-1])
    der = ssl.PEM_cert_to_DER_cert("\n".join(block_lines) + "\n")
    assert der == base64.b64decode(body)
    lines_all.extend(block_lines)
    ders.append(der.hex())
rows.append(["pem", "CERTIFICATE", "lf", lines_all, ders])
rows.append(["pem", "CERTIFICATE", "crlf", lines_all, ders])
rows.append(["pem", "PRIVATE KEY", "lf", lines_all, []])


def lit(value):
    if isinstance(value, list):
        return "[" + ", ".join(lit(v) for v in value) + "]"
    assert '"' not in value and "\\" not in value
    return '"' + value + '"'


out_lines = ["-- cases — эталоны для base64 (делает workbench/references/base64.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    out_lines.append("    " + lit(row) + tail)
out_lines.append("]")
out_lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w", encoding="utf-8") as out:
    out.write("\n".join(out_lines))
print("base64: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
